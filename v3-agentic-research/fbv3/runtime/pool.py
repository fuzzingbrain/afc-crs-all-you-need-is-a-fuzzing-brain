"""Every agent session of a run goes through one AgentPool.

The pool

* does not cap how many sessions run at once: each caller bounds its own
  concurrency (the per-role slots of a harness);
* picks the backend for a role (its configured one, or alternating);
* on a rate limit, retries once on the other backend
  (``agents.fallback``); when every backend is rate limited it waits with
  exponential backoff (the subscription window refills) instead of failing,
  but never past the caller's deadline;
* records every session in the store.

A provider security refusal stops the entire operation immediately.
"""

from __future__ import annotations

import itertools
import logging
import threading
import time
from pathlib import Path
from typing import Callable

from dataclasses import asdict
from fbv3.config import SUBSCRIPTION_BACKENDS, AgentsConfig
from fbv3.runtime.session import Conversation, Session, SessionResult, default_tool_python

logger = logging.getLogger(__name__)


class _CombinedStop:
    def __init__(self, run_stop: threading.Event, stage_stop: threading.Event):
        self.run_stop, self.stage_stop = run_stop, stage_stop

    def is_set(self) -> bool:
        return self.run_stop.is_set() or self.stage_stop.is_set()


class AgentPool:
    def __init__(self, cfg: AgentsConfig, store, *, tool_python: Path | None = None,
                 session_factory: Callable[..., Session] = Session, sleep=None,
                 clock=time.monotonic):
        self.cfg = cfg
        self.store = store
        self.tool_python = tool_python or default_tool_python()
        self._counters = {r: itertools.count() for r in cfg.roles}
        # Optionally limit whole local sessions. Zero leaves admission to callers
        # and the model server; subscription backends have no pool limit.
        self._local = (threading.BoundedSemaphore(cfg.local.concurrency)
                       if cfg.local.concurrency else None)
        self._lock = threading.Lock()
        self._limited_until: dict[str, float] = {}
        self._role_failed_until: dict[tuple[str, str], float] = {}
        self._make = session_factory
        self._now = clock
        self.stopped = threading.Event()
        self.refusal: dict | None = None
        self.on_refusal: Callable[[], None] | None = None
        self.deadline: float | None = None
        self._context: int | None = None  # the local model's context, asked for once
        self._sleep = sleep or self.stopped.wait

    def backend_for(self, role: str) -> str:
        if role in self.cfg.alternate:
            with self._lock:
                return SUBSCRIPTION_BACKENDS[next(self._counters[role]) % 2]
        return self.cfg.roles[role].backend

    def _available(self, backend: str) -> bool:
        return self._now() >= self._limited_until.get(backend, 0.0)

    def _refused(self, result: SessionResult) -> None:
        with self._lock:
            if self.refusal is not None:
                return
            self.refusal = {"backend": result.backend, "role": result.role,
                            "session_id": result.session_id, "message": result.error or result.final_text}
            self.stopped.set()
        self.store.record_refusal(self.refusal)
        logger.error("Security refusal from %s (%s). Stopping the run; existing evidence will be preserved.",
                     result.backend, result.role)
        if self.on_refusal is not None:
            try:
                self.on_refusal()
            except Exception as exc:
                logger.warning("refusal cleanup failed: %s", exc)

    def run(self, role: str, *, scope: str, system: str, task: str, tools: tuple[str, ...], ctx: dict,
            session_root: Path, subject: str = "", deadline: float | None = None,
            min_runtime: float = 0.0, budget_s: float = 0.0,
            cancel_event: threading.Event | None = None,
            conversation: Conversation | None = None) -> SessionResult:
        """Run one session of ``role``; never waits for a slot.

        ``conversation`` keeps the chat for later sessions. Once started it stays on its
        backend: another backend cannot read the saved chat, so there is no fallback.

        ``min_runtime`` is the shortest session worth starting.

        ``budget_s`` overrides the role's configured timeout, for a caller whose
        stage is shorter than that timeout was written for.
        """
        rc = self.cfg.roles[role]
        if self.deadline is not None:
            deadline = min(deadline, self.deadline) if deadline is not None else self.deadline
        limit = int(budget_s) if budget_s else rc.timeout_s
        started = conversation is not None and conversation.started
        first = conversation.backend if started else self.backend_for(role)
        order = [first] + ([b for b in SUBSCRIPTION_BACKENDS if b != first]
                           if self.cfg.fallback and first != "local" and not started else [])
        backoff = float(self.cfg.rate_limit_backoff_s)
        last: SessionResult | None = None
        failed_startups: set[str] = set()
        stopped = _CombinedStop(self.stopped, cancel_event) if cancel_event is not None else self.stopped
        while not stopped.is_set():
            candidates = [b for b in order if self._available(b) and b not in failed_startups]
            # A role that just failed before doing useful work should not pay
            # the same failed startup on every next function. This only changes
            # preference: an otherwise unavailable fallback never blocks work.
            with self._lock:
                now = self._now()
                candidates.sort(key=lambda b: now < self._role_failed_until.get((role, b), 0.0))
            if candidates and candidates[0] != first and self._available(first) and first not in failed_startups:
                logger.info("%s: %s failed recently; preferring %s for this session", role, first, candidates[0])
            if not candidates:
                if len(failed_startups) == len(order):
                    break  # no backend can run this: nothing to wait for
                wait = min(backoff, self.cfg.rate_limit_backoff_max_s)
                if deadline is not None:
                    wait = min(wait, deadline - self._now() - 1)
                if wait <= 0:
                    break
                logger.warning("every backend is rate limited; waiting %.0fs (role %s)", wait, role)
                if cancel_event is None:
                    self._sleep(wait)
                else:
                    while wait > 0 and not stopped.is_set():
                        step = min(0.2, wait)
                        self._sleep(step)
                        wait -= step
                backoff *= 2
                continue
            backend = candidates[0]
            if stopped.is_set():
                break
            if deadline is not None and deadline - self._now() < max(1.0, min_runtime):
                return SessionResult("", role, backend, "skipped",
                                     error="not enough time left to start")
            held = False
            if backend == "local" and self._local is not None:
                while not stopped.is_set():
                    if deadline is not None and deadline - self._now() < max(1.0, min_runtime):
                        return SessionResult("", role, backend, "skipped",
                                             error="not enough time left waiting for the local model")
                    if self._local.acquire(timeout=0.1):
                        held = True
                        break
                if not held:
                    break
            try:
                local_options = self._local_options() if backend == "local" else {}
                session = self._make(
                    role=role, backend=backend, session_root=session_root, system_prompt=system,
                    task_prompt=task, tools=tools, ctx={**ctx, "session_deadline": deadline},
                    tool_python=self.tool_python,
                    model=conversation.model if started else rc.model if backend == rc.backend else "",
                    daybreak=self.cfg.codex_daybreak if backend == "codex" else False,
                    timeout_s=self._timeout(limit, deadline), max_turns=rc.max_turns,
                    stop_event=stopped,
                    **({"local_config": local_options} if backend == "local" else {}),
                    **({"conversation": conversation} if conversation is not None else {}),
                )
                self.store.start_session(session.session_id, role, backend, scope, subject, str(session.dir))
                session.on_spawn = lambda pid, sid=session.session_id: self.store.record_session_process(sid, pid)
                try:
                    last = session.run()
                    if last.status == "content_filtered":
                        self._refused(last)
                except BaseException as exc:
                    self.store.record_session(SessionResult(session.session_id, role, backend, "error",
                        error=f"{type(exc).__name__}: {exc}", session_dir=str(session.dir)), scope, subject)
                    raise
            finally:
                if held and self._local is not None:
                    self._local.release()
            self.store.record_session(last, scope, subject)
            if last.status == "rate_limited":
                self._limited_until[backend] = self._now() + backoff
                continue
            if last.status == "content_filtered":
                from fbv3.budget import ProviderRefusal
                raise ProviderRefusal(self.refusal)
            if last.status == "error" and last.turns == 0 and backend not in failed_startups:
                # The session died before it did anything (a service-side gate, a
                # crashed CLI): nothing was accomplished, so the other
                # subscription gets the work instead of losing this step.
                logger.warning("%s session on %s died before its first turn (%s)%s",
                               role, backend, last.error[:200],
                               "; trying the other backend" if any(b != backend and b not in failed_startups for b in order) else "")
                with self._lock:
                    self._role_failed_until[role, backend] = self._now() + self.cfg.role_failure_backoff_s
                failed_startups.add(backend)
                continue
            if last.status == "completed":
                with self._lock:
                    self._role_failed_until.pop((role, backend), None)
            return last
        if last is None:
            last = SessionResult("", role, first, "skipped" if cancel_event is not None and cancel_event.is_set() else "error",
                                 error="no session ran (stopped or out of time)")
        return last

    def _local_options(self) -> dict:
        from fbv3.runtime.local_api import context_limit, server_info
        cfg = self.cfg.local
        with self._lock:
            if self._context is None:
                self._context = context_limit(cfg, {} if cfg.context_tokens else server_info(cfg.base_url))
            return {**{k: v for k, v in asdict(cfg).items() if k != "concurrency"}, "context_tokens": self._context}

    def _timeout(self, timeout_s: int, deadline: float | None) -> int:
        if deadline is None:
            return timeout_s
        return max(0, min(timeout_s, int(deadline - self._now())))
