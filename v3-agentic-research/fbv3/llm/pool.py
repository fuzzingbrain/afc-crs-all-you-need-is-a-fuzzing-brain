"""Every agent session of a run goes through one AgentPool.

The pool

* runs at most ``max_agents`` sessions at once, whichever backend they use; a
  session waits for its turn, but never past the caller's deadline;
* runs a role on the backend the task gave it, and never on another one;
* on a rate limit, waits with exponential backoff (the subscription window
  refills), but never past the caller's deadline;
* records every session in the store;
* adds up what a cloud API charges and, at the user's cost limit, stops every
  agent and starts no other one, while fuzzing goes on.

A session that the provider's security check refuses is never run again: its caller
leaves that piece of work out and goes on. After ``MAX_REFUSALS`` of them every agent
stops and no other one starts, while fuzzing goes on. Refusals in triage do not count:
they only leave that crash for a person to review.
"""

from __future__ import annotations

import logging
import threading
import time
from pathlib import Path
from typing import Callable

from fbv3.common import constants
from fbv3.common.config import AgentsConfig
from fbv3.common.display import cost_notice, extra_usage_notice, refusal_notice
from fbv3.llm import prices
from fbv3.llm.backend import default_tool_python
from fbv3.llm.routing import BACKENDS
from fbv3.llm.session import Conversation, Session, SessionResult

logger = logging.getLogger(__name__)


SLOT_POLL_S = 0.2  # how often a waiting session looks at the clock and the stop flag


class _AnyOf:
    """Set as soon as one of the events is."""

    def __init__(self, *events: threading.Event):
        self._events = events

    def is_set(self) -> bool:
        return any(event.is_set() for event in self._events)


class ProviderRefusal(RuntimeError):
    """The provider refused this piece of work; it is left out, not tried again."""

    def __init__(self, result: SessionResult):
        super().__init__(f"left out, because {result.backend} refused the {result.role} session for security reasons: "
                         + (result.error or result.final_text)[:300])


class AgentPool:
    def __init__(self, cfg: AgentsConfig, store, *, tool_python: Path | None = None,
                 session_factory: Callable[..., Session] = Session, sleep=None,
                 clock=time.monotonic):
        self.cfg = cfg
        self.store = store
        self.tool_python = tool_python or default_tool_python()
        self._slots = threading.BoundedSemaphore(cfg.max_agents)
        self._lock = threading.Lock()
        self._limited_until: dict[str, float] = {}
        self._make = session_factory
        self._now = clock
        self.stopped = threading.Event()
        self.agents_over = threading.Event()  # no agent runs any more, while fuzzing goes on
        self.over_reason = ""  # why
        self.spent = 0.0  # US dollars this run paid a cloud API
        self.input_tokens = self.cached_tokens = 0  # sent to it, and how many of them came from its cache
        self.refusals = 0
        self.unusable = ""  # why the picked backend cannot go on; the run then stops
        self._extra_usage: set[str] = set()
        self.deadline: float | None = None
        self._chat: dict[str, dict] = {}  # what each backend is told about its model, asked for once
        self._sleep = sleep or self.stopped.wait

    def _charged_extra(self, backend: str, session_id: str) -> None:
        """The plan's allowance is used up and this account pays for more: go on, but tell the user."""
        with self._lock:
            if backend in self._extra_usage:
                return
            self._extra_usage.add(backend)
        self.store.record_extra_usage({"backend": backend, "session_id": session_id})
        logger.warning("%s", extra_usage_notice({"backend": backend}))

    @property
    def over(self) -> bool:
        """No agent will run any more."""
        return self.stopped.is_set() or self.agents_over.is_set()

    def _charge(self, usage: dict) -> None:
        """Add one answer of a cloud API to the bill of this run."""
        limit = self.cfg.cost_limit
        with self._lock:
            self.spent += prices.cost(self.cfg.price, usage)
            self.input_tokens += usage.get("prompt_tokens") or 0
            self.cached_tokens += usage.get("cached_tokens") or 0
            reached = bool(limit) and self.spent >= limit
            first = reached and not self.agents_over.is_set()
            if first:
                self._end_agents("the cost limit was reached")
            detail = {"model": self.cfg.chat.model, "url": self.cfg.chat.base_url,
                      "dollars": round(self.spent, 6), "input_tokens": self.input_tokens, "cached_tokens": self.cached_tokens, "limit": limit, "reached": reached, "prices_of": self.cfg.price_date}
            self.store.record_cost(detail)
        if first:
            self.store.emit("cost_limit_reached", **detail)
            logger.warning("%s", cost_notice(detail))

    def _refused(self, result: SessionResult, subject: str, *, counted: bool = True) -> None:
        """``counted`` is off for triage: a crash nobody may review says nothing about the other agents' work."""
        with self._lock:
            self.refusals += counted
            reached = self.refusals >= constants.MAX_REFUSALS
            if reached and not self.agents_over.is_set():
                self._end_agents(f"the provider refused {self.refusals} sessions for security reasons")
            detail = {"backend": result.backend, "role": result.role, "subject": subject, "session_id": result.session_id,
                      "message": result.error or result.final_text, "count": self.refusals, "counted": counted,
                      "limit": constants.MAX_REFUSALS, "reached": reached}
            self.store.record_refusal(detail)
        logger.warning("%s", refusal_notice(detail))

    def _end_agents(self, reason: str) -> None:
        self.over_reason = reason
        self.agents_over.set()

    def run(self, role: str, *, scope: str, system: str, task: str, tools: tuple[str, ...], ctx: dict,
            session_root: Path, subject: str = "", deadline: float | None = None,
            min_runtime: float = 0.0, time_limit_s: float = 0.0,
            conversation: Conversation | None = None) -> SessionResult:
        """Run one session of ``role`` as soon as one of the ``max_agents`` places is free.

        ``conversation`` keeps the chat for later sessions. Once started it stays on its
        backend and model.

        ``min_runtime`` is the shortest session worth starting.

        ``time_limit_s`` overrides the role's configured timeout, for a caller whose
        stage is shorter than that timeout was written for.
        """
        rc = self.cfg.roles[role]
        if self.deadline is not None:
            deadline = min(deadline, self.deadline) if deadline is not None else self.deadline
        limit = int(time_limit_s) if time_limit_s else rc.timeout_s
        started = conversation is not None and conversation.started
        backend = conversation.backend if started else rc.backend
        backoff = float(constants.RATE_LIMIT_BACKOFF_S)
        last: SessionResult | None = None
        while not self.over:
            if (limited := self._limited_until.get(backend, 0.0) - self._now()) > 0:
                wait = min(limited, constants.RATE_LIMIT_BACKOFF_MAX_S)
                if deadline is not None:
                    wait = min(wait, deadline - self._now() - 1)
                if wait <= 0:
                    break
                logger.warning("%s is rate limited; waiting %.0fs (role %s)", backend, wait, role)
                self._sleep(wait)
                continue
            if deadline is not None and deadline - self._now() < max(1.0, min_runtime):
                return SessionResult("", role, backend, "skipped",
                                     error="not enough time left to start")
            if not self._slots.acquire(timeout=SLOT_POLL_S):
                continue
            try:
                chat_options = self._chat_options(backend)
                session = self._make(
                    role=role, backend=backend, session_root=session_root, system_prompt=system,
                    task_prompt=task, tools=tools, ctx={**ctx, "session_deadline": deadline},
                    tool_python=self.tool_python,
                    model=conversation.model if started else "",
                    daybreak=self.cfg.codex_daybreak and backend == "codex",
                    timeout_s=self._timeout(limit, deadline), max_turns=rc.max_turns,
                    stop_event=_AnyOf(self.stopped, self.agents_over),
                    **({"chat_config": chat_options} if chat_options else {}),
                    **({"conversation": conversation} if conversation is not None else {}),
                )
                self.store.start_session(session.session_id, role, backend, scope, subject, str(session.dir))
                session.on_extra_usage = lambda b=backend, sid=session.session_id: self._charged_extra(b, sid)
                if BACKENDS[backend].paid_by_use:
                    session.on_usage = self._charge
                session.on_spawn = lambda pid, sid=session.session_id: self.store.record_session_process(sid, pid)
                try:
                    last = session.run()
                except BaseException as exc:
                    self.store.record_session(SessionResult(session.session_id, role, backend, "error",
                        error=f"{type(exc).__name__}: {exc}", session_dir=str(session.dir)), scope, subject)
                    raise
            finally:
                self._slots.release()
            self.store.record_session(last, scope, subject)
            if last.status == "rate_limited":
                self._limited_until[backend] = self._now() + backoff
                backoff *= 2
                continue
            if last.status == "auth_error":
                self.unusable = f"{backend} cannot be used as picked: {last.error}"
                logger.error("%s; stopping, because no other model may take over", self.unusable)
                self.stopped.set()
                return last
            if last.status == "content_filtered":
                self._refused(last, subject, counted=scope != "triage")
            return last
        if last is None:
            last = (SessionResult("", role, backend, "cancelled", error=f"no session ran ({self.over_reason})")
                    if self.agents_over.is_set() else
                    SessionResult("", role, backend, "error", error="no session ran (stopped or out of time)"))
        return last

    def _chat_options(self, backend: str) -> dict:
        with self._lock:
            if backend not in self._chat:
                self._chat[backend] = BACKENDS[backend].chat(self.cfg.chat)
            return dict(self._chat[backend])

    def _timeout(self, timeout_s: int, deadline: float | None) -> int:
        if deadline is None:
            return timeout_s
        return max(0, min(timeout_s, int(deadline - self._now())))
