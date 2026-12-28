"""The agent pool: one backend per role and never another, rate limits, content filters, caps."""

from __future__ import annotations

import threading
import time
import uuid
from pathlib import Path

import pytest

from fbv3.common import constants
from fbv3.common.config import AgentsConfig, RoleConfig
from fbv3.common.display import refusal_notice
from fbv3.llm.pool import AgentPool
from fbv3.llm.session import Conversation, SessionResult


def role(backend):
    return RoleConfig(backend, 1200, 60)


class RecordingStore:
    def __init__(self):
        self.recorded = []
        self.started = []
        self.refusal = None

    def record_refusal(self, detail):
        self.refusal = detail

    def record_extra_usage(self, detail):
        self.extra = [*getattr(self, "extra", []), detail]

    def start_session(self, *args):
        self.started.append(args)

    def record_session_process(self, *args):
        pass

    def record_session(self, result, scope, subject=""):
        self.recorded.append((result.role, result.backend, result.status, scope, subject))


class FakeSession:
    """A session whose outcome is scripted per (role, backend)."""

    script: dict = {}
    calls: list = []
    concurrent = 0
    peak = 0
    _lock = threading.Lock()

    def __init__(self, **kw):
        self.kw = kw
        self.session_id = uuid.uuid4().hex
        self.dir = Path(kw["session_root"]) / self.session_id

    def run(self):
        role, backend = self.kw["role"], self.kw["backend"]
        with FakeSession._lock:
            FakeSession.calls.append((role, backend))
            FakeSession.concurrent += 1
            FakeSession.peak = max(FakeSession.peak, FakeSession.concurrent)
        try:
            outcomes = FakeSession.script.get((role, backend)) or ["completed"]
            n = sum(1 for c in FakeSession.calls if c == (role, backend)) - 1
            status = outcomes[min(n, len(outcomes) - 1)]
            return SessionResult(self.session_id, role, backend, status)
        finally:
            with FakeSession._lock:
                FakeSession.concurrent -= 1


@pytest.fixture(autouse=True)
def _reset():
    FakeSession.script, FakeSession.calls = {}, []
    FakeSession.concurrent = FakeSession.peak = 0


class Clock:
    """A fake monotonic clock a stubbed sleep advances, so backoff is instant."""

    def __init__(self):
        self.t = 1000.0

    def __call__(self) -> float:
        return self.t

    def sleep(self, seconds: float) -> None:
        self.t += seconds


def pool(**cfg_kw) -> tuple[AgentPool, RecordingStore]:
    cfg = AgentsConfig(roles={"finder": role("codex"), "poc": role("claude")}, **cfg_kw)
    store = RecordingStore()
    clock = Clock()
    p = AgentPool(cfg, store, session_factory=FakeSession, sleep=clock.sleep, clock=clock)
    p.clock = clock
    return p, store


def go(p: AgentPool, role="finder", scope="directed", **kw):
    return p.run(role, scope=scope, system="s", task="t", tools=("exec",), ctx={},
                 session_root="/tmp", **kw)


def test_the_role_decides_the_backend():
    p, store = pool()
    assert go(p).backend == "codex"
    assert go(p, role="poc").backend == "claude"
    assert [r[:3] for r in store.recorded] == [("finder", "codex", "completed"),
                                               ("poc", "claude", "completed")]


def test_daybreak_only_reaches_codex_sessions():
    p, _ = pool(codex_daybreak=True)
    created = []
    def factory(**kwargs):
        created.append(kwargs)
        return FakeSession(**kwargs)
    p._make = factory
    go(p)
    go(p, role="poc")
    assert [item["daybreak"] for item in created] == [True, False]


def test_a_refused_session_is_not_tried_again_and_the_others_go_on():
    p, store = pool()
    FakeSession.script = {("finder", "codex"): ["content_filtered"]}
    assert go(p, subject="parse/f").status == "content_filtered"
    assert FakeSession.calls == [("finder", "codex")] and store.recorded[0][2] == "content_filtered"
    assert {k: store.refusal[k] for k in ("backend", "subject", "count", "reached")} == {
        "backend": "codex", "subject": "parse/f", "count": 1, "reached": False}
    assert not p.over and go(p, role="poc").status == "completed"


def test_refusals_in_triage_do_not_end_the_other_agents():
    p, store = pool()
    FakeSession.script = {("finder", "codex"): ["content_filtered"]}
    for _ in range(constants.MAX_REFUSALS + 1):
        assert go(p, scope="triage", subject="crash-1").status == "content_filtered"
    assert not p.over and p.refusals == 0 and store.refusal["subject"] == "crash-1" and not store.refusal["reached"]
    assert "left for a person" in refusal_notice(store.refusal) and " of 5" not in refusal_notice(store.refusal)


def test_too_many_refusals_end_the_agents_but_not_the_run():
    p, store = pool()
    FakeSession.script = {("finder", "codex"): ["content_filtered"]}
    for number in range(constants.MAX_REFUSALS):
        assert not p.over and go(p).status == "content_filtered"
    assert p.agents_over.is_set() and not p.stopped.is_set() and store.refusal["reached"]
    after = go(p, role="poc")
    assert after.status == "cancelled" and "refused 5 sessions" in after.error
    assert len(FakeSession.calls) == constants.MAX_REFUSALS


@pytest.mark.parametrize("status", ["rate_limited", "error", "auth_error", "timeout"])
def test_nothing_ever_moves_a_role_to_another_backend(status):
    """The user picked who gets paid. Whatever goes wrong, the other subscription stays untouched."""
    p, _ = pool()
    FakeSession.script = {("finder", "codex"): [status]}
    assert go(p, deadline=p.clock() + 2000).status == status
    assert {backend for _, backend in FakeSession.calls} == {"codex"}


def test_a_rate_limit_is_waited_out():
    p, _ = pool()
    FakeSession.script = {("finder", "codex"): ["rate_limited", "rate_limited", "completed"]}
    assert go(p).status == "completed"
    assert p.clock() == 1000.0 + 300 + 600


def test_a_session_that_would_be_billed_elsewhere_stops_the_run():
    p, _ = pool()
    FakeSession.script = {("finder", "codex"): ["auth_error"]}
    go(p)
    assert p.stopped.is_set() and "codex cannot be used as picked" in p.unusable


def test_extra_charges_are_reported_once_and_work_goes_on(caplog):
    p, store = pool()

    class Charged(FakeSession):
        def run(self):
            self.on_extra_usage()
            return super().run()

    p._make = Charged
    assert go(p, role="poc").status == go(p, role="poc").status == "completed"
    assert [item["backend"] for item in store.extra] == ["claude"]
    assert caplog.text.count("EXTRA CHARGES") == 1 and not p.stopped.is_set()


def test_waiting_stops_at_the_deadline_when_the_backend_is_limited():
    p, _ = pool()
    FakeSession.script = {("finder", "codex"): ["rate_limited"]}
    res = go(p, deadline=p.clock() + 60)
    assert res.status == "rate_limited"
    assert p.clock() <= 1000.0 + 60  # it waited, but not past the deadline


def test_whole_run_deadline_also_limits_a_role_without_its_own_deadline():
    p, _ = pool()
    p.deadline = p.clock() + 10
    FakeSession.script = {("finder", "codex"): ["rate_limited"]}
    assert go(p).status == "rate_limited"
    assert p.clock() <= 1010


def test_a_stopped_pool_runs_nothing():
    p, _ = pool()
    p.stopped.set()
    res = go(p)
    assert res.status == "error" and FakeSession.calls == []


def test_an_error_after_real_work_is_returned_as_is():
    """It did something; its partial submissions are on disk, so do not pay twice."""
    p, _ = pool()

    class Worked(FakeSession):
        def run(self):
            res = super().run()
            res.turns = 3
            return res

    p._make = Worked
    FakeSession.script = {("finder", "codex"): ["error"]}
    res = go(p)
    assert res.status == "error" and res.backend == "codex"
    assert len(FakeSession.calls) == 1




def test_a_session_with_time_to_spare_still_runs():
    p, _ = pool()
    res = go(p, role="finder", deadline=p.clock() + 3600, min_runtime=300)
    assert res.status == "completed"




def test_an_expired_deadline_never_starts_a_session():
    p, _ = pool()
    assert go(p, deadline=p.clock()).status == "skipped"
    assert FakeSession.calls == []




class SlowSession(FakeSession):
    def run(self):
        with FakeSession._lock:
            FakeSession.concurrent += 1
            FakeSession.peak = max(FakeSession.peak, FakeSession.concurrent)
        time.sleep(0.1)
        with FakeSession._lock:
            FakeSession.concurrent -= 1
        return SessionResult(self.session_id, self.kw["role"], self.kw["backend"], "completed")


def _small_pool(max_agents):
    cfg = AgentsConfig(roles={"finder": role("local"), "poc": role("claude")}, max_agents=max_agents)
    return AgentPool(cfg, RecordingStore(), session_factory=SlowSession)


def _run_together(p, role, count=4):
    threads = [threading.Thread(target=lambda: go(p, role=role)) for _ in range(count)]
    [t.start() for t in threads]
    [t.join(10) for t in threads]
    assert not any(t.is_alive() for t in threads)
    return FakeSession.peak


@pytest.mark.parametrize("name", ["finder", "poc"])
def test_no_more_sessions_run_together_than_max_agents(name):
    assert _run_together(_small_pool(1), name) == 1


def test_max_agents_counts_sessions_of_every_backend_together():
    p = _small_pool(2)
    threads = [threading.Thread(target=lambda n=n: go(p, role=n)) for n in ("finder", "poc") * 3]
    [t.start() for t in threads]
    [t.join(10) for t in threads]
    assert FakeSession.peak == 2


def test_stopping_the_pool_ends_the_wait_for_a_free_place():
    p = _small_pool(1)
    p._slots.acquire()
    results = []
    waiter = threading.Thread(target=lambda: results.append(go(p)))
    try:
        waiter.start()
        time.sleep(0.2)
        p.stopped.set()
        waiter.join(5)
        assert not waiter.is_alive() and len(results) == 1 and FakeSession.calls == []
    finally:
        p._slots.release()


def test_a_started_conversation_stays_on_its_backend_and_never_falls_back():
    p, _ = pool()
    FakeSession.script = {("finder", "claude"): ["error"]}
    chat = Conversation(backend="claude", model="opus", history_id="chat-1", work_dir="/tmp/w")
    result = go(p, conversation=chat)
    assert result.backend == "claude" and {backend for _, backend in FakeSession.calls} == {"claude"}


@pytest.mark.parametrize("configured,reported,expected", [(0, 131072, 131072), (0, None, 16384), (32768, 131072, 32768)])
def test_local_sessions_fill_the_servers_context_unless_a_limit_is_set(monkeypatch, configured, reported, expected):
    from fbv3.common.config import ChatModelConfig
    from fbv3.llm import local
    asked = []
    monkeypatch.setattr(local, "server_info", lambda url: asked.append(url) or (
        {"context_tokens": reported} if reported else {}))
    cfg = AgentsConfig(roles={"finder": role("local")}, chat=ChatModelConfig(context_tokens=configured))
    p = AgentPool(cfg, RecordingStore(), session_factory=FakeSession)
    created = []
    p._make = lambda **kwargs: created.append(kwargs) or FakeSession(**kwargs)
    go(p)
    go(p)
    assert [item["chat_config"]["context_tokens"] for item in created] == [expected] * 2
    assert len(asked) == (0 if configured else 1)
