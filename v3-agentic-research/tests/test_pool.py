"""The agent pool: backend choice, fallback, rate limits, content filters, caps."""

from __future__ import annotations

import threading
import uuid
from pathlib import Path

import pytest

from fbv3.config import AgentsConfig, RoleConfig
from fbv3.runtime.pool import AgentPool
from fbv3.runtime.session import SessionResult
from fbv3.budget import ProviderRefusal


class RecordingStore:
    def __init__(self):
        self.recorded = []
        self.started = []
        self.refusal = None

    def record_refusal(self, detail):
        self.refusal = detail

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
    cfg = AgentsConfig(roles={"finder": RoleConfig("codex"), "poc": RoleConfig("claude")}, **cfg_kw)
    store = RecordingStore()
    clock = Clock()
    p = AgentPool(cfg, store, session_factory=FakeSession, sleep=clock.sleep, clock=clock)
    p.clock = clock
    return p, store


def go(p: AgentPool, role="finder", **kw):
    return p.run(role, scope="directed", system="s", task="t", tools=("exec",), ctx={},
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


def test_a_content_filter_stops_the_whole_pool_without_fallback():
    p, store = pool()
    FakeSession.script = {("finder", "codex"): ["content_filtered"]}
    cleaned = []
    p.on_refusal = lambda: cleaned.append(True)
    with pytest.raises(ProviderRefusal, match="codex / finder"):
        go(p)
    assert p.stopped.is_set() and cleaned == [True]
    assert store.refusal["backend"] == "codex"
    assert FakeSession.calls == [("finder", "codex")]
    go(p, role="poc")
    assert FakeSession.calls == [("finder", "codex")]
    assert store.recorded[0][2] == "content_filtered"


def test_a_role_refused_by_both_backends_gives_up():
    p, _ = pool()
    FakeSession.script = {("finder", "codex"): ["content_filtered"],
                          ("finder", "claude"): ["content_filtered"]}
    with pytest.raises(ProviderRefusal):
        go(p)
    assert len(FakeSession.calls) == 1


def test_repeated_role_failure_temporarily_prefers_a_working_fallback():
    p, _ = pool(role_failure_backoff_s=90)
    FakeSession.script = {("finder", "codex"): ["error"]}
    assert go(p).backend == "claude"
    assert go(p).backend == "claude"
    assert FakeSession.calls.count(("finder", "codex")) == 1
    p.clock.sleep(90)
    assert go(p).backend == "claude"
    assert FakeSession.calls.count(("finder", "codex")) == 2


def test_role_failure_preference_never_blocks_the_only_available_backend():
    p, _ = pool()
    FakeSession.script = {("finder", "codex"): ["error", "completed"]}
    assert go(p).backend == "claude"
    p._limited_until["claude"] = p.clock() + 300
    assert go(p).backend == "codex"
    assert ("finder", "codex") not in p._role_failed_until


def test_zero_role_backoff_and_disabled_fallback_preserve_backend_choice():
    p, _ = pool(role_failure_backoff_s=0)
    FakeSession.script = {("finder", "codex"): ["error"]}
    go(p)
    go(p)
    assert FakeSession.calls.count(("finder", "codex")) == 2
    p, _ = pool(fallback=False)
    assert go(p).backend == "codex"


def test_a_rate_limit_falls_back_then_the_backend_is_held_out():
    p, _ = pool()
    FakeSession.script = {("finder", "codex"): ["rate_limited"]}
    assert go(p).backend == "claude"
    FakeSession.calls.clear()
    assert go(p).backend == "claude"  # codex is still inside its backoff window


def test_waiting_stops_at_the_deadline_when_everything_is_limited():
    p, _ = pool()
    FakeSession.script = {("finder", "codex"): ["rate_limited"], ("finder", "claude"): ["rate_limited"]}
    res = go(p, deadline=p.clock() + 60)
    assert res.status == "rate_limited"
    assert p.clock() <= 1000.0 + 60  # it waited, but not past the deadline


def test_whole_run_deadline_also_limits_a_role_without_its_own_deadline():
    p, _ = pool()
    p.deadline = p.clock() + 10
    FakeSession.script = {("finder", "codex"): ["rate_limited"], ("finder", "claude"): ["rate_limited"]}
    assert go(p).status == "rate_limited"
    assert p.clock() <= 1010


def test_without_fallback_the_same_backend_is_retried_after_the_backoff():
    p, _ = pool(fallback=False)
    FakeSession.script = {("finder", "codex"): ["rate_limited", "completed"]}
    assert go(p).status == "completed"
    assert {c[1] for c in FakeSession.calls} == {"codex"}
    assert p.clock() == 1000.0 + 300  # one backoff window was waited out


def test_max_sessions_bounds_concurrency():
    p, _ = pool(max_sessions=2)
    threads = [threading.Thread(target=go, args=(p,)) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert FakeSession.peak <= 2
    assert len(FakeSession.calls) == 6


def test_alternate_roles_switch_backend_each_session():
    p, _ = pool(alternate=("finder",))
    assert [go(p).backend for _ in range(4)] == ["claude", "codex", "claude", "codex"]


def test_a_stopped_pool_runs_nothing():
    p, _ = pool()
    p.stopped.set()
    res = go(p)
    assert res.status == "error" and FakeSession.calls == []


def test_a_session_that_dies_before_its_first_turn_moves_backend():
    """A service-side gate or a crashed CLI must not lose the step."""
    p, _ = pool()
    FakeSession.script = {("finder", "codex"): ["error"]}
    res = go(p)
    assert res.status == "completed" and res.backend == "claude"
    assert FakeSession.calls == [("finder", "codex"), ("finder", "claude")]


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


def test_time_is_rechecked_after_the_slot_is_granted():
    """A caller with time when it queued can have none left when a long session ahead
    of it finishes: a finder once waited out a 657s breaker and then ran 30 seconds."""
    p, store = pool()
    clock = p.clock
    deadline = clock() + 500

    def slow(self):
        clock.t += 480  # a long session ahead of us burns most of the budget
        return SessionResult("slow", "poc", "claude", "completed")

    p._make = lambda **kw: type("S", (), {"run": slow, "session_id": "slow", "dir": Path("/tmp/slow")})()
    go(p, role="poc", deadline=deadline)
    res = go(p, role="finder", deadline=deadline, min_runtime=300)
    assert res.status == "skipped" and "not enough time" in res.error


def test_a_session_with_time_to_spare_still_runs():
    p, _ = pool()
    res = go(p, role="finder", deadline=p.clock() + 3600, min_runtime=300)
    assert res.status == "completed"


def test_the_timeout_is_recomputed_after_waiting_for_a_slot():
    p, _ = pool()
    deadline = p.clock() + 100
    entered = threading.Event()
    release = threading.Event()
    seen = []

    class Blocking(FakeSession):
        def run(self):
            if self.kw["role"] == "poc":
                entered.set()
                assert release.wait(2)
            else:
                seen.append(self.kw["timeout_s"])
            return super().run()

    p._make = Blocking
    first = threading.Thread(target=lambda: go(p, role="poc"))
    second = threading.Thread(target=lambda: go(p, deadline=deadline, min_runtime=10))
    first.start()
    assert entered.wait(2)
    slots = p._slots
    waiting = threading.Event()

    class ObservedSlots:
        def acquire(self, **kw):
            waiting.set()
            return slots.acquire(**kw)

        def release(self):
            return slots.release()

    p._slots = ObservedSlots()
    second.start()
    assert waiting.wait(2)
    p.clock.t += 80
    release.set()
    first.join(2)
    second.join(2)
    assert not first.is_alive() and not second.is_alive()
    assert seen == [20]


def test_an_expired_deadline_never_starts_a_session():
    p, _ = pool()
    assert go(p, deadline=p.clock()).status == "skipped"
    assert FakeSession.calls == []


def test_stopping_the_pool_interrupts_a_slot_wait():
    p, _ = pool()
    p._slots.acquire()
    results = []
    waiter = threading.Thread(target=lambda: results.append(go(p)))
    try:
        waiter.start()
        p.stopped.set()
        waiter.join(2)
        assert not waiter.is_alive()
        assert len(results) == 1 and FakeSession.calls == []
    finally:
        p._slots.release()


def test_a_stage_can_cancel_its_work_without_stopping_the_pool():
    p, _ = pool()
    stage_stop = threading.Event()
    stage_stop.set()
    assert go(p, cancel_event=stage_stop).status == "skipped"
    assert not p.stopped.is_set() and FakeSession.calls == []
    assert go(p).status == "completed"
