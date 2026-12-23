"""The agent pool: backend choice, fallback, rate limits, content filters, caps."""

from __future__ import annotations

import threading
import time
import uuid
from pathlib import Path

import pytest

from fbv3.config import AgentsConfig, RoleConfig
from fbv3.runtime.pool import AgentPool
from fbv3.runtime.session import Conversation, SessionResult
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




def test_a_session_with_time_to_spare_still_runs():
    p, _ = pool()
    res = go(p, role="finder", deadline=p.clock() + 3600, min_runtime=300)
    assert res.status == "completed"




def test_an_expired_deadline_never_starts_a_session():
    p, _ = pool()
    assert go(p, deadline=p.clock()).status == "skipped"
    assert FakeSession.calls == []




def test_a_stage_can_cancel_its_work_without_stopping_the_pool():
    p, _ = pool()
    stage_stop = threading.Event()
    stage_stop.set()
    assert go(p, cancel_event=stage_stop).status == "skipped"
    assert not p.stopped.is_set() and FakeSession.calls == []
    assert go(p).status == "completed"


class SlowSession(FakeSession):
    def run(self):
        with FakeSession._lock:
            FakeSession.concurrent += 1
            FakeSession.peak = max(FakeSession.peak, FakeSession.concurrent)
        time.sleep(0.1)
        with FakeSession._lock:
            FakeSession.concurrent -= 1
        return SessionResult(self.session_id, self.kw["role"], self.kw["backend"], "completed")


def _local_pool(concurrency):
    from fbv3.config import LocalModelConfig
    cfg = AgentsConfig(roles={"finder": RoleConfig("local"), "poc": RoleConfig("claude")},
                       local=LocalModelConfig(concurrency=concurrency), fallback=False)
    return AgentPool(cfg, RecordingStore(), session_factory=SlowSession)


def _run_together(p, role, count=4):
    threads = [threading.Thread(target=lambda: go(p, role=role)) for _ in range(count)]
    [t.start() for t in threads]
    [t.join(10) for t in threads]
    assert not any(t.is_alive() for t in threads)
    return FakeSession.peak


def test_a_local_model_answers_only_as_many_sessions_as_its_server_has_slots():
    assert _run_together(_local_pool(1), "finder") == 1


def test_more_local_slots_let_that_many_sessions_run_together():
    assert _run_together(_local_pool(2), "finder") == 2


def test_zero_local_slots_setting_disables_the_pool_limit():
    assert _run_together(_local_pool(0), "finder") == 4


def test_the_subscription_backends_have_no_such_limit():
    assert _run_together(_local_pool(1), "poc") >= 3


def test_the_server_slot_count_is_not_passed_on_to_the_model_session():
    p = _local_pool(1)
    seen = []
    p._make = lambda **kw: seen.append(kw) or SlowSession(**kw)
    go(p)
    assert "concurrency" not in seen[0]["local_config"]


def test_stopping_the_pool_ends_the_wait_for_a_local_slot():
    p = _local_pool(1)
    p._local.acquire()
    results = []
    waiter = threading.Thread(target=lambda: results.append(go(p)))
    try:
        waiter.start()
        time.sleep(0.2)
        p.stopped.set()
        waiter.join(5)
        assert not waiter.is_alive() and len(results) == 1 and FakeSession.calls == []
    finally:
        p._local.release()


def test_a_started_conversation_stays_on_its_backend_and_never_falls_back():
    p, _ = pool()
    FakeSession.script = {("finder", "claude"): ["error"]}
    chat = Conversation(backend="claude", model="opus", history_id="chat-1", work_dir="/tmp/w")
    result = go(p, conversation=chat)
    assert result.backend == "claude" and {backend for _, backend in FakeSession.calls} == {"claude"}


@pytest.mark.parametrize("configured,reported,expected", [(0, 131072, 131072), (0, None, 16384), (32768, 131072, 32768)])
def test_local_sessions_fill_the_servers_context_unless_a_limit_is_set(monkeypatch, configured, reported, expected):
    from fbv3.config import LocalModelConfig
    from fbv3.runtime import local_api
    asked = []
    monkeypatch.setattr(local_api, "server_info", lambda url: asked.append(url) or (
        {"context_tokens": reported} if reported else {}))
    cfg = AgentsConfig(roles={"finder": RoleConfig("local")}, local=LocalModelConfig(context_tokens=configured))
    p = AgentPool(cfg, RecordingStore(), session_factory=FakeSession)
    created = []
    p._make = lambda **kwargs: created.append(kwargs) or FakeSession(**kwargs)
    go(p)
    go(p)
    assert [item["local_config"]["context_tokens"] for item in created] == [expected] * 2
    assert len(asked) == (0 if configured else 1)
