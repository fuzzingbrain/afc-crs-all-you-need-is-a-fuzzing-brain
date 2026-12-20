"""Smoke runs together, bounded by memory: the plan, the admission, the container, the stage."""
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from fbv3.config import Task
from fbv3.harness import smoke_pool
from fbv3.harness.smoke_pool import Admission, SmokePlan, plan


def task(**harness):
    return Task.from_dict({"name": "t", "project": "p", "builder_image": "img", "stages": ["harness"],
                           "lgs": [{"entry_functions": ["f"]}], "harness": harness,
                           "directed": {"rss_limit_mb": 1800, "fuzzer_cpus": 1}})


def test_the_cap_gives_each_smoke_the_rss_limit_it_has_alone():
    p = plan(task(), 5, available_mb=lambda: 40000, engine_mb=lambda: 50000)
    assert p.cap_mb == 2400  # 1800 / 0.75, so docker.rss_limit still allows 1800


@pytest.mark.parametrize("available,engine,expected,why", [
    (40000, 50000, 8, "memory"),     # half of 40000 = 20000 -> 8 caps of 2400
    (10000, 50000, 2, "memory"),     # a loaded host gets fewer
    (60000, 20000, 4, "memory"),     # the engine's own limit counts too
    (None, None, 1, "memory"),       # nothing known: one at a time, as before
    (1000, 1000, 1, "memory"),       # never below one
])
def test_the_slots_follow_the_memory_the_host_can_give(available, engine, expected, why, monkeypatch):
    monkeypatch.setattr(smoke_pool.os, "cpu_count", lambda: 64)
    p = plan(task(smoke_parallelism=50), 50, available_mb=lambda: available, engine_mb=lambda: engine)
    assert p.slots == expected and p.limited_by == why


def test_the_other_limits_apply_too(monkeypatch):
    monkeypatch.setattr(smoke_pool.os, "cpu_count", lambda: 64)
    rich = dict(available_mb=lambda: 400000, engine_mb=lambda: 400000)
    assert plan(task(smoke_parallelism=3), 20, **rich).limited_by == "parallelism"
    assert plan(task(smoke_parallelism=10), 4, **rich).slots == 4
    monkeypatch.setattr(smoke_pool.os, "cpu_count", lambda: 2)
    assert plan(task(smoke_parallelism=10), 20, **rich) .limited_by == "cpus"


def test_an_explicit_memory_budget_replaces_the_host_estimate(monkeypatch):
    monkeypatch.setattr(smoke_pool.os, "cpu_count", lambda: 64)
    p = plan(task(smoke_memory_mb=7300, smoke_parallelism=20), 20, available_mb=lambda: 999999, engine_mb=lambda: 999999)
    assert p.budget_mb == 7300 and p.slots == 3


def test_the_small_profile_runs_one_smoke_at_a_time(monkeypatch):
    monkeypatch.setenv("FBV3_RESOURCE_PROFILE", "small")
    value = Task.from_dict({"name": "t", "project": "p", "builder_image": "img", "stages": ["harness"], "lgs": [{"entry_functions": ["f"]}]})
    assert value.harness.smoke_parallelism == 1


def _plan(slots=4, cap=1000, budget=3500):
    return SmokePlan(slots=slots, cap_mb=cap, cpus=1.0, budget_mb=budget, limited_by="memory")


def _run_many(admission, count, hold=0.05):
    lock, running, peak = threading.Lock(), [0], [0]
    def one():
        with admission.slot():
            with lock:
                running[0] += 1
                peak[0] = max(peak[0], running[0])
            time.sleep(hold)
            with lock:
                running[0] -= 1
    threads = [threading.Thread(target=one) for _ in range(count)]
    [t.start() for t in threads]
    [t.join(10) for t in threads]
    assert not any(t.is_alive() for t in threads)
    return peak[0]


def test_admission_never_lets_the_caps_add_up_past_the_budget():
    # 3500 MB budget, 1000 MB caps: three at a time, never four
    assert _run_many(Admission(_plan(), available_mb=lambda: None), 10) == 3


def test_admission_waits_while_the_host_is_short_of_memory_and_resumes_when_it_recovers(monkeypatch):
    free = [1000]  # far below cap + margin
    admission = Admission(_plan(budget=100000), available_mb=lambda: free[0], margin_mb=500)
    monkeypatch.setattr(smoke_pool, "POLL_S", 0.02)
    started = []
    def one():
        with admission.slot():
            started.append(time.monotonic())
            time.sleep(0.3)
    first = threading.Thread(target=one); first.start()
    time.sleep(0.1)
    second = threading.Thread(target=one); second.start()
    time.sleep(0.15)
    assert len(started) == 1  # the first ran alone; the second is held back by the host check
    free[0] = 50000
    first.join(5); second.join(5)
    assert len(started) == 2 and admission.waited == 1


def test_admission_always_lets_one_run_even_on_a_starved_host():
    assert _run_many(Admission(_plan(budget=10), available_mb=lambda: 1), 3, hold=0.01) == 1


def test_a_stopped_run_does_not_wait_for_memory():
    stop = threading.Event()
    admission = Admission(_plan(budget=1000), stopped=stop, available_mb=lambda: None)
    with admission.slot():
        stop.set()
        done = threading.Event()
        def other():
            with admission.slot():
                done.set()
        thread = threading.Thread(target=other); thread.start()
        assert done.wait(5)
    thread.join(5)


def test_the_container_has_its_own_memory_cap_and_a_read_only_workspace(tmp_path, monkeypatch):
    from fbv3.sandbox import docker
    ws = SimpleNamespace(container="fbv3-ws-x", root=tmp_path, extra_mounts=[])
    (tmp_path / "logs").mkdir(); (tmp_path / "src").mkdir()
    seen = {}
    monkeypatch.setattr(docker, "run", lambda argv, **kw: SimpleNamespace(returncode=0, stdout=b"sha256:" + b"a" * 64 + b"\n", stderr=b""))
    def container(argv, **kw):
        seen["argv"] = argv
        return SimpleNamespace(returncode=0, stdout=b"ok", stderr=b"")
    monkeypatch.setattr(docker, "run_container", container)
    runner = smoke_pool.container_runner(ws, _plan(cap=2400), run_id="r1", env={"ASAN_OPTIONS": "x"}, pids=512)
    assert runner("echo hi", 60) == (0, "ok")
    argv = " ".join(seen["argv"])
    assert "--memory=2400m" in argv and "--memory-swap=2400m" in argv and "--network none" in argv
    assert "fbv3.kind=smoke" in argv and "fbv3.run=r1" in argv and "ASAN_OPTIONS=x" in argv
    mounts = [a for a in seen["argv"] if a.startswith("type=bind")]
    assert any("target=/ws,readonly" in m for m in mounts)
    assert any("target=/ws/logs" in m and "readonly" not in m for m in mounts)
    assert seen["argv"][-3:] == ["sha256:" + "a" * 64, "-lc", "echo hi"]


def test_the_stage_smokes_together_within_the_plan_and_one_by_one_when_the_plan_is_one(tmp_path, monkeypatch):
    from test_harness_pipeline import make
    from test_batch_harness import _work
    from fbv3.harness.batch import BatchStage
    stage, pool, store, ws, _ = make(tmp_path, monkeypatch)
    batch_stage = BatchStage(stage)
    lock, running, peak, runners = threading.Lock(), [0], [0], []
    def smoke(work, *, runner=None, memory_mb=None):
        runners.append((runner is not None, memory_mb))
        with lock:
            running[0] += 1
            peak[0] = max(peak[0], running[0])
        time.sleep(0.05)
        with lock:
            running[0] -= 1
    monkeypatch.setattr(batch_stage, "smoke", smoke)
    monkeypatch.setattr(smoke_pool, "container_runner", lambda *a, **k: object())
    monkeypatch.setattr(smoke_pool, "plan", lambda task, count: SmokePlan(3, 2400, 1.0, 8000, "memory"))
    batch_stage.smoke_all(_work("a", "b", "c", "d", "e", "f"))
    assert peak[0] == 3 and all(r == (True, 2400) for r in runners)
    runners.clear(); peak[0] = 0
    monkeypatch.setattr(smoke_pool, "plan", lambda task, count: SmokePlan(1, 2400, 1.0, 2400, "memory"))
    batch_stage.smoke_all(_work("a", "b", "c"))
    assert peak[0] == 1 and all(r == (False, None) for r in runners)
    events = [__import__("json").loads(l) for l in store.events.read_text().splitlines()]
    assert [e["slots"] for e in events if e["event"] == "harness_smoke"] == [3, 1]
