"""The report consumer drains durable discoveries independently of fuzzing."""

import threading
import time
from types import SimpleNamespace

import pytest

from fbv3.triage import triage
from fbv3.common.time_limit import TimeLimitReached, StageIncomplete
from fbv3.common.store import Store
from fbv3.triage.triage_worker import TriageWorker
from harness_helpers import PoolState, finished


def worker(store, *, stopped=None, deadline=None, rules_ready=None):
    task = SimpleNamespace(triage=SimpleNamespace(enabled=True))
    pool = PoolState(stopped, deadline)
    if rules_ready is None:
        rules_ready = threading.Event()
        rules_ready.set()
    return TriageWorker(task, store, pool, run_id="r", run_dir=store.run_dir, source=store.run_dir, rules_ready=rules_ready)


def test_existing_crashes_are_prioritized_and_drained_once(tmp_path, monkeypatch):
    store = Store(tmp_path)
    store.save_harness(finished())
    store.add_crash("fuzz", 1, "assert", "assert", crash_class="ABRT")
    store.add_crash("fuzz", 1, "memory", "memory", crash_class="heap-use-after-free")
    seen = []
    def review(stage, harness, *, only_id):
        seen.append(only_id)
        stage.interrupted = True
    monkeypatch.setattr(triage.TriageStage, "run", review)
    try:
        with worker(store) as consumer:
            pass
        assert seen == ["fuzz-v1-memory", "fuzz-v1-assert"]
        assert len(consumer.incomplete) == 2
    finally:
        store.close()


def test_stop_preserves_queued_work_for_a_new_consumer(tmp_path, monkeypatch):
    store = Store(tmp_path)
    store.save_harness(finished())
    store.add_crash("fuzz", 1, "one", "one", crash_class="heap-buffer-overflow")
    store.add_crash("fuzz", 1, "two", "two", crash_class="ABRT")
    stopped = threading.Event()
    seen = []
    def interrupt(stage, harness, *, only_id):
        seen.append(only_id)
        stage.store.set_triage(only_id, harness.name, "needs_review",
                               {"id": only_id, "status": "needs_review", "triage_state": "interrupted"})
        stage.interrupted = True
        stopped.set()
    monkeypatch.setattr(triage.TriageStage, "run", interrupt)
    with worker(store, stopped=stopped):
        pass
    assert seen == ["fuzz-v1-one"]
    store.close()
    store = Store(tmp_path)
    monkeypatch.setattr(triage.TriageStage, "run", lambda stage, harness, *, only_id: seen.append(only_id))
    try:
        with worker(store):
            pass
        assert seen == ["fuzz-v1-one", "fuzz-v1-one", "fuzz-v1-two"]
    finally:
        store.close()


def test_expired_budget_leaves_crashes_untouched(tmp_path, monkeypatch):
    store = Store(tmp_path)
    store.save_harness(finished())
    store.add_crash("fuzz", 1, "one", "one")
    monkeypatch.setattr(triage.TriageStage, "run", lambda *a, **kw: (_ for _ in ()).throw(AssertionError("expired")))
    try:
        with worker(store, deadline=time.monotonic()-1) as consumer:
            pass
        assert not consumer.attempted
        assert len(store.crashes()) == 1 and not store.triages()
    finally:
        store.close()


@pytest.mark.parametrize("error, reviewed", [(TimeLimitReached("over"), True), (StageIncomplete("no harness"), True),
                                             (RuntimeError("broken"), False)])
def test_only_a_real_failure_drops_the_queued_crashes(tmp_path, monkeypatch, error, reviewed):
    store = Store(tmp_path)
    store.save_harness(finished())
    seen, stopped = [], threading.Event()
    monkeypatch.setattr(triage.TriageStage, "run", lambda stage, harness, *, only_id: seen.append(only_id))
    ready = threading.Event()  # keeps the crash queued until the stage ends
    try:
        with pytest.raises(type(error)):
            with worker(store, stopped=stopped, rules_ready=ready):
                store.add_crash("fuzz", 1, "one", "one", crash_class="ABRT")
                if reviewed:
                    ready.set()
                raise error
        assert seen == (["fuzz-v1-one"] if reviewed else []) and stopped.is_set() is not reviewed
    finally:
        store.close()


def test_no_crash_is_judged_before_the_upstream_rules_are_settled(tmp_path, monkeypatch):
    store = Store(tmp_path)
    store.save_harness(finished())
    store.add_crash("fuzz", 1, "assert", "assert", crash_class="ABRT")
    ready, seen = threading.Event(), []
    monkeypatch.setattr(triage.TriageStage, "run", lambda self, harness, *, only_id: seen.append(ready.is_set()))
    with worker(store, rules_ready=ready):
        time.sleep(0.2)
        assert not seen
        ready.set()
    assert seen == [True]
    store.close()
