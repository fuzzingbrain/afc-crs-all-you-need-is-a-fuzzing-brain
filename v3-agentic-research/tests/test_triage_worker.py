"""The report consumer drains durable discoveries independently of fuzzing."""

import threading
import time
from types import SimpleNamespace

import pytest

from fbv3 import triage
from fbv3.budget import BudgetExpired, StageIncomplete
from fbv3.store import Store
from fbv3.triage_worker import TriageWorker
from harness_helpers import finished


def worker(store, *, stopped=None, deadline=None):
    task = SimpleNamespace(triage=SimpleNamespace(enabled=True))
    pool = SimpleNamespace(stopped=stopped or threading.Event(), deadline=deadline)
    return TriageWorker(task, store, pool, run_id="r", run_dir=store.run_dir, source=store.run_dir)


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


@pytest.mark.parametrize("error, reviewed", [(BudgetExpired("over"), True), (StageIncomplete("no harness"), True),
                                             (RuntimeError("broken"), False)])
def test_only_a_real_failure_drops_the_queued_crashes(tmp_path, monkeypatch, error, reviewed):
    store = Store(tmp_path)
    store.save_harness(finished())
    seen, stopped = [], threading.Event()
    monkeypatch.setattr(triage.TriageStage, "run", lambda stage, harness, *, only_id: seen.append(only_id))
    consumer = worker(store, stopped=stopped)
    consumer.task.triage.enabled = False  # start the thread by hand, once the stage has ended
    try:
        with pytest.raises(type(error)):
            with consumer:
                consumer._thread = threading.Thread(target=lambda: consumer._producers_done.wait() and consumer._consume())
                consumer._thread.start()
                store.add_crash("fuzz", 1, "one", "one", crash_class="ABRT")
                raise error
        assert seen == (["fuzz-v1-one"] if reviewed else []) and stopped.is_set() is not reviewed
    finally:
        store.close()
