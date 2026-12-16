"""The report consumer drains durable discoveries independently of fuzzing."""

import threading
import time
from types import SimpleNamespace

from fbv3 import triage
from fbv3.store import Store
from fbv3.triage_worker import TriageWorker


def worker(store, *, stopped=None, deadline=None):
    task = SimpleNamespace(triage=SimpleNamespace(enabled=True))
    pool = SimpleNamespace(stopped=stopped or threading.Event(), deadline=deadline)
    return TriageWorker(task, store, pool, [SimpleNamespace(name="fuzz")],
                        run_id="r", run_dir=store.run_dir, source=store.run_dir)


def test_existing_crashes_are_prioritized_and_drained_once(tmp_path, monkeypatch):
    store = Store(tmp_path)
    store.add_crash("fuzz", "assert", "assert", crash_class="ABRT")
    store.add_crash("fuzz", "memory", "memory", crash_class="heap-use-after-free")
    seen = []
    def review(stage, lg, *, only_id):
        seen.append(only_id)
        stage.interrupted = True
    monkeypatch.setattr(triage.TriageStage, "run", review)
    try:
        with worker(store) as consumer:
            pass
        assert seen == ["fuzz-memory", "fuzz-assert"]
        assert len(consumer.incomplete) == 2
    finally:
        store.close()


def test_stop_preserves_queued_work_for_a_new_consumer(tmp_path, monkeypatch):
    store = Store(tmp_path)
    store.add_crash("fuzz", "one", "one", crash_class="heap-buffer-overflow")
    store.add_crash("fuzz", "two", "two", crash_class="ABRT")
    stopped = threading.Event()
    seen = []
    def interrupt(stage, lg, *, only_id):
        seen.append(only_id)
        stage.store.set_triage(only_id, lg.name, "needs_review",
                               {"id": only_id, "status": "needs_review", "triage_state": "interrupted"})
        stage.interrupted = True
        stopped.set()
    monkeypatch.setattr(triage.TriageStage, "run", interrupt)
    with worker(store, stopped=stopped):
        pass
    assert seen == ["fuzz-one"]
    store.close()
    store = Store(tmp_path)
    monkeypatch.setattr(triage.TriageStage, "run", lambda stage, lg, *, only_id: seen.append(only_id))
    try:
        with worker(store):
            pass
        assert seen == ["fuzz-one", "fuzz-one", "fuzz-two"]
    finally:
        store.close()


def test_expired_budget_leaves_crashes_untouched(tmp_path, monkeypatch):
    store = Store(tmp_path)
    store.add_crash("fuzz", "one", "one")
    monkeypatch.setattr(triage.TriageStage, "run", lambda *a, **kw: (_ for _ in ()).throw(AssertionError("expired")))
    try:
        with worker(store, deadline=time.monotonic()-1) as consumer:
            pass
        assert not consumer.attempted
        assert len(store.crashes()) == 1 and not store.triages()
    finally:
        store.close()
