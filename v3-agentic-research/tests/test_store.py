import json

import pytest

from fbv3.store import Store


def test_saved_crash_paths_follow_a_moved_run(tmp_path):
    import shutil
    original, moved = tmp_path / "original", tmp_path / "moved"
    store = Store(original)
    store.start_run("portable", {})
    artifact = original / "harnesses/parser/artifacts/crash.bin"
    artifact.parent.mkdir(parents=True)
    artifact.write_bytes(b"first copy")
    store.add_crash("parser", 1, "sig", "sig", artifact=str(artifact))
    store.end_run("completed")
    store.close()
    shutil.copytree(original, moved)
    artifact.write_bytes(b"changed original")
    store = Store(moved)
    assert store.crashes()[0]["artifact"] == str(moved / "harnesses/parser/artifacts/crash.bin")
    assert store.resolve_saved_path(str(artifact)).read_bytes() == b"first copy"
    store.close()


class FakeResult:
    def __init__(self, sid="s1", role="finder", backend="codex", status="completed"):
        self.session_id, self.role, self.backend, self.status = sid, role, backend, status
        self.turns, self.duration_s, self.error = 7, 12.5, ""
        self.usage, self.session_dir = {"input_tokens": 10}, "/tmp/s1"


@pytest.fixture()
def store(tmp_path):
    s = Store(tmp_path)
    s.start_run("t", {"project": "zlib"})
    yield s
    s.close()


def test_run_lifecycle_and_event_stream(store, tmp_path):
    assert store.run()["status"] == "running"
    store.end_run("completed", "work done")
    assert store.run()["status"] == "completed"
    events = [json.loads(line) for line in (tmp_path / "events.jsonl").read_text().splitlines()]
    assert [e["event"] for e in events] == ["run_started", "run_ended"]


def test_feedback_and_reopened_finding_commit_or_roll_back_together(store, monkeypatch):
    from fbv3 import policy
    original = {"id": "f", "harness": "parser", "status": "confirmed"}
    store.set_triage("f", "parser", "confirmed", original)
    item = policy.new_feedback(project="lib", finding_id="f", decision="rejected", message="contract", source="upstream")
    save = store._save_triage
    def fail(*args):
        raise RuntimeError("interrupted transaction")
    monkeypatch.setattr(store, "_save_triage", fail)
    with pytest.raises(RuntimeError, match="interrupted"):
        store.add_feedback(item)
    assert store.feedback("f") == [] and store.triages() == [original]
    monkeypatch.setattr(store, "_save_triage", save)
    changed = store.add_feedback(item)
    assert changed["feedback_pending"] and changed["status"] == "needs_review"
    assert store.feedback("f") == changed["upstream_feedback"] == [item]


def test_sessions_are_recorded_by_scope(store):
    store.record_session(FakeResult(), "directed", "harnesses/compress2")
    store.record_session(FakeResult("s2", role="poc", backend="claude"), "directed", "harnesses/x")
    store.record_session(FakeResult("s3", role="harness"), "harness", "t")
    assert len(store.sessions()) == 3
    assert {s["id"] for s in store.sessions("directed")} == {"s1", "s2"}
    assert json.loads(store.sessions("harness")[0]["usage"]) == {"input_tokens": 10}


def test_running_session_is_visible_and_completion_preserves_start_time(store):
    from fbv3 import report
    store.start_session("live", "finder", "codex", "directed", "parser", "/tmp/session")
    started = store.sessions()[0]["created_at"]
    active = report.summarize(store)["sessions"]["active"]
    assert active[0]["id"] == "live" and active[0]["subject"] == "parser"
    store.record_session(FakeResult("live"), "directed", "parser")
    assert store.sessions()[0]["created_at"] == started
    assert report.summarize(store)["sessions"]["active"] == []


def test_vh_lifecycle(store):
    vh = store.create_vh("harness", function_name="deflate", finder_score=0.75, description="oob")
    assert store.get_vh(vh)["status"] == "pending_verify"
    assert store.move_vh(vh, "verifying", frm=("pending_verify",))
    store.update_vh(vh, score=0.8, evidence="e", poc_guidance="g")
    assert store.get_vh(vh)["score"] == 0.8
    assert store.move_vh(vh, "pending_poc")
    assert store.move_vh(vh, "generating_poc", frm=("pending_poc",))
    assert store.move_vh(vh, "poc_generated")
    assert [e["to_status"] for e in store.vh_events(vh)][-1] == "poc_generated"


def test_finder_submission_and_origin_commit_together_and_are_idempotent(store, monkeypatch):
    insert = store._insert_vh
    def interrupted(*args):
        insert(*args)
        raise RuntimeError("interrupted VH publication")
    monkeypatch.setattr(store, "_insert_vh", interrupted)
    with pytest.raises(RuntimeError, match="interrupted"):
        store.record_vh_submission("harness", "session", "local", function_name="parse", description="lead")
    assert not store.vhs() and not store._rows("SELECT * FROM vh_events")
    assert not store._rows("SELECT value FROM run_metadata WHERE key LIKE 'vh_submission:%'")
    monkeypatch.setattr(store, "_insert_vh", insert)
    vh, created = store.record_vh_submission("harness", "session", "local", function_name="parse", description="lead")
    assert created
    store.move_vh(vh, "rejected", reason="independent review")
    assert store.record_vh_submission("harness", "session", "local", function_name="parse", description="lead") == (vh, False)
    assert store.get_vh(vh)["status"] == "rejected" and len(store.vhs()) == 1
    with pytest.raises(ValueError, match="submission changed"):
        store.record_vh_submission("harness", "session", "local", function_name="parse", description="altered")


def test_concurrent_recovery_does_not_duplicate_a_finder_submission(store):
    from concurrent.futures import ThreadPoolExecutor
    def submit(_):
        return store.record_vh_submission("harness", "session", "local", function_name="parse", finder_score=.75)
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(submit, range(12)))
    assert len({row[0] for row in results}) == 1 and sum(row[1] for row in results) == 1
    assert len(store.vhs()) == 1


def test_move_vh_respects_the_source_status(store):
    vh = store.create_vh("harness", function_name="f")
    assert not store.move_vh(vh, "poc_generated", frm=("generating_poc",))
    assert store.get_vh(vh)["status"] == "pending_verify"


def test_update_vh_rejects_unknown_fields(store):
    vh = store.create_vh("harness", function_name="f")
    with pytest.raises(KeyError):
        store.update_vh(vh, status="poc_generated")


def test_an_invalid_status_cannot_be_written(store):
    vh = store.create_vh("harness", function_name="f")
    with pytest.raises(AssertionError):
        store.move_vh(vh, "solved")


def test_crashes_are_deduplicated_per_logic_group(store):
    first, new1 = store.add_crash("harness", 1, "key-a", "aaaa", crash_class="heap-buffer-overflow", source="global")
    second, new2 = store.add_crash("harness", 1, "key-a", "aaaa", source="poc")
    assert new1 and not new2 and first == second
    _, new3 = store.add_crash("other", 1, "key-a", "aaaa")
    assert new3  # the same signature in another logic group is its own crash
    assert len(store.crashes("harness")) == 1
    assert store.crashes("harness")[0]["crash_class"] == "heap-buffer-overflow"


def test_seeds_and_coverage(store):
    store.add_seeds("harness", "s1", "seed", [{"sha1": "a", "size": 3, "corpus": "c1"},
                                         {"sha1": "b", "size": 4, "corpus": "c2"}])
    assert store.seed_count("harness") == 2
    store.add_coverage("harness", 15.0, edges=100, exec_s=900, functions_covered=12)
    store.add_coverage("harness", 30.0, edges=140)
    rows = store.coverage("harness")
    assert [r["t"] for r in rows] == [15.0, 30.0]
    assert rows[0]["functions_covered"] == 12
