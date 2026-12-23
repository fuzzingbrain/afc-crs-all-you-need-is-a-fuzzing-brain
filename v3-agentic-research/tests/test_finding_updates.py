
from fbv3 import finding_updates, recovery, replay, triage
from fbv3.store import Store
from test_replay import saved_report


def prepared(tmp_path):
    root, dest, image = saved_report(tmp_path)
    record = replay._read(dest / "triage.json")
    record.update(harness="f", status="needs_review", project="lib", report="results/findings/f/report.md",
                  evidence_packaging={"complete": True})
    triage._json(dest / "triage.json", record)
    (dest / "report.md").write_text("# Saved finding\n")
    store = Store(root)
    store.start_run("test", {"project": "lib"})
    store.set_triage("f", "f", record["status"], record)
    store.end_run("completed")
    return root, dest, record, store


def test_interrupted_retriage_restores_the_complete_previous_report(tmp_path):
    root, dest, record, store = prepared(tmp_path)
    previous = root / "results/history/f-old"
    journal = finding_updates.begin(root, "f", "f", previous)
    previous.parent.mkdir(parents=True)
    dest.rename(previous)
    dest.mkdir()
    (dest / "partial.log").write_text("unfinished production build")
    result = finding_updates.recover(store, root)
    assert result == [{"finding_id": "f", "action": "restored"}]
    assert (dest / "crash_input.bin").read_bytes() == b"input"
    assert (previous / "triage.json").is_file() and not journal.exists()
    partial = next((root / "results/history").glob("f-interrupted-*"))
    assert (partial / "partial.log").read_text() == "unfinished production build"
    assert replay._read(partial / "previous-record.json") == record
    store.close()


def test_published_complete_finding_finishes_the_database_update(tmp_path):
    root, dest, record, store = prepared(tmp_path)
    journal = finding_updates.begin(root, "f", "f", None)
    updated = {**record, "reason": "new evidence"}
    triage._json(dest / "triage.json", updated)
    assert finding_updates.recover(store, root) == [{"finding_id": "f", "action": "finished"}]
    assert store.triages()[0]["reason"] == "new evidence" and not journal.exists()
    store.close()


def test_explicit_report_refresh_rewrites_unchanged_finding_metadata(tmp_path, monkeypatch):
    root, dest, record, store = prepared(tmp_path)
    crash_id, _ = store.add_crash("f", 1, "heap-buffer-overflow|parse@parse.c:42", "sig",
        artifact=str(dest / "crash_input.bin"), crash_class="heap-buffer-overflow")
    record["crash_ids"] = [crash_id]
    store.set_triage("f", "f", record["status"], record)
    triage._json(dest / "triage.json", record)
    store.close()
    monkeypatch.setattr(recovery.docker, "run", lambda *a, **k: (_ for _ in ()).throw(AssertionError("Docker should not run")))
    result = recovery.recover(root, refresh_reports=True)
    assert result["report_repaired"]
    assert "fbv3 reproduce . --finding f --harness" in (dest / "report.md").read_text()
    draft = (dest / "issue.md").read_text()
    assert draft.index("fbv3 reproduce . --finding f`") < draft.index("fbv3 reproduce . --finding f --harness")
    assert "## Attachments" in draft and "## Upstream verification" not in draft
    assert replay._read(dest / "triage.json")["input_sha256"] == record["input_sha256"]


def test_published_triage_checkpoint_recovers_as_interrupted_work(tmp_path):
    root, dest, record, store = prepared(tmp_path)
    journal = finding_updates.begin(root, "f", "f", None)
    updated = {**record, "triage_state": "running", "analysis": {
        "title": "Saved partial analysis", "root_cause": "parse.c:42", "production_notes": "Build still pending"}}
    triage._json(dest / "triage.json", updated)
    assert finding_updates.recover(store, root) == [{"finding_id": "f", "action": "checkpoint"}]
    restored = store.triages()[0]
    assert restored["triage_state"] == "interrupted" and restored["status"] == "needs_review"
    assert restored["analysis"] == updated["analysis"] and "were recovered" in restored["reason"]
    assert "Saved partial analysis" in (dest / "report.md").read_text()
    assert not journal.exists()
    store.close()


def test_recover_repairs_a_finished_run_with_a_pending_finding_update(tmp_path, monkeypatch):
    root, dest, record, store = prepared(tmp_path)
    finding_updates.begin(root, "f", "f", None)
    store.close()
    monkeypatch.setattr(recovery.docker, "run", lambda *a, **k: (_ for _ in ()).throw(AssertionError("Docker should not run")))
    result = recovery.recover(root)
    assert result["report_repaired"] and result["findings"] == [{"finding_id": "f", "action": "finished"}]


def test_incomplete_first_report_is_archived_for_conservative_repackaging(tmp_path):
    root = tmp_path / "run"
    store = Store(root)
    store.start_run("test", {})
    dest = root / "results/findings/f"
    finding_updates.begin(root, "f", "f", None)
    dest.mkdir(parents=True)
    (dest / "crash_input.bin").write_bytes(b"first attempt")
    assert finding_updates.recover(store, root) == [{"finding_id": "f", "action": "pending"}]
    assert not dest.exists() and store.triages() == []
    assert next((root / "results/history").glob("f-interrupted-*/crash_input.bin")).read_bytes() == b"first attempt"
    store.close()


def test_recovery_publishes_feedback_committed_before_report_files(tmp_path, monkeypatch):
    import pytest
    from fbv3 import evidence, policy, report
    from fbv3.bundles import export_bundle
    from fbv3.config import ConfigError
    from test_disclosure import finding
    root = tmp_path / "run"
    dest = finding(root)
    previous = (dest / "report.md").read_text()
    store = Store(root)
    item = policy.new_feedback(project="lib", finding_id="f-one", decision="rejected",
                               message="The public API contract excludes this path.", source="upstream")
    store.add_feedback(item)
    store.close()
    assert (dest / "report.md").read_text() == previous
    assert report.load(root)["triage"]["findings"][0]["feedback_pending"]
    assert "report_publication" in evidence.inspect_evidence(dest)["blocked_by"]
    with pytest.raises(ConfigError, match="unpublished updates"):
        export_bundle(root)
    monkeypatch.setattr(recovery.docker, "run", lambda *a, **k: (_ for _ in ()).throw(AssertionError("offline recovery")))
    result = recovery.recover(root)
    assert result["report_repaired"]
    record = replay._read(dest / "triage.json")
    assert record["feedback_pending"] and record["upstream_status"] == "rejected"
    assert item["message"] in (dest / "report.md").read_text()
    assert replay._read(root / "results/feedback" / (item["id"] + ".json")) == item
