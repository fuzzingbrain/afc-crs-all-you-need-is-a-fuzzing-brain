import json

import pytest
import yaml

from fbv3 import cli, disclosure, report, triage
from fbv3.config import ConfigError
from fbv3.store import Store


def finding(root):
    store = Store(root)
    store.start_run("test", {"name": "test", "project": "lib"})
    dest = root / "results/findings/f-one"
    dest.mkdir(parents=True)
    artifact = dest / "crash_input.bin"
    artifact.write_bytes(b"original")
    cid, _ = store.add_crash("f", 1, "heap-buffer-overflow|parse@p.c:1", "one",
        crash_class="heap-buffer-overflow", artifact=str(artifact), output_tail="")
    rec = {"id": "f-one", "project": "lib", "harness": "f", "status": "needs_review",
           "crash_ids": [cid], "evidence_packaging": {"complete": True}, "report": "results/findings/f-one/report.md"}
    triage.write_finding(dest, rec, store.crashes()[0], {})
    store.set_triage("f-one", "f", "needs_review", rec)
    store.end_run("completed")
    store.close()
    return dest


def test_local_disclosure_updates_o2_metadata_without_promoting_verification(tmp_path):
    root = tmp_path / "run"
    dest = finding(root)
    patch = tmp_path / "change.diff"
    patch.write_text("--- a/parse.c\n+++ b/parse.c\n")
    result = disclosure.update(root, "f-one", {"status": "submitted", "date_submitted": "2026-12-01",
        "submission": {"channel": "GitHub", "link": "https://github.com/o/p/issues/1"},
        "advisory": {"cve": "CVE-2026-12345"}, "fix": {"commit": "abc", "fixed_version": "1.2"}}, patch=patch)
    assert result["status"] == "submitted" and result["fix"]["patch_sha256"] == triage.sha256(patch)
    meta = yaml.safe_load((dest / "vuln.yaml").read_text())
    assert meta["id"] == meta["advisory"]["cve"] == "CVE-2026-12345"
    assert meta["fix"]["patch_file"] == "disclosure/patches/" + triage.sha256(patch) + ".diff"
    assert (dest / meta["fix"]["patch_file"]).read_bytes() == patch.read_bytes()
    assert json.loads((dest / "triage.json").read_text())["status"] == "needs_review"
    assert not report.load(root)["reportable_bugs"]
    old = next((root / "results/history").iterdir())
    assert "Disclosure" not in (old / "report.md").read_text()
    assert "disclosure metadata" in (old / "revision.json").read_text()
    assert disclosure.update(root, "f-one", {}) == result


@pytest.mark.parametrize("changes", [{"status": "fixed"}, {"date_confirmed": "2026-02-31"},
    {"submission": {"link": "https://user:secret@example.com/issue"}},
    {"advisory": {"cve": "unassigned"}}, {"production_verified": True}])
def test_invalid_disclosure_does_not_change_the_report(tmp_path, changes):
    root = tmp_path / "run"
    dest = finding(root)
    original = (dest / "report.md").read_bytes()
    with pytest.raises(ConfigError):
        disclosure.update(root, "f-one", changes)
    assert (dest / "report.md").read_bytes() == original
    assert not (root / "results/history").exists()


def test_only_verified_maintainer_feedback_sets_official_record_status():
    item = {"decision": "fixed", "message": "Fixed upstream.",
            "document": {"url": "https://github.com/o/p/issues/1", "verified_maintainer": False}}
    assert disclosure.metadata({"upstream_feedback": [item]})["status"] == "recorded"
    item["document"]["verified_maintainer"] = True
    result = disclosure.metadata({"upstream_feedback": [item]})
    assert result["status"] == "confirmed" and result["fix"]["status"] == "fixed"
    assert result["date_fixed"] == ""
    assert disclosure.metadata({"upstream_feedback": [item], "disclosure": {"status": "submitted"}})["status"] == "submitted"
    item["recorded_at_ns"] = 20
    assert disclosure.metadata({"upstream_feedback": [item], "disclosure": {"status": "submitted"},
                                "disclosure_updated_at_ns": 10})["status"] == "confirmed"


def test_unrelated_report_edit_does_not_hide_a_newer_verified_reply(tmp_path, monkeypatch):
    root = tmp_path / "run"
    dest = finding(root)
    monkeypatch.setattr(disclosure.time, "time_ns", lambda: 100)
    disclosure.update(root, "f-one", {"status": "submitted", "submission": {"response": "Initial reply"}})
    store = Store(root)
    url = "https://github.com/o/p/issues/1#issuecomment-2"
    item = triage.upstream.new_feedback(project="lib", finding_id="f-one", decision="accepted",
        message="Confirmed upstream.", source="DOC:" + url,
        document={"verified_maintainer": True, "url": url})
    item["recorded_at_ns"] = 200
    store.add_feedback(item)
    store.close()
    monkeypatch.setattr(disclosure.time, "time_ns", lambda: 300)
    result = disclosure.update(root, "f-one", {"severity": "high"})
    assert result["status"] == "confirmed" and result["submission"]["response"] == "Confirmed upstream."
    meta = yaml.safe_load((dest / "vuln.yaml").read_text())
    assert meta["submission"]["link"].endswith("issuecomment-2")
    monkeypatch.setattr(disclosure.time, "time_ns", lambda: 400)
    result = disclosure.update(root, "f-one", {"submission": {"response": "Reviewed summary"}})
    assert result["submission"]["response"] == "Reviewed summary" and result["status"] == "confirmed"


def test_disclosure_parser_preserves_file_paths():
    args = cli.build_parser().parse_args(["disclosure", "run", "f-one", "--response-file", "reply.txt", "--patch", "fix.diff"])
    assert args.response_file == "reply.txt" and args.patch == "fix.diff"


def test_reviewed_report_fields_update_o2_yaml_without_changing_technical_gates(tmp_path, capsys):
    root = tmp_path / "run"
    dest = finding(root)
    notes = tmp_path / "notes 中文.txt"
    notes.write_text("Release range checked against upstream tags.\n", encoding="utf-8")
    assert cli.main(["disclosure", str(root), "f-one", "--severity", "high", "--cwe", "CWE-787",
        "--affected-versions", "1.0 through 1.2", "--discoverer", "Researcher",
        "--fix-description", "Bound the destination copy.", "--notes-file", str(notes)]) == 0
    capsys.readouterr()
    meta = yaml.safe_load((dest / "vuln.yaml").read_text())
    assert meta["affected_versions"] == "1.0 through 1.2" and meta["cwe"] == "CWE-787"
    assert meta["discoverer"] == "Researcher" and meta["severity"] == "high"
    assert meta["fix"]["fix_description"] == "Bound the destination copy."
    assert meta["notes"] == notes.read_text()
    assert "1.0 through 1.2" in (dest / "report.md").read_text()
    assert not report.load(root)["reportable_bugs"]
    with pytest.raises(ConfigError, match="CWE"):
        disclosure.update(root, "f-one", {"cwe": "787"})


def test_interrupted_disclosure_preserves_old_patch_and_recovers_committed_metadata(tmp_path, monkeypatch):
    from fbv3 import recovery
    root = tmp_path / "run"
    dest = finding(root)
    first, second = tmp_path / "first.diff", tmp_path / "second.diff"
    first.write_text("first patch\n")
    second.write_text("second patch\n")
    old = disclosure.update(root, "f-one", {}, patch=first)
    write = triage.write_finding
    def interrupted(*args, **kwargs):
        raise OSError("report publication interrupted")
    monkeypatch.setattr(triage, "write_finding", interrupted)
    with pytest.raises(OSError, match="interrupted"):
        disclosure.update(root, "f-one", {"affected_versions": "1.0"}, patch=second)
    assert (dest / old["fix"]["patch_file"]).read_bytes() == first.read_bytes()
    monkeypatch.setattr(triage, "write_finding", write)
    monkeypatch.setattr(recovery.docker, "run", lambda *a, **k: (_ for _ in ()).throw(AssertionError("offline recovery")))
    assert recovery.recover(root)["report_repaired"]
    meta = yaml.safe_load((dest / "vuln.yaml").read_text())
    assert meta["affected_versions"] == "1.0"
    assert (dest / meta["fix"]["patch_file"]).read_bytes() == second.read_bytes()
    assert (dest / old["fix"]["patch_file"]).read_bytes() == first.read_bytes()
