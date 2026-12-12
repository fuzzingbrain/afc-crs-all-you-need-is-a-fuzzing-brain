import hashlib
import json
from types import SimpleNamespace

import pytest

from fbv3 import prompts
from fbv3.triage import _model_evidence


def workspace(root):
    return SimpleNamespace(path=lambda name: root / name,
        to_container=lambda path: "/ws/" + path.relative_to(root).as_posix())


def test_indexed_triage_preserves_complete_fields_and_previous_contexts(tmp_path):
    ws = workspace(tmp_path)
    original = {"language": "jvm", "input": "/ws/input.bin", "replay_log": "/ws/replay.log",
        "replay_output": "real complete stack\n" * 5000,
        "crash": {"crash_class": "java.lang.OutOfMemoryError", "top_frames": [["Parser.read", "Parser.java", 7]],
                  "source_frames": [["Parser.read", "Parser.java", i] for i in range(40)]},
        "path_audit": {"principles": {"P1": {"verdict": "pass", "evidence": "source proof " * 1000}}},
        "stable_replay": {"passed": True, "attempts": [{"matched": True, "output": "complete log " * 1000}] * 3},
        "security_proxy": {"active_rules": [{"id": "TB-1", "statement": "full binding rule " * 1000}], "inactive_rules": []},
        "upstream_feedback": [{"id": "feedback-1", "decision": "needs_info", "body": "maintainer statement " * 1000}],
        "upstream_lookup": {"repository": "o/r", "candidates": [{"url": "https://github.com/o/r/issues/1",
            "title": "Parser issue", "body": "full discussion " * 10000},
            {"url": "https://github.com/advisories/GHSA-xqfj-vm6h-2x34", "title": "Length inconsistency",
             "body": "A small TAR archive causes unbounded memory allocation.",
             "advisory": {"cve_id": "CVE-2021-35517"}}]},
        "upstream_evidence_path": "/ws/upstream.json"}
    first = _model_evidence(ws, "finding", "triage", original, compact_fields=True)
    assert len(json.dumps(first)) < 10000
    assert first["security_proxy"]["active_rule_ids"] == ["TB-1"]
    assert first["upstream_feedback"][0]["id"] == "feedback-1"
    assert first["stable_replay"] == {"passed": True, "attempt_count": 3}
    advisory = first["upstream_lookup"]["candidates"][1]
    assert advisory["description_excerpt"] == original["upstream_lookup"]["candidates"][1]["body"]
    assert advisory["description_truncated"] is False
    complete = tmp_path / first["complete_evidence_path"].removeprefix("/ws/")
    assert json.loads(complete.read_text()) == original
    assert hashlib.sha256(complete.read_bytes()).hexdigest() == first["complete_evidence_sha256"]
    manifest = tmp_path / first["evidence_index_path"].removeprefix("/ws/")
    assert hashlib.sha256(manifest.read_bytes()).hexdigest() == first["evidence_index_sha256"]
    fields = json.loads(manifest.read_text())["fields"]
    assert first["detail_fields"] == sorted(fields) and "detail_files" not in first
    for name, item in fields.items():
        assert item["path"] == first["detail_directory"] + "/" + name + ".json"
        raw = (tmp_path / item["path"].removeprefix("/ws/")).read_bytes()
        assert hashlib.sha256(raw).hexdigest() == item["sha256"] and len(raw) == item["bytes"]
        assert json.loads(raw) == original[name]
    _, task = prompts.triager(project="p", binary="fuzz", evidence=first, compact_upstream=True)
    assert '"context_index_only": true' in task and '"context_truncated": true' in task
    assert "https://github.com/o/r/issues/1" in task and "full discussion" not in task
    second = _model_evidence(ws, "finding", "triage", {**original, "input": "/ws/new.bin"}, compact_fields=True)
    assert second["complete_evidence_path"] != first["complete_evidence_path"]
    assert json.loads(complete.read_text()) == original


def test_portable_triage_context_rechecks_every_field_before_copying(tmp_path):
    from fbv3.triage_context import retain
    ws = workspace(tmp_path / "shared")
    value = {"language": "jvm", "input": "/ws/input", "path_audit": {"principles": {}},
             "upstream_lookup": {"candidates": []}}
    index = _model_evidence(ws, "finding", "triage", value, compact_fields=True)
    destination = tmp_path / "finding/model-context"
    receipt = retain(ws, index, destination)
    saved = tmp_path / "finding" / receipt["directory"]
    assert json.loads((saved / "complete.json").read_text()) == value
    assert all(hashlib.sha256((saved / name).read_bytes()).hexdigest() == sha for name, sha in receipt["files"].items())
    original = tmp_path / "shared" / index["detail_directory"].removeprefix("/ws/") / "input.json"
    original.write_text('"changed"\n')
    with pytest.raises(ValueError, match="field changed"):
        retain(ws, index, tmp_path / "other/model-context")
    assert not (tmp_path / "other").exists()


def test_portable_triage_context_rejects_changed_index_receipt(tmp_path):
    from fbv3.triage_context import retain
    ws = workspace(tmp_path / "shared")
    index = _model_evidence(ws, "finding", "triage", {"input": "/ws/input"}, compact_fields=True)
    index["evidence_index_sha256"] = "0" * 64
    with pytest.raises(ValueError, match="manifest changed"):
        retain(ws, index, tmp_path / "finding/model-context")
