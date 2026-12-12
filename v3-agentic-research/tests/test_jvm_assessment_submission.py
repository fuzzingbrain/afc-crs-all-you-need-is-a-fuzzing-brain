import hashlib
import json
import os
from pathlib import Path

import pytest

from fbv3.tools import server


def test_jvm_assessment_explains_completion_conflicts_and_preserves_prior_result(tmp_path, monkeypatch):
    source = tmp_path / "src/project/Api.java"
    source.parent.mkdir(parents=True)
    source.write_text("class Api { void parse() {} }\n")
    monkeypatch.setattr(server, "CTX", {"function": {"name": "Api.parse()V", "file": "project/Api.java"}})
    monkeypatch.setattr(server, "_ws_root", lambda: tmp_path)
    monkeypatch.setattr(server, "_out", lambda: tmp_path / "out")
    submit = server.submit_jvm_assessment.__wrapped__
    citations = ["project/Api.java:1"]
    assert submit("complete", "Checked the implementation.", citations)["ok"]
    path = tmp_path / "out/finder_assessment.json"
    accepted = path.read_bytes()
    invalid = [("complete", "Checked the implementation.", citations, "Callers remain.", 'remaining must be ""'),
        ("incomplete", "Checked the implementation.", citations, "", "explain the remaining work"),
        ("complete", "", citations, "", "actually examined"),
        ("complete", "Evidence", [], "", "source citations"),
        ("unknown", "Evidence", citations, "", "status must")]
    for status, evidence, locations, remaining, error in invalid:
        result = submit(status, evidence, locations, remaining)
        assert result["ok"] is False and error in result["error"]
        assert path.read_bytes() == accepted
    assert submit("incomplete", "Read the implementation.", citations, "Trace the caller's length check.")["status"] == "incomplete"


@pytest.mark.docker
def test_real_netty_finder_submissions_keep_accepted_evidence_and_explain_retries(tmp_path, monkeypatch):
    selected = os.environ.get("FBV3_TEST_JVM_ASSESSMENT_RUNS")
    if not selected:
        pytest.skip("set the directory containing the three retained Netty power-resume runs")
    parent = Path(selected).resolve()
    submit = server.submit_jvm_assessment.__wrapped__
    rows = []
    for revision in ("d07b87f", "798ec74", "3704112"):
        root = parent / ("jvm-netty-http-power-resume-" + revision)
        source = json.loads((root / "results/source.json").read_text())
        assert source["source_commit"] == "6416031822ea659beb0a684b16f15680b9282c78" and not source["source_dirty"]
        monkeypatch.setattr(server, "_ws_root", lambda root=root: root / "shared")
        for log in sorted((root / "shared/sessions").glob("finder-*/mcp_calls.jsonl")):
            ctx = json.loads((log.parent / "ctx.json").read_text())
            monkeypatch.setattr(server, "CTX", ctx)
            out = tmp_path / revision / log.parent.name
            monkeypatch.setattr(server, "_out", lambda out=out: out)
            for line in log.read_text().splitlines():
                call = json.loads(line)
                if call.get("tool") != "submit_jvm_assessment":
                    continue
                original = call["result"]
                value = submit(**call["args"])
                if original.get("ok"):
                    assert value["ok"] is True
                    saved = json.loads((out / "finder_assessment.json").read_text())
                    assert saved["evidence"] == call["args"]["evidence"]
                    assert saved["status"] == call["args"]["status"]
                elif original.get("error") == "assessment needs evidence, citations, and an honest completion status":
                    assert value["ok"] is False and 'remaining must be ""' in value["error"]
                else:
                    assert value["ok"] is False and value["error"] == original["error"]
                rows.append({"run": root.name, "session_id": ctx["session_id"], "timestamp": call["ts"],
                    "arguments_sha256": hashlib.sha256(json.dumps(call["args"], sort_keys=True).encode()).hexdigest(),
                    "previous_ok": original.get("ok"), "previous_error": original.get("error", ""),
                    "current_ok": value["ok"], "current_error": value.get("error", "")})
    assert len(rows) == 29 and sum(row["current_ok"] for row in rows) == 15
    assert sum('remaining must be ""' in row["current_error"] for row in rows) == 7
    from fbv3.jvm.evidence import save
    save(tmp_path / "control.json", {"source_commit": source["source_commit"], "submissions": rows,
        "accepted_preserved": 15, "completion_conflicts_explained": 7, "other_invalid_citations_rejected": 7})
