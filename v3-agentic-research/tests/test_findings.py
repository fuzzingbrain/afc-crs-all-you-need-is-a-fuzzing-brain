import json

from fbv3 import cli, triage
from fbv3.bundles import export_bundle


def test_report_readiness_separates_resolved_decisions_and_pending_evidence():
    from fbv3 import report
    from test_sarif import evidence
    base = {**evidence(), "id": "f", "status": "confirmed"}
    assert report.reportability(base)["readiness"] == "ready"
    assert report.reportability({**base, "upstream_status": "known_issue"})["readiness"] == "held"
    assert report.reportability({**base, "status": "duplicate"})["readiness"] == "resolved"
    assert report.reportability({**base, "status": "out_of_scope", "production_verified": False})["readiness"] == "resolved"
    assert report.reportability({**base, "status": "duplicate", "feedback_pending": True})["readiness"] == "needs_review"
    assert report.reportability({**base, "upstream_status": "known_issue", "verification_version": 0})["readiness"] == "needs_review"


def test_stale_individual_answer_is_visible_even_for_a_known_issue(tmp_path):
    from fbv3 import findings, policy
    statements = [{"id": "first", "message": "old", "source": "upstream"}]
    responses = [{"feedback_id": "first", "response": "checked", "evidence": "source:12"}]
    record = {"id": "f", "status": "confirmed", "upstream_status": "known_issue",
        "upstream_feedback": statements, "analysis": {"feedback_responses": responses},
        "feedback_resolution": policy.evaluate_feedback(statements, responses)}
    statements[0]["message"] = "edited upstream question"
    result = findings.inspect_record(record, tmp_path)
    assert result["feedback"] == {"total": 1, "answered": 0, "unanswered": ["first"], "pending": True}
    assert "fbv3 triage" in result["next_step"]


def saved(root, records):
    (root / "results").mkdir(parents=True)
    triage._json(root / "result.json", {"run_id": "old", "status": "completed", "triage": {"findings": records}})
    (root / "report.md").write_text("# report\n")
    for record in records:
        triage._json(root / "results/findings" / record["id"] / "triage.json", record)
    return root


def test_exported_findings_can_be_inspected_without_a_database(tmp_path, capsys):
    root = saved(tmp_path / "run", [{"id": "f", "status": "needs_review", "report": "results/findings/f/report.md"}])
    archive = export_bundle(root)
    assert cli.main(["findings", str(archive), "f", "--json"]) == 0
    result = json.loads(capsys.readouterr().out)[0]
    assert result["id"] == "f" and not result["reportable"]
    assert result["report"] == str(archive) + "!/results/findings/f/report.md"
    assert "original saved run" in result["next_step"]
    assert "fbv3-findings-" not in json.dumps(result)
    assert not (root / "fbv3.sqlite").exists()
    assert cli.main(["findings", str(archive), "f"]) == 0
    assert str(archive) + "!/results/findings/f/report.md" in capsys.readouterr().out


def test_single_finding_and_empty_report_are_readable(tmp_path, capsys):
    root = saved(tmp_path / "run", [{"id": "f", "status": "unstable"}])
    assert cli.main(["findings", str(root / "results/findings/f"), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)[0]["status"] == "unstable"
    empty = saved(tmp_path / "empty", [])
    assert cli.main(["findings", str(export_bundle(empty)), "--json"]) == 0
    assert json.loads(capsys.readouterr().out) == []


def test_finding_paths_and_retriage_hints_use_the_host_workspace(monkeypatch):
    from pathlib import Path
    from fbv3 import findings
    monkeypatch.setenv("FBV3_HOST_WORKSPACE", r"C:\Users\Owner\FBv3")
    result = findings.inspect_record({"id": "f", "status": "needs_review"}, Path("/workspace/runs/example"))
    assert result["report"] == r"C:\Users\Owner\FBv3\runs\example\results\findings\f\report.md"
    assert r"C:\Users\Owner\FBv3\runs\example" in result["next_step"]


def test_individual_finding_explains_verified_impact_without_terminal_controls(tmp_path, capsys):
    from report_contract import verification_evidence
    item = {**verification_evidence(), "id": "known", "status": "confirmed", "upstream_status": "known_issue",
            "reason": "Existing report", "analysis": {"title": "Parser\x1b[2J report"}}
    item["security_impact"]["limitations"] = "No code execution\x1b[31m demonstrated."
    saved(tmp_path, [item])
    assert cli.main(["findings", str(tmp_path), "known"]) == 0
    output = capsys.readouterr().out
    assert "decision: Held" in output and "security impact: Credible: memory corruption" in output
    assert "observed effect:" in output and "limitations:" in output
    assert "\x1b" not in output
