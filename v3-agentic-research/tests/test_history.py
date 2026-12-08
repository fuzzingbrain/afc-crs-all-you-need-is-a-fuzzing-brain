import json

import pytest

from fbv3 import cli, history
from fbv3.bundles import export_bundle
from fbv3.config import ConfigError


def put(directory, record, text):
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "triage.json").write_text(json.dumps(record))
    (directory / "report.md").write_text(text)


def saved(root):
    old = {"id": "f-one", "status": "confirmed", "analysis": {"root_cause": "old explanation"}}
    current = {**old, "status": "needs_review", "upstream_status": "needs_information", "feedback_pending": True,
               "analysis": {"root_cause": "new explanation", "feedback_response": "checked reachability"}}
    put(root / "results/history/older", old, "# Finding\nold explanation\n")
    history.record_revision(root / "results/history/older", cause="upstream feedback: needs_information", feedback_id="feedback1")
    put(root / "results/history/unrelated", {"id": "f-other", "status": "needs_review"}, "another finding\n")
    put(root / "results/findings/f-one", current, "# Finding\nnew explanation\n")
    (root / "result.json").write_text(json.dumps({"status": "completed", "triage": {"findings": [current]}}))
    (root / "report.md").write_text("# Report\n")
    return current


def test_history_only_compares_the_selected_finding(tmp_path, capsys):
    root = tmp_path / "run"
    saved(root)
    result = history.inspect_history(root, finding_id="f-one", diff=True)
    assert [r["revision"] for r in result["revisions"]] == ["older", "current"]
    assert result["revisions"][0]["feedback_id"] == "feedback1"
    assert result["changes"]["analysis.root_cause"] == {"before": "old explanation", "after": "new explanation"}
    assert result["changes"]["checks.maintainer_feedback"] == {"before": True, "after": False}
    assert "-old explanation" in result["diff"] and "+new explanation" in result["diff"]
    assert cli.main(["history", str(root), "--finding", "f-one", "--revision", "older", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["compared_revision"] == "older"
    with pytest.raises(ConfigError, match="available: older"):
        history.inspect_history(root, finding_id="f-one", revision="unrelated")


def test_history_is_available_in_a_selected_export(tmp_path):
    root = tmp_path / "run"
    saved(root)
    package = export_bundle(root, tmp_path / "finding.tar.gz", finding_id="f-one", include_history=True)
    result = history.inspect_history(package, diff=True)
    assert result["finding_id"] == "f-one"
    assert [r["revision"] for r in result["revisions"]] == ["older", "current"]
    assert "unrelated" not in json.dumps(result)


def test_old_reports_without_revision_metadata_still_work(tmp_path):
    root = tmp_path / "run"
    saved(root)
    (root / "results/history/older/revision.json").unlink()
    result = history.inspect_history(root / "results/findings/f-one", diff=True)
    assert result["revisions"][0]["cause"] == "legacy revision"
