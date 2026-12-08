import json

from fbv3 import cli, triage
from fbv3.bundles import export_bundle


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
