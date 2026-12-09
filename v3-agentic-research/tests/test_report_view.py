import json
import time

import pytest

from fbv3 import cli, triage
from fbv3.bundles import export_bundle


def package(tmp_path):
    root = tmp_path / "run"
    finding = {"id": "f", "status": "needs_review", "report": "results/findings/f/report.md"}
    triage._json(root / "result.json", {"run_id": "old", "name": "lib", "status": "completed",
        "triage": {"findings": [finding]}})
    triage._json(root / "results/findings/f/triage.json", finding)
    (root / "report.md").write_text("# Original saved report\n")
    (root / "results/findings/f/report.md").write_text("# Finding\n")
    return root, export_bundle(root, finding_id="f")


def test_selected_archive_view_is_offline_and_database_free(tmp_path, capsys):
    root, archive = package(tmp_path)
    assert cli.main(["view", str(archive)]) == 0
    assert "selected finding package" in capsys.readouterr().out
    assert cli.main(["view", str(archive), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["exported_findings"] == ["f"]
    assert cli.main(["view", str(archive), "--report"]) == 0
    assert "Finding report" in capsys.readouterr().out
    assert not list(tmp_path.rglob("fbv3.sqlite"))


def test_archive_terminal_summary_uses_portable_paths_and_recorded_runtime(tmp_path, capsys):
    root, archive = package(tmp_path)
    assert cli.main(["summary", str(archive)]) == 0
    output = capsys.readouterr().out
    assert "RUN SUMMARY" in output
    assert str(archive) + "!/results/findings/f/report.md" in output
    assert cli.main(["summary", str(archive), "--json"]) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["run_dir"] == str(archive)
    assert summary["findings"][0]["report"] == str(archive) + "!/results/findings/f/report.md"
    assert not list(tmp_path.rglob("fbv3.sqlite"))


def test_archive_summary_can_write_a_persistent_html_view(tmp_path, capsys):
    _, archive = package(tmp_path)
    assert cli.main(["summary", str(archive), "--html"]) == 0
    output = archive.with_name(archive.name.removesuffix(".tar.gz") + "-extracted")
    assert str(output / "summary.html") in capsys.readouterr().out
    assert (output / "results/findings/f/report.md").is_file()
    assert not (output / "fbv3.sqlite").exists()


def test_archive_html_view_retains_the_linked_evidence(tmp_path, capsys):
    root, archive = package(tmp_path)
    assert cli.main(["view", str(archive), "--html"]) == 0
    output = archive.with_name(archive.name.removesuffix(".tar.gz") + "-extracted")
    assert str(output / "report.html") in capsys.readouterr().out
    assert (output / "results/findings/f/report.md").is_file()
    assert cli.main(["view", str(output), "--report"]) == 0
    assert "Finding report" in capsys.readouterr().out
    assert not (output / "fbv3.sqlite").exists()
    assert cli.main(["view", str(archive), "--html"]) == 2
    assert "already exists" in capsys.readouterr().err


def test_unpacked_markdown_keeps_the_saved_report_without_creating_a_store(tmp_path, capsys):
    root, _ = package(tmp_path)
    assert cli.main(["view", str(root), "--report"]) == 0
    assert capsys.readouterr().out == "# Original saved report\n"
    assert cli.main(["view", str(root), "--write"]) == 0
    assert "saved report:" in capsys.readouterr().out
    assert not (root / "fbv3.sqlite").exists()


def test_offline_archive_readers_honor_an_expired_shared_deadline(tmp_path):
    from fbv3 import compare, findings, history
    from fbv3.budget import BudgetExpired
    root, archive = package(tmp_path)
    deadline = time.monotonic() - 1
    with pytest.raises(BudgetExpired):
        with findings.saved_findings(archive, deadline=deadline):
            pytest.fail("expired archive was opened")
    with pytest.raises(BudgetExpired):
        history.inspect_history(archive, deadline=deadline)
    with pytest.raises(BudgetExpired):
        compare.compare(root, archive, deadline=deadline)
