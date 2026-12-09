import json

from fbv3 import cli, report, terminal_summary
from test_summary_ui import finding


def saved(tmp_path):
    item = finding()
    summary = {"run_id": "abcdef123456789", "name": "project", "status": "completed",
               "vhs": {"total": 16, "with_poc": 10}, "distinct_bugs": 2,
               "triage": {"findings": [item]}}
    (tmp_path / "result.json").write_text(json.dumps(summary))
    return report.load(tmp_path), item


def test_summary_defaults_to_the_terminal_without_writing_html(tmp_path, capsys):
    summary, item = saved(tmp_path)
    assert cli.main(["summary", str(tmp_path)]) == 0
    output = capsys.readouterr().out
    assert "RUN SUMMARY" in output and "| Finding" in output and "H S P R" in output
    assert str(tmp_path / item["report"]) in output
    assert "https://github.com/example/project/pull/12" in output
    assert "Scope still needs review" in output
    assert not (tmp_path / "summary.html").exists()
    assert not (tmp_path / "fbv3.sqlite").exists()
    assert cli.main(["summary", str(tmp_path), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["counts"]["hypotheses"] == 16 and data["counts"]["reportable"] == 0
    assert data["findings"][0]["report"] == str(tmp_path / item["report"])


def test_narrow_tables_keep_copyable_paths_and_links(tmp_path):
    summary, item = saved(tmp_path)
    item = summary["triage"]["findings"][0]
    item["id"] = "target-" + "a" * 80
    item["analysis"] = {"title": "Wide title \u96ea\u96ea\u96ea\x1b[31m\nsecond line"}
    output = terminal_summary.render(summary, width=60)
    assert all(terminal_summary._width(line) <= 60 for line in output.splitlines() if line.startswith(("|", "+")))
    assert item["id"] in output and "\x1b" not in output
    assert str(tmp_path / item["report"]) in output
    assert "https://github.com/example/project/pull/12" in output
    wide = terminal_summary.render(summary, width=120)
    assert "| Upstream" in wide


def test_empty_summary_and_failed_verification_never_claim_success():
    assert "No triaged findings" in terminal_summary.render({})
    data = terminal_summary.data({"triage": {"findings": [{"id": "f", "status": "confirmed"}]}})
    assert data["counts"]["confirmed"] == 1 and data["counts"]["reportable"] == 0
    assert not any(data["findings"][0]["verification"].values())
