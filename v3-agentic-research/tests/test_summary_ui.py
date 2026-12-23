import json
from html.parser import HTMLParser
from pathlib import Path

from fbv3 import cli, html_report, report, summary_ui
from fbv3.display import absolute_path


class Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags = []

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))


def finding():
    return {"id": "f space", "status": "needs_review", "reason": "Scope still needs review",
            "report": "results/findings/f space/report.md", "basic_verified": True,
            "upstream_status": "known_issue", "existing_issue_gate": {"matched": [
                {"url": "https://github.com/example/project/pull/12", "title": "Existing issue"}]}}


def test_absolute_paths_follow_the_host_and_workspace_boundary(monkeypatch, tmp_path):
    monkeypatch.setenv("FBV3_HOST_WORKSPACE", r"C:\Users\Owner\My workspace")
    assert absolute_path("/workspace/runs/run/report.md") == r"C:\Users\Owner\My workspace\runs\run\report.md"
    monkeypatch.setenv("FBV3_HOST_WORKSPACE", "/Users/owner/My workspace")
    assert absolute_path("/workspace/runs/run/report.md") == "/Users/owner/My workspace/runs/run/report.md"
    assert absolute_path("/workspace-other/report.md") == str(Path("/workspace-other/report.md").absolute())
    monkeypatch.delenv("FBV3_HOST_WORKSPACE")
    assert absolute_path(tmp_path / "report.md") == str(tmp_path / "report.md")


def test_summary_renders_relocatable_links_and_filters_unsafe_upstream_urls(tmp_path):
    item = finding()
    item["analysis"] = {"title": '</script><img src=x onerror="bad()">'}
    item["tracked_upstream"] = ["javascript:alert(1)", "https://user:secret@example.com/issue", "https://example.com/\nissue",
                                "https://github.com/example/project/pull/12"]
    summary = {"run_dir": str(tmp_path), "triage": {"findings": [item]}}
    content = summary_ui.render(summary)
    parser = Links()
    parser.feed(content)
    links = [attrs["href"] for tag, attrs in parser.tags if tag == "a"]
    assert "https://github.com/example/project/pull/12" in links
    assert sum(link.startswith("https:") for link in links) == 1
    assert "results/findings/f%20space/report.md" in links
    assert str(tmp_path / item["report"]) in content
    assert "Scope still needs review" in content and "Harness: passed" in content
    assert sum(tag == "script" for tag, _ in parser.tags) == 1
    assert not any(tag == "img" or any(k.startswith("on") for k in attrs) for tag, attrs in parser.tags)
    assert "javascript:" not in content and "secret@" not in content


def test_old_or_moved_summary_uses_current_location_and_creates_no_database(tmp_path, capsys):
    item = finding()
    summary = {"run_dir": "/old/location", "name": "project", "exported_findings": [item["id"]],
               "triage": {"findings": [item]}}
    (tmp_path / "result.json").write_text(json.dumps(summary))
    assert cli.main(["summary", str(tmp_path), "--html"]) == 0
    assert str(tmp_path / "summary.html") in capsys.readouterr().out
    loaded = report.load(tmp_path)
    terminal = report.render(loaded)
    assert str(tmp_path / item["report"]) in terminal
    assert "https://github.com/example/project/pull/12" in terminal
    assert "/old/location" not in terminal
    assert not (tmp_path / "fbv3.sqlite").exists()
    html_report.write(loaded, tmp_path)
    assert 'href="summary.html"' in (tmp_path / "report.html").read_text()
    assert str(tmp_path / item["report"]) in (tmp_path / "summary.html").read_text()


def test_zero_findings_summary_explains_coverage_and_real_next_actions(tmp_path):
    from fbv3.store import Store
    store = Store(tmp_path)
    store.start_run("customer parser", {})
    store.end_run("incomplete", "budget exhausted")
    summary = {"run_dir": str(tmp_path), "status": "incomplete", "end_reason": "budget exhausted",
               "vhs": {"by_status": {"pending_verify": 2}}, "harness_runs": [{"harness": "parser<unsafe>",
               "functions_analysed": 3, "functions_reused": 2, "functions_queued": 8, "corpus_inputs": 27,
               "coverage_final": {"functions_covered": 11, "functions_total": 14,
                                  "branches_covered": 31, "branches_total": 50}}]}
    content = summary_ui.render(summary)
    assert "Hunt targets" in content and "parser&lt;unsafe&gt;" in content
    assert "5 / 10" in content and "11 / 14" in content and "31 / 50" in content
    assert "Functions to analyse" in content and "Hypotheses to verify" in content
    assert "Continue unfinished work in a new run" in content and "resume" in content
    assert "No triaged findings were recorded." in content
    archived = summary_ui.render({**summary, "exported_findings": ["parser"]})
    assert 'id="next-steps"' not in archived
    store.close()
