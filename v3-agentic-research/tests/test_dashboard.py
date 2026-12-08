import json
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote

from fbv3 import cli, dashboard


class Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links, self.tags = [], []

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        self.tags.append((tag, values))
        if tag == "a":
            self.links.append(values.get("href"))


def test_dashboard_links_relocated_reports_and_escapes_untrusted_names(tmp_path, capsys):
    root = tmp_path / "runs"
    run = root / 'space #" 中文'
    run.mkdir(parents=True)
    payload = '</script><img src=x onerror="bad()">'
    (run / "result.json").write_text(json.dumps({"name": payload, "run_id": "abc", "status": "completed",
        "triage": {"findings": [{"id": "f", "status": "needs_review", "feedback_pending": True}]}}))
    (run / "report.html").write_text("saved report")
    (root / "empty").mkdir()
    output = tmp_path / "index" / "dashboard.html"
    assert cli.main(["dashboard", str(root), "-o", str(output), "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert len(result["runs"]) == 1 and result["runs"][0]["feedback_pending"] == 1
    parser = Links()
    parser.feed(output.read_text())
    assert len(parser.links) == 1
    assert (output.parent / unquote(parser.links[0])).resolve() == run / "report.html"
    assert sum(tag == "script" for tag, _ in parser.tags) == 1
    assert not any(tag == "img" or any(key.startswith("on") for key in attrs) for tag, attrs in parser.tags)
    assert not (root / "empty/fbv3.sqlite").exists()


def test_dashboard_does_not_promote_unpublished_reports(tmp_path, monkeypatch):
    root = tmp_path / "runs"
    (root / "active").mkdir(parents=True)
    monkeypatch.setattr(dashboard.report, "load", lambda path: {"name": "active", "status": "completed",
        "operation": {"kind": "triage", "running": True}, "triage": {"findings": [{"id": "f"}]}})
    monkeypatch.setattr(dashboard.report, "is_reportable", lambda finding: True)
    monkeypatch.setattr(dashboard.report, "pending_refresh", lambda path: True)
    data = dashboard.collect(root)
    assert data["runs"][0]["ready"] == 0 and data["runs"][0]["publication_pending"]
    rendered = dashboard.render(data, root / "index.html")
    assert 'data-attention="True"' in rendered and 'data-active="True"' in rendered
    assert "triage running" in rendered


def test_run_lists_survive_broken_links_and_keep_external_runs_out(tmp_path, capsys):
    root = tmp_path / "runs"
    local = root / "local"
    external = tmp_path / "external"
    for path in (local, external):
        path.mkdir(parents=True)
        (path / "result.json").write_text(json.dumps({"name": path.name, "status": "completed"}))
    (root / "broken").symlink_to(root / "missing", target_is_directory=True)
    (root / "outside").symlink_to(external, target_is_directory=True)
    assert [r["name"] for r in dashboard.collect(root)["runs"]] == ["local"]
    assert cli.main(["runs", str(root), "--json"]) == 0
    assert [r["name"] for r in json.loads(capsys.readouterr().out)] == ["local"]


def test_run_list_shows_active_retriage_and_blocks_unpublished_count(tmp_path, monkeypatch, capsys):
    root = tmp_path / "runs"
    (root / "active").mkdir(parents=True)
    monkeypatch.setattr(dashboard.report, "load", lambda path: {"status": "completed", "reportable_bugs": 1,
        "operation": {"kind": "triage", "running": True}})
    monkeypatch.setattr(dashboard.report, "pending_refresh", lambda path: True)
    assert cli.main(["runs", str(root), "--json"]) == 0
    value = json.loads(capsys.readouterr().out)[0]
    assert value["reportable_bugs"] == 0 and value["publication_pending"]
    assert cli.main(["runs", str(root)]) == 0
    assert "triage running" in capsys.readouterr().out


def test_dashboard_budget_keeps_previous_complete_page(tmp_path, monkeypatch, capsys):
    root = tmp_path / "runs"
    for name in ("one", "two"):
        (root / name).mkdir(parents=True)
    output = root / "fbv3-dashboard.html"
    output.write_text("previous complete page")
    now = [100.0]
    visited = []
    monkeypatch.setattr(dashboard.time, "monotonic", lambda: now[0])

    def slow_load(path):
        visited.append(path)
        now[0] += 61
        return {"name": path.name, "status": "completed"}

    monkeypatch.setattr(dashboard.report, "load", slow_load)
    assert cli.main(["dashboard", str(root), "--budget", "1"]) != 0
    assert len(visited) == 1
    assert output.read_text() == "previous complete page"
    assert "wall-clock budget" in capsys.readouterr().err
