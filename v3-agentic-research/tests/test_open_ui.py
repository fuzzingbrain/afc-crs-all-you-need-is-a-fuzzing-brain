from fbv3 import cli
from fbv3.report import open_ui


def test_open_prefers_a_saved_summary_and_can_select_live_or_detailed_pages(tmp_path, monkeypatch, capsys):
    opened = []
    monkeypatch.setattr(open_ui.webbrowser, "open", lambda uri: opened.append(uri) or True)
    live = tmp_path / "live.html"
    live.write_text("live")
    assert cli.main(["open", str(tmp_path)]) == 0
    assert opened == [live.as_uri()]
    summary = tmp_path / "summary.html"
    summary.write_text("summary")
    detail = tmp_path / "report.html"
    detail.write_text("report")
    assert cli.main(["open", str(tmp_path), "--print"]) == 0
    assert str(summary) in capsys.readouterr().out and len(opened) == 1
    assert cli.main(["open", str(tmp_path), "--report"]) == 0
    assert opened[-1] == detail.as_uri()
    assert cli.main(["open", str(tmp_path), "--live"]) == 0
    assert opened[-1] == live.as_uri()


def test_open_reports_a_missing_page_without_starting_a_browser(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(open_ui.webbrowser, "open", lambda uri: (_ for _ in ()).throw(AssertionError(uri)))
    assert cli.main(["open", str(tmp_path), "--live"]) == 2
    assert "no live HTML page" in capsys.readouterr().err
