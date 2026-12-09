import json
from html.parser import HTMLParser

from fbv3 import cli, html_report


class Elements(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags = []

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))


def test_offline_report_escapes_all_finding_content_and_unsafe_links():
    payload = '</script><img src=x onerror="alert(1)">'
    summary = {"name": payload, "run_id": "id", "status": "completed", "triage": {"findings": [
        {"id": "../../escape", "status": payload, "analysis": {"title": payload, "root_cause": payload}},
        {"id": "f 雪", "status": "needs_review", "upstream_status": "known_issue", "analysis": {"title": "Safe"}}]}}
    output = html_report.render(summary)
    parser = Elements()
    parser.feed(output)
    assert sum(tag == "script" for tag, _ in parser.tags) == 1
    assert not any(tag == "img" or any(key.startswith("on") for key in attrs) for tag, attrs in parser.tags)
    links = [attrs["href"] for tag, attrs in parser.tags if tag == "a"]
    assert all(not link.startswith(("http", "javascript:", "/")) and ".." not in link for link in links)
    assert "results/findings/f%20%E9%9B%AA/report.md" in links
    assert "&lt;/script&gt;&lt;img" in output
    assert 'id="search"' in output and 'id="ready"' in output
    assert "new upstream issue" in output


def test_html_view_works_for_a_saved_summary_without_database(tmp_path, capsys):
    summary = {"name": "empty", "status": "completed", "run_id": "abc"}
    (tmp_path / "result.json").write_text(json.dumps(summary))
    assert cli.main(["view", str(tmp_path), "--html"]) == 0
    assert "No triaged findings" in (tmp_path / "report.html").read_text()
    assert str(tmp_path / "report.html") in capsys.readouterr().out
    assert not (tmp_path / "fbv3.sqlite").exists()


def test_html_readiness_distinguishes_known_and_resolved_findings():
    from test_sarif import evidence
    output = html_report.render({"triage": {"findings": [
        {**evidence(), "id": "known", "status": "confirmed", "upstream_status": "known_issue"},
        {**evidence(), "id": "duplicate", "status": "duplicate"},
        {**evidence(), "id": "pending", "status": "needs_review"}]}})
    assert 'data-label="Readiness">Held</td>' in output
    assert 'data-label="Readiness">Resolved</td>' in output
    assert 'data-label="Readiness">Needs review</td>' in output


def test_refusal_has_a_prominent_escaped_stop_notice():
    output = html_report.render({"name": "tinyexpr", "status": "incomplete", "stages": ["directed"],
        "provider_refusal": {"backend": "codex", "role": "finder", "message": "<img src=x> denied"}})
    parser = Elements()
    parser.feed(output)
    assert 'role="alert"' in output and "Scan stopped by the provider" in output
    assert "&lt;img src=x&gt; denied" in output
    assert not any(tag == "img" for tag, _ in parser.tags)
    assert 'aria-label="Scan stages"' in output


def test_html_feedback_view_keeps_answers_bound_to_original_text():
    from fbv3 import policy
    payload = '<img src=x onerror="bad()">'
    statement = policy.new_feedback(project="p", finding_id="f", decision="needs_information", message=payload, source="email:upstream/1")
    response = {"feedback_id": statement["id"], "response": "Specific answer", "evidence": "production/run.log"}
    finding = {"id": "f", "status": "needs_review", "upstream_feedback": [statement],
        "analysis": {"feedback_responses": [response]}, "feedback_resolution": policy.evaluate_feedback([statement], [response])}
    summary = {"triage": {"findings": [finding]}}
    rendered = html_report.render(summary)
    parser = Elements()
    parser.feed(rendered)
    assert "Specific answer" in rendered and "production/run.log" in rendered
    assert not any(tag == "img" for tag, _ in parser.tags)
    assert 'id="feedback"' in rendered and 'data-feedback="false"' in rendered
    statement["message"] = "The maintainer edited the request."
    rendered = html_report.render(summary)
    assert "Specific answer" not in rendered
    assert 'data-feedback="true"' in rendered and "No individually recorded response" in rendered
