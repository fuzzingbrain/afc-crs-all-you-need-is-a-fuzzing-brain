from fbv3.agent.tools import server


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
