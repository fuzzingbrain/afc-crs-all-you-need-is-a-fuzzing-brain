import json

import pytest

from fbv3.jvm.review_citations import checked
from fbv3.tools import server


def test_review_cites_exact_frozen_harness_and_preserves_prior_submission(tmp_path, monkeypatch):
    source, build, session = tmp_path / "source", tmp_path / "build", tmp_path / "session"
    source.mkdir(); (build / "harness/fuzz").mkdir(parents=True); session.mkdir()
    (source / "Parser.java").write_text("class Parser {\n void parse() {}\n}\n")
    recipe = {"harness_path": "fuzz/Target.java", "harness_code": "class Target {\n void drive() {}\n}\n"}
    harness = build / "harness/fuzz/Target.java"
    harness.write_text(recipe["harness_code"])
    monkeypatch.setattr(server, "CTX", {"session_dir": str(session), "jvm": {
        "source": str(source), "project": "library", "recipe": recipe, "build_out": str(build / "out")}})
    citations = ["/src/library/Parser.java:2", "/ws/harness/fuzz/Target.java:2"]
    result = server.submit_jvm_review(True, "Checked actual entry and harness call.", citations)
    assert result["ok"]
    artifact = session / "out/jvm-review.json"; original = artifact.read_bytes()
    assert json.loads(original)["citations"] == ["library/Parser.java:2", citations[1]]
    for invalid in ([citations[1]], [citations[0], citations[1] + " (call)"],
                    [citations[0], "/ws/harness/../outside.java:1"],
                    [citations[0], "/ws/harness/fuzz/Missing.java:1"]):
        assert not server.submit_jvm_review(True, "Evidence", invalid)["ok"]
        assert artifact.read_bytes() == original
    harness.write_text("class Target {\n void changed() {}\n}\n")
    assert not server.submit_jvm_review(True, "Evidence", citations)["ok"]
    assert artifact.read_bytes() == original


def test_review_harness_citation_uses_recorded_source_encoding(tmp_path):
    source, harness = tmp_path / "source", tmp_path / "harness"
    source.mkdir(); harness.mkdir()
    (source / "A.java").write_text("class A {}\n")
    code = "// 中文\nclass Target {}\n"
    recipe = {"harness_path": "Target.java", "harness_code": code, "harness_encoding": "UTF-16LE"}
    (harness / "Target.java").write_bytes(code.encode("utf-16le"))
    assert checked(source, "library", recipe, harness,
        ["library/A.java:1", "/ws/harness/Target.java:1-2"])[1] == "/ws/harness/Target.java:1-2"
