import json

from fbv3.jvm import build_attempts
from fbv3.jvm.evidence import digest, save


def test_rejected_build_exports_diagnostics_without_build_outputs(tmp_path, monkeypatch):
    build = tmp_path / "builds/1"
    (build / "harness/fuzz").mkdir(parents=True)
    (build / "out").mkdir()
    (build / "harness/fuzz/Target.java").write_text("class Target {}\n")
    (build / "build.log").write_text("real compiler diagnostic\n")
    (build / "out/library.jar").write_bytes(b"not part of diagnostic export")
    save(tmp_path / "recipes/1.json", {"target_class": "fuzz.Target"})
    (tmp_path / "events.jsonl").write_text(json.dumps({"event": "jvm_build_rejected", "round": 1, "reason": "missing dependency"}) + "\n")
    result = build_attempts.publish(tmp_path)
    assert result[0]["status"] == "rejected" and result[0]["reason"] == "missing dependency"
    exported = tmp_path / "results/jvm-build-attempts/1"
    assert (exported / "build.log").read_bytes() == (build / "build.log").read_bytes()
    assert all(digest(exported / row["path"]) == row["sha256"] for row in result[0]["files"])
    assert not result[0]["runtime_included"] and not (exported / "out").exists()
    monkeypatch.setattr(build_attempts, "MAX_FILE", 10)
    assert any(row["path"] == "build.log" for row in build_attempts.publish(tmp_path)[0]["omitted"])


def test_readable_jvm_analysis_includes_source_selected_receiver(tmp_path):
    value = {"status": "completed", "analysis": {"overview": "Library", "components": [],
        "input_surfaces": [], "build_notes": "Maven", "existing_fuzzers": [], "candidates": [{
            "rank": 1, "function": "app.Parser.parse", "description": "Parse", "input": "bytes",
            "call_path": "public API", "prerequisites": "default factory", "selection_reason": "external input",
            "citations": ["Parser.java:2"], "jvm_entry_setup": {"description": "default parser",
                "receiver_call": "app.Parser.<init>()V", "citations": ["Parser.java:1"]}}]}}
    directory = tmp_path / "results/program"
    save(directory / "analysis.json", value)
    build_attempts.restore_analysis(tmp_path)
    text = (directory / "program.md").read_text()
    assert "app.Parser.<init>()V" in text and "Parser.java:1" in text
    assert json.loads((directory / "analysis.json").read_text()) == value
