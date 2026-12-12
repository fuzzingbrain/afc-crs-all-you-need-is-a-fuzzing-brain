import hashlib
import inspect
import json
from pathlib import Path

from fbv3.tools import server


def test_file_build_submission_freezes_exact_bytes_and_keeps_previous_on_error(tmp_path, monkeypatch):
    workspace, session = tmp_path / "shared", tmp_path / "shared/sessions/integrator"
    session.mkdir(parents=True)
    monkeypatch.setattr(server, "CTX", {"ws_root": str(workspace), "session_dir": str(session)})
    source = "package fuzz; public class ParserFuzzer {}\n"
    script = "printf '%s\\n' 'literal $(false)'\n"
    (workspace / "source.java").write_text(source)
    (workspace / "build.sh").write_text(script)
    value = {"build_sh": "", "target_class": "fuzz.ParserFuzzer", "harness_path": "fuzz/ParserFuzzer.java",
        "harness_code": "", "class_path": ["project", "harness"], "project_classes": ["project"],
        "instrumentation_includes": ["org.example.**"], "build_sh_file": "/ws/build.sh",
        "harness_code_file": "/ws/source.java"}
    result = server.submit_jvm_build(**value)
    assert result["ok"]
    saved = session / "out/jvm-build.json"
    original = saved.read_bytes()
    assert json.loads(original)["harness_code"] == source and json.loads(original)["build_sh"] == script
    assert result["submitted_files"]["harness_code"]["sha256"] == hashlib.sha256(source.encode()).hexdigest()
    (workspace / "source.java").write_text("changed after submission")
    assert saved.read_bytes() == original
    for changed in ({"harness_code": "also inline"}, {"harness_code_file": "/etc/passwd"},
                    {"harness_code_file": "/ws/../../outside"}):
        assert not server.submit_jvm_build(**{**value, **changed})["ok"]
        assert saved.read_bytes() == original
    (workspace / "source.java").write_bytes(b"x" * (1024 * 1024 + 1))
    assert not server.submit_jvm_build(**value)["ok"] and saved.read_bytes() == original


def test_real_saved_netty_recipe_can_be_resubmitted_without_inline_source(tmp_path, monkeypatch):
    source = Path(__file__).resolve().parents[1] / "runs/jvm-netty-http-rebuild-644aa1c/recipes/1.json"
    if not source.is_file():
        import pytest
        pytest.skip("retained Netty recipe is not installed")
    original = json.loads(source.read_text())
    workspace, session = tmp_path / "shared", tmp_path / "shared/sessions/integrator"
    session.mkdir(parents=True)
    monkeypatch.setattr(server, "CTX", {"ws_root": str(workspace), "session_dir": str(session)})
    allowed = set(inspect.signature(server.submit_jvm_build).parameters)
    args = {key: value for key, value in original.items() if key in allowed}
    assert server.submit_jvm_build(**args)["ok"]
    inline = (session / "out/jvm-build.json").read_bytes()
    for field, filename in (("harness_code", "Target.java"), ("build_sh", "build.sh")):
        (workspace / filename).write_text(args[field], encoding="utf-8")
        args[field] = ""
        args[field + "_file"] = "/ws/" + filename
    result = server.submit_jvm_build(**args)
    assert result["ok"] and (session / "out/jvm-build.json").read_bytes() == inline
    complete = json.loads(inline)
    (workspace / "complete.json").write_text(json.dumps(complete), encoding="utf-8")
    result = server.submit_jvm_build_file("/ws/complete.json")
    assert result["ok"] and (session / "out/jvm-build.json").read_bytes() == inline
    assert result["submitted_files"]["recipe"]["sha256"] == hashlib.sha256((workspace / "complete.json").read_bytes()).hexdigest()


def test_complete_recipe_file_preserves_strict_contract_and_previous_artifact(tmp_path, monkeypatch):
    workspace, session = tmp_path / "shared", tmp_path / "shared/sessions/integrator"
    session.mkdir(parents=True)
    monkeypatch.setattr(server, "CTX", {"ws_root": str(workspace), "session_dir": str(session)})
    source = "package fuzz; public class ParserFuzzer {}\n"
    (workspace / "source.java").write_text(source)
    value = {"build_sh": "mkdir -p $OUT/project $OUT/harness", "target_class": "fuzz.ParserFuzzer",
        "harness_path": "fuzz/ParserFuzzer.java", "harness_code": "", "harness_code_file": "/ws/source.java",
        "class_path": ["project", "harness"], "project_classes": ["project"],
        "instrumentation_includes": ["org.example.**"], "expected_exceptions": [{"exception": "p.ParseException",
        "reason": "documented malformed-input rejection", "citations": ["project/Parser.java:3-4"]}]}
    recipe = workspace / "complete.json"
    recipe.write_text(json.dumps(value))
    assert server.submit_jvm_build_file("/ws/complete.json")["ok"]
    artifact = session / "out/jvm-build.json"
    original, receipt = artifact.read_bytes(), (session / "out/jvm-build-inputs.json").read_bytes()
    assert json.loads(original)["harness_code"] == source
    assert set(json.loads(receipt)) == {"harness_code", "recipe"}
    invalid = [json.dumps({**value, "unknown": True}), json.dumps({**value, "notes": 1}),
        json.dumps({**value, "class_path": "project"}), json.dumps({**value, "fault_format": "invented"}),
        json.dumps({**value, "expected_exceptions": [{**value["expected_exceptions"][0],
            "citations": ["project/Parser.java:3-4 (public API)"]}]}),
        json.dumps({**value, "semantic_properties": [{"id": "x", "predicate": "equals_integer"}]}),
        json.dumps(value)[:-1] + ', "target_class": "fuzz.Other"}',
        json.dumps(value)[:-1] + ', "notes": NaN}', "[]", "{", "x" * (4 * 1024 * 1024 + 1)]
    for raw in invalid:
        recipe.write_text(raw)
        assert not server.submit_jvm_build_file("/ws/complete.json")["ok"]
        assert artifact.read_bytes() == original
        assert (session / "out/jvm-build-inputs.json").read_bytes() == receipt
    assert not server.submit_jvm_build_file("/etc/passwd")["ok"]
    assert server.submit_jvm_build(**{**value, "harness_code": source, "harness_code_file": ""})["ok"]
    assert not (session / "out/jvm-build-inputs.json").exists()
