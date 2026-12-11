import json
from pathlib import Path

import pytest

from fbv3.config import ConfigError
from fbv3.jvm.evidence import bundle_manifest, coverage_xml, fault, validate_recipe


def recipe():
    return dict(build_sh="javac ...", target_class="fuzz.ParserFuzzer", harness_path="fuzz/ParserFuzzer.java",
        harness_code="class ParserFuzzer {}", class_path=["library.jar", "harness"],
        project_classes=["library.jar"], instrumentation_includes=["org.example.**"])


@pytest.mark.parametrize("path", ["../escape", "/absolute", "ok/../../escape", "C:\\file", "bad\nname"])
def test_recipe_rejects_escaping_bundle_paths(path):
    value = recipe()
    value["class_path"] = [path]
    with pytest.raises(ConfigError):
        validate_recipe(value)


def test_runtime_manifest_rejects_symlink(tmp_path):
    (tmp_path / "target").write_bytes(b"class")
    (tmp_path / "alias").symlink_to("target")
    with pytest.raises(ConfigError, match="symlink"):
        bundle_manifest(tmp_path)


def test_jvm_fault_uses_deepest_cause_and_ignores_driver():
    output = '''== Java Exception: java.lang.RuntimeException: wrapper
 at fuzz.ParserFuzzer.fuzzerTestOneInput(ParserFuzzer.java:8)
Caused by: java.lang.ArrayIndexOutOfBoundsException: Index 4
 at org.example.Parser.read(Parser.java:42)
 at fuzz.ParserFuzzer.fuzzerTestOneInput(ParserFuzzer.java:8)
 at com.code_intelligence.jazzer.driver.FuzzTargetRunner.runOne(FuzzTargetRunner.java:2)
'''
    actual = fault(output, "fuzz.ParserFuzzer")
    assert actual["class"] == "java.lang.ArrayIndexOutOfBoundsException"
    assert actual["frames"] == [["org.example.Parser.read", "Parser.java", 42]]
    assert fault("ERROR: ClassNotFoundException: test", "fuzz.ParserFuzzer") is None


def test_jacoco_counts_only_unambiguous_project_sources(tmp_path):
    source = tmp_path / "source"
    p = source / "src/main/java/org/example/Parser.java"
    p.parent.mkdir(parents=True)
    p.write_text("package org.example; class Parser {}")
    xml = tmp_path / "report.xml"
    xml.write_text('''<report><package name="org/example"><class name="org/example/Parser" sourcefilename="Parser.java">
      <method name="read" desc="([B)V" line="12"><counter type="METHOD" missed="0" covered="1"/></method>
      <counter type="METHOD" missed="2" covered="1"/><counter type="BRANCH" missed="3" covered="4"/>
      </class><class name="org/example/Fuzzer" sourcefilename="Fuzzer.java"><counter type="METHOD" missed="0" covered="99"/></class>
      </package></report>''')
    value = coverage_xml(xml, source)
    assert value["counters"]["METHOD"] == {"covered": 1, "total": 3}
    assert value["counters"]["BRANCH"] == {"covered": 4, "total": 7}
    assert value["methods"][0]["file"] == "src/main/java/org/example/Parser.java"


def test_cli_resolves_jvm_and_rejects_afl():
    from fbv3.cli import build_parser, task_from_args
    parser = build_parser()
    args = ["scan", "https://github.com/OWASP/json-sanitizer.git", "--language", "jvm", "--backend", "local"]
    value = task_from_args(parser.parse_args(args))
    assert value.language == "jvm" and not value.agents.fallback
    with pytest.raises(ConfigError, match="Jazzer"):
        task_from_args(parser.parse_args(args + ["--set", "engine=afl"]))


def test_plain_java_reproducer_matches_jazzer_fault():
    from fbv3.triage import same_fault
    from fbv3.fuzz.signature import compute_signature, source_frames
    trace = " at org.example.Parser.read(Parser.java:42)\n at org.example.Api.parse(Api.java:8)\n"
    jazzer = "== Java Exception: java.lang.ArrayIndexOutOfBoundsException: 4\n" + trace
    plain = 'Exception in thread "main" java.lang.ArrayIndexOutOfBoundsException: 4\n' + trace + " at App.main(App.java:3)\n"
    signature = compute_signature(jazzer)
    expected = {"crash_class": signature.crash_class, "top_frames": signature.frames}
    assert same_fault(expected, plain, 1)
    assert not same_fault(expected, plain.replace("Parser.java:42", "Parser.java:43"), 1)
    assert not same_fault(expected, plain.replace("ArrayIndexOutOfBoundsException", "IllegalArgumentException"), 1)
    assert source_frames(plain)[0] == ["org.example.Parser.read", "Parser.java", 42]


def test_jvm_resume_binds_source_and_complete_runtime(tmp_path):
    from fbv3.config import Task
    from fbv3.jvm.continuation import prepare
    from fbv3.jvm.evidence import save
    from fbv3.provenance import source_fingerprint
    source, group = tmp_path / "source", tmp_path / "lg/jvm"
    source.mkdir()
    (source / "Parser.java").write_text("class Parser {}")
    runtime = group / "out/address"
    runtime.mkdir(parents=True)
    (runtime / "fbv3-jvm").write_text("launcher")
    save(group / "jvm-build.json", recipe())
    save(group / "jvm-runtime.json", {"recipe": recipe(), "source_sha256": source_fingerprint(source),
         "image": "sha256:123", "files": bundle_manifest(runtime)})
    row = {"id": "parent", "task": json.dumps(Task(name="test", project="test", language="jvm",
           source_dir=str(source), stages=("integrate", "directed")).to_dict())}
    task = prepare(tmp_path, row, output=str(tmp_path.parent / (tmp_path.name + "-next")))
    assert task.jvm.initial_runtime == str(group)
    assert task.jvm.image == "sha256:123"
    (runtime / "fbv3-jvm").write_text("changed")
    with pytest.raises(ConfigError, match="changed"):
        prepare(tmp_path, row)


def test_jvm_container_uses_valid_writable_mount_mode(tmp_path, monkeypatch):
    from types import SimpleNamespace
    from fbv3.jvm.runner import Campaign
    from fbv3.sandbox import docker
    campaign = object.__new__(Campaign)
    campaign.task = SimpleNamespace(directed=SimpleNamespace(fuzzer_memory_mb=1024, fuzzer_cpus=1))
    campaign.run_id, campaign.image = "test", "installed-image"
    campaign.pool = SimpleNamespace(stopped=None)
    campaign.timeout = lambda value: value
    commands = []
    monkeypatch.setattr(docker, "run_container", lambda cmd, **kw: commands.append(cmd))
    campaign.container(["true"], [(tmp_path, "/work", "")], timeout=10)
    assert any("target=/work" in item and "readonly" not in item for item in commands[0])
