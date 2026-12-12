import json
import hashlib
import os
import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest

from fbv3.jvm.build_symbols import candidates, class_path, inspect, missing_classes
from fbv3.jvm.evidence import bundle_manifest
from fbv3.jvm.runner import Campaign


def test_missing_classes_uses_actual_compiler_diagnostics():
    recipe = {"harness_code": "import a.b.Wanted; import x.y.Unrelated;", "harness_sources": {"Helper.java": "import c.d.Second;"}}
    output = """/harness/Fuzz.java:9: error: package wrong.pkg does not exist
import wrong.pkg.Wanted;
                ^
  symbol: class Wanted
  symbol:   class Second
  symbol: class Missing
"""
    assert missing_classes(output, recipe) == ["wrong.pkg.Wanted", "a.b.Wanted", "c.d.Second", "Missing"]
    assert candidates(Path("/missing"), [], [], deadline=None)["candidates"] == []


def test_incomplete_classpath_excludes_missing_and_escaping_outputs(tmp_path):
    (tmp_path / "classes").mkdir()
    (tmp_path / "deps").mkdir()
    (tmp_path / "deps/real.jar").write_bytes(b"archive")
    (tmp_path / "escape").symlink_to("/tmp")
    recipe = {"class_path": ["missing", "classes", "escape", "../../outside.jar"],
              "project_classes": ["classes"], "class_path_dirs": ["deps"]}
    assert class_path(recipe, tmp_path) == ["classes", "deps/real.jar"]
    assert not inspect({}, "java.lang.String", 10)["ok"]


@pytest.mark.docker
def test_real_petclinic_dependency_accepts_nested_source_class_name(tmp_path):
    selected = os.environ.get("FBV3_TEST_JVM_BUILD_SYMBOLS_RUN")
    if not selected:
        pytest.skip("set the original completed Petclinic/Qwen failed build")
    previous = Path(selected).resolve()
    source = json.loads((previous / "results/source.json").read_text())
    assert source["source_commit"] == "1a87d2987d2cb7bd4247859db286b068cad1c40c" and not source["source_dirty"]
    output = previous / "builds/2/out"
    recipe = json.loads((previous / "recipes/2.json").read_text())
    task = json.loads((previous / "task.json").read_text())
    files = bundle_manifest(output)
    cfg = {"image": task["jvm"]["build_image"], "build_out": str(output), "runtime_files": files,
           "recipe": {"class_path": class_path(recipe, output)},
           "build_sha256": hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest(),
           "campaign": str(tmp_path / "shared/build"), "memory_mb": 1024, "cpus": 1}
    ctx = {"ws_root": str(tmp_path / "shared"), "jvm_build": cfg}
    value = inspect(ctx, "org.springframework.boot.Banner.Mode", 120)
    assert value["ok"] and value["class_name"] == "org.springframework.boot.Banner$Mode", value
    assert any(row["name"] == "valueOf" and row["descriptor"] ==
               "(Ljava/lang/String;)Lorg/springframework/boot/Banner$Mode;" for row in value["members"])
    simple = inspect(ctx, "Mode", 120)
    assert value["class_name"] in {row["class_name"] for row in simple["candidates"]}
    assert bundle_manifest(output) == files
    (tmp_path / "control.json").write_text(json.dumps({"source": source, "image": cfg["image"],
        "resolved": value, "simple_name": simple}, indent=2) + "\n")


@pytest.mark.docker
@pytest.mark.parametrize("number,version", [(0, 8), (1, 27)])
def test_real_compiler_class_inspection_supports_jdk8_and_jdk27(tmp_path, number, version):
    selected = os.environ.get("FBV3_TEST_JVM_BUILD_JDK_RUNS")
    if not selected:
        pytest.skip("set the completed Java 8/27 JsonSanitizer controls")
    root = Path(selected).resolve() / f"test_real_java_versions_keep_c{number}" / "old"
    result = json.loads((root / "result.json").read_text())
    assert result["source"]["source_commit"] == "3c41873bb623d04f103c4c689c4efd44fa1eb03f"
    assert not result["source"]["source_dirty"]
    runtime = json.loads((root / "lg/jvm/jvm-runtime.json").read_text())
    output = root / "lg/jvm/out/address"
    cfg = {"image": runtime["image"], "build_out": str(output), "runtime_files": runtime["files"],
           "recipe": {"class_path": class_path(runtime["recipe"], output)},
           "build_sha256": hashlib.sha256(json.dumps(runtime, sort_keys=True).encode()).hexdigest(),
           "campaign": str(tmp_path / "shared/build"), "memory_mb": 1024, "cpus": 1}
    value = inspect({"ws_root": str(tmp_path / "shared"), "jvm_build": cfg}, "com.google.json.JsonSanitizer", 120)
    assert value["ok"] and value["java_version"] == version, value
    assert any(row["name"] == "sanitize" and row["descriptor"] == "(Ljava/lang/String;)Ljava/lang/String;" for row in value["members"])
    (tmp_path / "control.json").write_text(json.dumps({"source": result["source"], "image": runtime["image"],
        "java_version": version, "inspection": value}, indent=2) + "\n")


@pytest.mark.docker
@pytest.mark.parametrize("round_number,expected,selected_class,member", [
    (2, {"org.springframework.ui.ExtendedModelMap", "org.springframework.web.servlet.mvc.support.RedirectAttributesModelMap"},
     "org.springframework.web.servlet.mvc.support.RedirectAttributesModelMap", ("<init>", "()V")),
    (4, {"org.springframework.boot.web.server.context.WebServerApplicationContext"},
     "org.springframework.boot.web.server.context.WebServerApplicationContext",
     ("getWebServer", "()Lorg/springframework/boot/web/server/WebServer;")),
])
def test_real_petclinic_failed_build_exposes_actual_spring_api(tmp_path, round_number, expected, selected_class, member):
    selected = os.environ.get("FBV3_TEST_JVM_BUILD_SYMBOLS_RUN")
    if not selected:
        pytest.skip("set the original completed Petclinic/Qwen failed build")
    previous = Path(selected).resolve()
    result = json.loads((previous / "result.json").read_text())
    assert result["source"]["source_commit"] == "1a87d2987d2cb7bd4247859db286b068cad1c40c"
    assert not result["source"]["source_dirty"]
    original = previous / "builds" / str(round_number)
    directory = tmp_path / "builds" / str(round_number)
    directory.mkdir(parents=True)
    shutil.copytree(original / "out", directory / "out", copy_function=os.link)
    shutil.copy2(original / "build.log", directory / "build.log")
    recipe = json.loads((previous / "recipes" / f"{round_number}.json").read_text())
    task = json.loads((previous / "task.json").read_text())
    workspace = tmp_path / "shared"
    shutil.copytree(previous / "shared/jvm-toolchain", workspace / "jvm-toolchain", copy_function=os.link)
    runner = object.__new__(Campaign)
    runner.build_image, runner.deadline = task["jvm"]["build_image"], None
    runner.image = task["jvm"]["image"]
    runner.ws = SimpleNamespace(root=workspace, path=lambda p: workspace / p,
                                to_container=lambda p: "/ws/" + p.relative_to(workspace).as_posix())
    runner.task = SimpleNamespace(integrate=SimpleNamespace(build_memory_mb=2048, build_cpus=1))
    runner.record_build_symbols(recipe, directory, (directory / "build.log").read_text(errors="replace"))
    names = {row["class_name"] for row in runner.build_symbol_feedback["candidates"]}
    assert expected <= names
    assert "org.springframework.ui.support.ExtendedModelMap" not in names
    ctx = {"ws_root": str(workspace), "jvm_build": runner.build_symbol_context}
    resolved = inspect(ctx, selected_class, 120)
    assert resolved["ok"] and resolved["resource_sha256"], resolved
    assert any((row["name"], row["descriptor"]) == member for row in resolved["members"])
    witness = json.loads((workspace / resolved["witness"].removeprefix("/ws/")).read_text())
    assert witness["purpose"] == "failed-build-repair" and "runtime_sha256" not in witness
    assert witness["build_sha256"] == runner.build_symbol_context["build_sha256"]
    assert bundle_manifest(directory / "out") == bundle_manifest(original / "out")
    from fbv3.jvm.build_attempts import publish
    from fbv3.jvm.evidence import save
    save(tmp_path / "recipes" / f"{round_number}.json", recipe)
    (tmp_path / "events.jsonl").write_text(json.dumps({"event": "jvm_build_rejected", "round": round_number,
        "reason": "original real compiler diagnostic"}) + "\n")
    published = publish(tmp_path)
    assert published[0]["status"] == "rejected" and not published[0]["runtime_included"]
    exported_names = {row["path"] for row in published[0]["files"]}
    assert "class-symbols.json" in exported_names and any(name.endswith("/witness.json") for name in exported_names)
    (tmp_path / "control.json").write_text(json.dumps({"source": result["source"],
        "build_image": runner.build_image, "missing_classes": runner.build_symbol_feedback,
        "resolved": resolved, "build_sha256": witness["build_sha256"],
        "portable_diagnostics": published[0]}, indent=2) + "\n")
