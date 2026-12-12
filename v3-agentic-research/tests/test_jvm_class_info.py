import base64
import hashlib
import json
import os
from pathlib import Path

import pytest

from fbv3.jvm.class_info import FORMAT, LEGACY_FORMAT, execute, launcher, parse
from fbv3.jvm.evidence import bundle_manifest


def test_class_inspection_requires_complete_matching_member_inventory():
    enc = lambda value: base64.b64encode(value.encode()).decode()
    old = "H\t" + LEGACY_FORMAT + "\t21\t" + enc("p.C") + "\t" + enc("file:/out/p/C.class") + "\t" + "a" * 64 + "\tpublic\t"
    header = old.replace(LEGACY_FORMAT, FORMAT) + "\t" + enc("java.lang.Object") + "\t" + enc("java.util.List,java.io.Serializable") + "\t1\n"
    row = "C\t" + enc("p.C") + "\t" + enc("<init>") + "\t" + enc("(Ljava/lang/String;)V") + "\t1\t\n"
    result = parse((header + row + "Z\t1\n").encode(), "p.C", "public")
    assert result["members"][0]["descriptor"] == "(Ljava/lang/String;)V"
    assert result["superclass"] == "java.lang.Object" and result["interfaces"] == ["java.util.List", "java.io.Serializable"]
    assert parse((old + "\n" + row + "Z\t1\n").encode(), "p.C", "public")["members"] == result["members"]
    with pytest.raises(ValueError, match="did not finish"):
        parse((header + row).encode(), "p.C", "public")
    with pytest.raises(ValueError, match="identity"):
        parse((header + row + "Z\t1\n").encode(), "p.Other", "public")


def test_class_inspection_preserves_runtime_paths_and_literal_shell_values():
    recipe = {"jvm_args": ["--module-path={runtime}/modules", "--add-modules=app"],
        "runtime_env": {"EXAMPLE": "literal $(false) {runtime}"}, "workdir_files": ["config/app.properties"],
        "runtime_setup_sh": "true"}
    text = launcher(recipe, ["harness"], "p.Outer$Inner", "public")
    assert "fbv3-jvm-setup.sh" in text and "FBV3_JVM_WORKDIR" in text
    assert "'p.Outer$Inner'" in text and "'literal $(false) '" in text
    assert "--module-path=" in text and ":/out/harness:" in text


@pytest.mark.docker
def test_real_target_jvm_exposes_actual_jdk_and_library_signatures(tmp_path):
    location = os.environ.get("FBV3_TEST_JVM_CLASS_INFO_RUN")
    if not location:
        pytest.skip("set a completed unchanged Commons Text 1.9 run")
    root = Path(location).resolve()
    result = json.loads((root / "result.json").read_text())
    assert result["source"]["source_commit"] == "cb85bed468e99d34b88d0c81fe20eb3b1615660e"
    assert result["source"]["source_dirty"] is False
    runtime = json.loads((root / "lg/jvm/jvm-runtime.json").read_text())
    runtime["image"] = os.environ.get("FBV3_TEST_JVM_CLASS_INFO_IMAGE", runtime["image"])
    ctx = {"ws_root": str(tmp_path / "shared"), "jvm": {"project": "commons-text", "recipe": runtime["recipe"],
        "image": runtime["image"], "build_out": str(root / "lg/jvm/out/address"), "runtime_files": runtime["files"],
        "campaign": str(tmp_path / "shared/fuzz/jvm/1"), "runtime_sha256": hashlib.sha256(json.dumps(runtime, sort_keys=True).encode()).hexdigest(),
        "memory_mb": 1024, "cpus": 1}}
    outputs = {}
    for name in ("javax.script.ScriptEngineManager", "java.net.URLClassLoader", "org.apache.commons.text.StringSubstitutor"):
        value = execute(ctx, name, 120)
        assert value["ok"], value
        witness = json.loads((tmp_path / "shared" / value["witness"].removeprefix("/ws/")).read_text())
        members = witness["inspection"]["members"]
        assert value["resource_sha256"] and witness["runtime_sha256"] == ctx["jvm"]["runtime_sha256"]
        if name.endswith("ScriptEngineManager"):
            constructors = {row["descriptor"] for row in members if row["kind"] == "constructor"}
            assert {"()V", "(Ljava/lang/ClassLoader;)V"} <= constructors
            assert "(Ljava/net/URL;)V" not in constructors
        elif name.endswith("URLClassLoader"):
            assert any(row["kind"] == "constructor" and row["descriptor"] == "([Ljava/net/URL;)V" for row in members)
        else:
            assert any(row["name"] == "replace" and row["descriptor"] == "(Ljava/lang/String;)Ljava/lang/String;" for row in members)
        outputs[name] = value
    assert bundle_manifest(Path(ctx["jvm"]["build_out"])) == runtime["files"]
    (tmp_path / "result.json").write_text(json.dumps({"source": result["source"], "image": runtime["image"],
        "runtime_sha256": ctx["jvm"]["runtime_sha256"], "inspections": outputs}, indent=2) + "\n")


@pytest.mark.docker
def test_real_named_module_class_inspection_uses_runtime_module_path(tmp_path):
    location = os.environ.get("FBV3_TEST_JVM_CLASS_INFO_MODULE_RUN")
    if not location:
        pytest.skip("set a completed real Picocli named-module run")
    root = Path(location).resolve()
    runtime = json.loads((root / "lg/jvm/jvm-runtime.json").read_text())
    ctx = {"ws_root": str(tmp_path / "shared"), "jvm": {"recipe": runtime["recipe"], "image": runtime["image"],
        "build_out": str(root / "lg/jvm/out/address"), "runtime_files": runtime["files"],
        "campaign": str(tmp_path / "shared/fuzz/jvm/1"),
        "runtime_sha256": hashlib.sha256(json.dumps(runtime, sort_keys=True).encode()).hexdigest(), "memory_mb": 1024, "cpus": 1}}
    value = execute(ctx, "picocli.CommandLine", 120)
    assert value["ok"] and value["module_name"] == "info.picocli", value
    (tmp_path / "result.json").write_text(json.dumps(value, indent=2) + "\n")


@pytest.mark.docker
def test_real_canary_hierarchy_explains_snakeyaml_input_shape(tmp_path):
    selected = os.environ.get("FBV3_TEST_JVM_CANARY_SHAPE_RUN")
    if not selected:
        pytest.skip("set the unchanged SnakeYAML blind run with its original runtime")
    from fbv3.jvm.probe import execute as probe
    from fbv3.jvm.evidence import save
    root = Path(selected).resolve()
    source = json.loads((root / "results/source.json").read_text())
    assert source["source_commit"] == "7f5106920d7754ecab734725ba577083e55c7204" and not source["source_dirty"]
    runtime = json.loads((root / "lg/jvm/jvm-runtime.json").read_text())
    campaign = tmp_path / "shared/fuzz/jvm/1"
    for name in ("corpus", "crashes"):
        (campaign / name).mkdir(parents=True)
    ctx = {"ws_root": str(tmp_path / "shared"), "jvm": {"recipe": runtime["recipe"], "image": runtime["image"],
        "source": str(root / "source"), "build_out": str(root / "lg/jvm/out/address"),
        "runtime_files": runtime["files"], "campaign": str(campaign),
        "runtime_sha256": hashlib.sha256(json.dumps(runtime, sort_keys=True).encode()).hexdigest(),
        "memory_mb": 1024, "cpus": 1}}
    inspected = execute(ctx, "jaz.Zer", 90)
    assert inspected["ok"] and "java.util.List" in inspected["interfaces"]
    assert "java.util.Set" not in inspected["interfaces"]
    assert any(m["kind"] == "constructor" and m["descriptor"] == "()V" for m in inspected["members"])
    observations = []
    for shape, data in (("mapping", b"!!jaz.Zer {}\n"), ("sequence", b"!!jaz.Zer []\n")):
        path = tmp_path / shape
        path.write_bytes(data)
        value = probe(ctx, path, 90)
        observations.append({"shape": shape, **{k: value[k] for k in ("input_sha256", "exit_code", "fault", "witness")}})
    assert observations[0]["exit_code"] == 0 and observations[0]["fault"] is None
    assert observations[1]["exit_code"] == 77 and observations[1]["fault"]["class"].endswith("FuzzerSecurityIssueHigh")
    assert bundle_manifest(Path(ctx["jvm"]["build_out"])) == runtime["files"]
    save(tmp_path / "result.json", {"source": source, "image": runtime["image"],
        "inspection": inspected, "observations": observations})
