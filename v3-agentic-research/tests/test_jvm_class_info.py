import base64
import hashlib
import json
import os
from pathlib import Path

import pytest

from fbv3.jvm.class_info import FORMAT, execute, launcher, parse
from fbv3.jvm.evidence import bundle_manifest


def test_class_inspection_requires_complete_matching_member_inventory():
    enc = lambda value: base64.b64encode(value.encode()).decode()
    header = "H\t" + FORMAT + "\t21\t" + enc("p.C") + "\t" + enc("file:/out/p/C.class") + "\t" + "a" * 64 + "\tpublic\t\n"
    row = "C\t" + enc("p.C") + "\t" + enc("<init>") + "\t" + enc("(Ljava/lang/String;)V") + "\t1\t\n"
    result = parse((header + row + "Z\t1\n").encode(), "p.C", "public")
    assert result["members"][0]["descriptor"] == "(Ljava/lang/String;)V"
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
