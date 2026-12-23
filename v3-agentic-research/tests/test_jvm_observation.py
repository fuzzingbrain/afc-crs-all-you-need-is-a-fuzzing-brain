import hashlib
import json
import subprocess
from pathlib import Path

import pytest

from fbv3.core.jvm import observation
from fbv3.core.jvm.evidence import bundle_manifest, digest


def test_observation_launcher_preserves_runtime_setup_and_shell_literals():
    recipe = {"jvm_args": ["--module-path={runtime}/mods", "--add-modules=example"],
        "runtime_env": {"EXAMPLE": "literal $(false) {runtime}"},
        "workdir_files": ["config/app.properties"], "runtime_setup_sh": "true"}
    text = observation.launcher(recipe, "fuzz_parse", ["project", "lib/name with space.jar"], 1024, 1)
    assert '$here/fuzz_parse-setup.sh' in text and 'FBV3_JVM_WORKDIR' in text
    assert "'literal $(false) '" in text and "-Xmx512m" in text
    assert "/out/project:/out/lib/name with space.jar:/observer/classes" in text
    assert text.endswith("fbv3.observe.Observation /input\n")


def test_observation_retains_compile_failure_and_rejects_target_class_shadowing(tmp_path, monkeypatch):
    from fbv3.common.sandbox import docker
    build, workspace = tmp_path / "runtime", tmp_path / "shared"
    (build / "project/p").mkdir(parents=True)
    (build / "project/p/Real.class").write_bytes(b"retained target")
    runtime = {"recipe": {"class_path": ["project"], "project_classes": ["project"]},
        "files": bundle_manifest(build), "image": "sha256:image"}
    identity = hashlib.sha256(json.dumps(runtime, sort_keys=True).encode()).hexdigest()
    cfg = {"recipe": runtime["recipe"], "binary": "fuzz_parse",
        "runtime_sha256": identity, "runtime_files": runtime["files"], "image": runtime["image"],
        "build_out": str(build), "campaign": str(workspace / "fuzz/1"), "memory_mb": 1024, "cpus": 1}
    path = tmp_path / "input"
    path.write_bytes(b"input")
    calls = []
    def failed(args, **kwargs):
        calls.append(args)
        return subprocess.CompletedProcess(args, 1, b"", b"actual compiler diagnostic")
    monkeypatch.setattr(docker, "run_container", failed)
    result = observation.execute({"ws_root": str(workspace), "jvm": cfg}, "invalid source", path, 30)
    assert not result["ok"] and result["exit_code"] is None and result["compile_exit_code"] == 1
    assert "actual compiler diagnostic" in result["error"] and len(calls) == 1
    witness = json.loads((workspace / result["witness"].removeprefix("/ws/")).read_text())
    assert not witness["execution_complete"] and witness["files"]["input"] == digest(path)
    path_of = workspace / result["witness"].removeprefix("/ws/")
    assert observation.checked(path_of.parent, identity, runtime["image"]) == witness
    (path_of.parent / "compile.log").write_bytes(b"changed compiler diagnostic")
    with pytest.raises(ValueError):
        observation.checked(path_of.parent, identity, runtime["image"])
    with pytest.raises(ValueError, match="64 KiB"):
        observation.execute({"ws_root": str(workspace), "jvm": cfg}, "x" * 65537, path, 30)
    def wrong_namespace(args, **kwargs):
        calls.append(args)
        root = next(p for p in Path(cfg["campaign"]).glob("api-observations/*") if not (p / "compile.log").exists())
        for name in ("fbv3/observe/Observation.class", "p/Real.class"):
            dest = root / "classes" / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(b"compiled")
        return subprocess.CompletedProcess(args, 0, b"", b"")
    monkeypatch.setattr(docker, "run_container", wrong_namespace)
    result = observation.execute({"ws_root": str(workspace), "jvm": cfg}, "source", path, 30)
    assert not result["ok"] and "nested classes" in result["error"] and len(calls) == 2
