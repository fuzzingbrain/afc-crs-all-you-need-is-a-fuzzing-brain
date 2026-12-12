"""Use the real rejected Petclinic reflection adapter with genuine Spring classes."""
import json
import os
import time
from pathlib import Path

import pytest

from fbv3.bundles import export_bundle, verify_bundle
from fbv3.config import Task
from fbv3.jvm.evidence import bundle_manifest, save
from fbv3.jvm.launch import resolve_class_path
from fbv3.jvm.runner import run
from fbv3.sandbox import docker

pytestmark = pytest.mark.docker


def test_real_petclinic_reflection_adapter_preserves_caught_failures(tmp_path):
    selected = os.environ.get("FBV3_TEST_JVM_BUILD_SYMBOLS_RUN")
    if not selected:
        pytest.skip("set the original Petclinic/Qwen failed build")
    previous = Path(selected).resolve()
    outcome = json.loads((previous / "result.json").read_text())
    assert outcome["source"]["source_commit"] == "1a87d2987d2cb7bd4247859db286b068cad1c40c"
    assert not outcome["source"]["source_dirty"]
    recipe = json.loads((previous / "recipes/1.json").read_text())
    recipe["harness_code"] = recipe["harness_code"].replace("org.springframework.ui.support.ExtendedModelMap",
        "org.springframework.ui.ExtendedModelMap").replace("new FuzzRedirectAttributes()",
        "new org.springframework.web.servlet.mvc.support.RedirectAttributesModelMap()")
    recipe["harness_sources"] = {}
    save(tmp_path / "recipe.json", recipe)
    seeds = tmp_path / "seeds"
    seeds.mkdir()
    (seeds / "owner-name").write_bytes(b"\x00\x00\x00\x01Franklin")
    settings = json.loads((previous / "task.json").read_text())
    settings.update(name="petclinic-reflection-propagation", output=str(tmp_path / "run"),
        source_dir=str(previous / "source"), stages=["integrate", "directed"])
    settings["agents"]["max_sessions"] = 1
    settings["jvm"].update(initial_build=str(tmp_path / "recipe.json"), initial_runtime="", max_crashes=1)
    settings["integrate"].update(max_rounds=1, allow_network=True, build_memory_mb=4096, build_cpus=2)
    settings["harness"]["review"] = False
    settings["directed"].update(mode="baseline", duration_seconds=1, corpus_dirs=[str(seeds)],
        fuzzer_memory_mb=4096, fuzzer_cpus=2, rss_limit_mb=2048)
    settings["triage"].update(enabled=False, replay_attempts=2)
    root = tmp_path / "run"
    result = run(Task.from_dict(settings), deadline=time.monotonic() + 720)
    assert result["status"] == "completed", result.get("end_reason")
    assert result["source"]["source_commit"] == outcome["source"]["source_commit"] and not result["source"]["source_dirty"]
    proof = json.loads((root / "lg/jvm/exception-contracts.json").read_text())
    assert proof["format"] == "fbv3-java-exception-contracts-v3"
    assert {row["resolved_exception"] for row in proof["catches"]} == {
        "java.lang.NoSuchMethodException", "java.lang.reflect.InvocationTargetException", "java.lang.IllegalAccessException"}
    assert all(row["contract"]["kind"] == "compiler_verified_propagation" for row in proof["catches"])
    runtime = json.loads((root / "lg/jvm/jvm-runtime.json").read_text())
    output = root / "lg/jvm/out/address"
    assert bundle_manifest(output) == runtime["files"]
    from fbv3.jvm.contracts import classpath_fingerprint
    assert proof["classpath_sha256"] == classpath_fingerprint(output, proof["classpath"])
    assert proof["harness_files"] == bundle_manifest(root / "lg/jvm/harness")
    measured = json.loads((root / "results/jvm.json").read_text())
    assert any("OwnerController.processFindForm(" in row["name"] and row["covered"] for row in measured["after"]["methods"])
    (tmp_path / "Reference.java").write_text('''public class Reference {
 public static void main(String[] args) {
  fuzz.OwnerFindFuzzer.fuzzerInitialize();
  try {
   fuzz.OwnerFindFuzzer.fuzzerTestOneInput(new byte[]{0,0,0,1,'F','r','a','n','k','l','i','n'});
   System.out.println("REAL_REFLECTION_ENTRY_OK");
  } finally { fuzz.OwnerFindFuzzer.fuzzerTearDown(); }
 }
}''')
    classpath = ":".join("/out/" + name for name in resolve_class_path(runtime["recipe"], output))
    def invoke(argv, name):
        actual = docker.run_container(["docker", "run", "--rm", "--network", "none",
            *docker.resource_args(4096, 2, 256), "--user", docker.uid_gid(), "-w", "/control",
            *docker.bind_mount(output, "/out", "ro"), *docker.bind_mount(tmp_path, "/control"),
            "--entrypoint", argv[0], runtime["image"], *argv[1:]], timeout=150)
        (tmp_path / name).write_bytes(actual.stdout + actual.stderr)
        assert actual.returncode == 0, (actual.stdout + actual.stderr).decode(errors="replace")[-3000:]
        return actual
    invoke(["javac", "-cp", classpath, "-d", "/control/reference", "/control/Reference.java"], "compile-reference.log")
    ordinary = invoke(["java", "-Xmx2048m", "-Dspring.devtools.restart.enabled=false", "-cp", classpath + ":/control/reference", "Reference"], "ordinary.log")
    assert b"REAL_REFLECTION_ENTRY_OK" in ordinary.stdout
    archive = verify_bundle(export_bundle(root, tmp_path / "report.tar.gz"))
    assert archive["ok"]
    save(tmp_path / "control.json", {"source": result["source"], "image": runtime["image"],
        "status": result["status"], "exception_contracts": proof, "ordinary_java": "REAL_REFLECTION_ENTRY_OK",
        "confirmed_bugs": result["confirmed_bugs"], "archive": archive})
