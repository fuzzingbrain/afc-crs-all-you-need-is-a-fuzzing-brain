"""A real independently discovered Lucene failure through reflection."""
import json
import os
from pathlib import Path

import pytest

from fbv3.jvm.contracts import INVENTORY_SOURCE, inventory, validate_filters
from fbv3.jvm.evidence import FAULT_V4, bundle_manifest, digest, fault, save
from fbv3.jvm.java_tools import command
from fbv3.sandbox import docker
from fbv3.triage import same_fault

pytestmark = pytest.mark.docker


def test_real_lucene_reflection_rethrows_original_stack_overflow(tmp_path):
    selected = os.environ.get("FBV3_TEST_JVM_RECURSION_RUN")
    if not selected:
        pytest.skip("set the original Lucene/Qwen run")
    root = Path(selected).resolve()
    source = json.loads((root / "results/source.json").read_text())
    assert source["source_commit"] == "eb7f67efc598ae69cdc795b97bcd04dfe2ff5128" and not source["source_dirty"]
    runtime = json.loads((root / "lg/jvm/jvm-runtime.json").read_text())
    build = root / "lg/jvm/out/address"
    assert bundle_manifest(build) == runtime["files"]
    sha = "1d1bf0a03f4f8f598d72baf34fc468c5f1fc5e028958c76a8da5dc0e3a6af178"
    campaign = root / "shared/fuzz/jvm/1"
    row = next(item for item in json.loads((campaign / "findings.json").read_text()) if item["input_sha256"] == sha)
    artifact = root / row["input"]
    assert digest(artifact) == sha
    expected = fault((campaign / row["replays"][0]["path"]).read_text(errors="replace"), runtime["recipe"]["target_class"], format=FAULT_V4)
    match = {"crash_class": expected["class"], "top_frames": expected["frames"],
             "jvm_fault_format": FAULT_V4, "jvm_recursion_cycle": expected["recursion_cycle"]}
    (tmp_path / "input.bin").write_bytes(artifact.read_bytes())
    (tmp_path / "ReflectionFuzzer.java").write_text('''package fuzz;
import java.lang.reflect.InvocationTargetException;
import java.nio.charset.StandardCharsets;
import org.apache.lucene.util.automaton.RegExp;
public class ReflectionFuzzer {
 public static void fuzzerTestOneInput(byte[] data) throws Throwable {
  String value = new String(data, StandardCharsets.UTF_8);
  int split=value.indexOf((char)0);
  try { RegExp.class.getConstructor(String.class).newInstance(split < 0 ? value : value.substring(0,split)); }
  catch (InvocationTargetException failure) { throw failure.getCause(); }
 }
}''')
    (tmp_path / "Reference.java").write_text('''import java.nio.file.*;
public class Reference { public static void main(String[] args)throws Throwable {
 fuzz.ReflectionFuzzer.fuzzerTestOneInput(Files.readAllBytes(Paths.get(args[0])));
}}''')
    (tmp_path / "Fbv3CatchInventory.java").write_text(INVENTORY_SOURCE)
    (tmp_path / "classes").mkdir()
    def invoke(argv, name):
        result = docker.run_container(["docker", "run", "--rm", "--network", "none",
            *docker.resource_args(2048, 1, 256), "--user", docker.uid_gid(), "-w", "/control",
            *docker.bind_mount(build, "/out", "ro"), *docker.bind_mount(tmp_path, "/control"),
            "--entrypoint", argv[0], runtime["image"], *argv[1:]], timeout=120)
        (tmp_path / name).write_bytes(result.stdout + result.stderr)
        return result
    compiled = invoke(["javac", "-g", "-cp", "/out/project/lucene-core.jar", "-d", "/control/classes",
                       "/control/ReflectionFuzzer.java", "/control/Reference.java"], "compile.log")
    assert compiled.returncode == 0, compiled.stderr.decode()
    inspected = invoke(command(["/control/Fbv3CatchInventory.java", "/control/ReflectionFuzzer.java", "",
                                "/out/project/lucene-core.jar:/control/classes"]), "catch-inventory.log")
    assert inspected.returncode == 0, inspected.stderr.decode()
    checked = validate_filters({}, inventory(inspected.stdout.decode()), root / "source", "lucene", require_resolved=True)
    assert len(checked) == 1 and checked[0]["contract"]["kind"] == "compiler_verified_propagation"
    jazzer = invoke(["/opt/jazzer/jazzer", "--cp=/out/project/lucene-core.jar:/control/classes",
        "--target_class=fuzz.ReflectionFuzzer", "--instrumentation_includes=org.apache.lucene.**",
        "--jvm_args=-Xmx640m", "--keep_going=1", "-runs=1", "/control/input.bin"], "jazzer.log")
    assert jazzer.returncode == 77 and same_fault(match, (jazzer.stdout + jazzer.stderr).decode(errors="replace"), jazzer.returncode)
    ordinary = invoke(["java", "-Xmx640m", "-cp", "/out/project/lucene-core.jar:/control/classes", "Reference", "/control/input.bin"], "ordinary.log")
    assert ordinary.returncode == 1 and same_fault(match, (ordinary.stdout + ordinary.stderr).decode(errors="replace"), ordinary.returncode)
    assert bundle_manifest(build) == runtime["files"]
    save(tmp_path / "control.json", {"source": source, "image": runtime["image"], "input_sha256": sha,
        "exception_contracts": checked, "expected_signature": expected["signature"],
        "jazzer_exit_code": jazzer.returncode, "ordinary_exit_code": ordinary.returncode,
        "jazzer_log_sha256": digest(tmp_path / "jazzer.log"), "ordinary_log_sha256": digest(tmp_path / "ordinary.log")})
