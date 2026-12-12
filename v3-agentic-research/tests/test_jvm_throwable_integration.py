"""Class-safe Jazzer output against an unchanged, previously discovered input."""
import json
import os
import subprocess
from pathlib import Path

import pytest

from fbv3.jvm.evidence import FAULT_V2, FAULT_V3, bundle_manifest, digest, fault, save
from fbv3.jvm.launch import resolve_class_path
from fbv3.sandbox import docker
from fbv3.triage import same_fault

pytestmark = pytest.mark.docker


def test_real_pretty_exception_has_runtime_type_and_unchanged_legacy_signature(tmp_path):
    selected, image = os.environ.get("FBV3_TEST_JVM_PRETTY_RUN"), os.environ.get("FBV3_TEST_JVM_THROWABLE_IMAGE")
    if not selected or not image:
        pytest.skip("set the original SnakeYAML run and candidate throwable engine")
    root = Path(selected).resolve()
    metadata = json.loads((root / "results/source.json").read_text())
    assert metadata["source_commit"] == "7f5106920d7754ecab734725ba577083e55c7204" and not metadata["source_dirty"]
    image = subprocess.check_output(["docker", "image", "inspect", "--format", "{{.Id}}", image], text=True).strip()
    runtime = json.loads((root / "lg/jvm/jvm-runtime.json").read_text())
    build = root / "lg/jvm/out/address"
    assert bundle_manifest(build) == runtime["files"]
    campaign = root / "shared/fuzz/jvm" / str(json.loads((root / "lg/jvm/campaign.json").read_text())["build"])
    row = next(item for item in json.loads((campaign / "findings.json").read_text())
               if item.get("stable_replay") and (item.get("fault") or {}).get("class") == "while")
    artifact = root / row["input"]
    assert digest(artifact) == row["input_sha256"]
    (tmp_path / "input").write_bytes(artifact.read_bytes())
    observed = []
    for number in range(2):
        result = docker.run_container(["docker", "run", "--rm", "--network", "none",
            *docker.resource_args(1024, 1, 128), "--user", docker.uid_gid(), "-w", "/control",
            *docker.bind_mount(build, "/out", "ro"), *docker.bind_mount(tmp_path, "/control"),
            "--entrypoint", "/out/fbv3-jvm", image, "-runs=1", "-timeout=25", "-rss_limit_mb=512", "/control/input"], timeout=90)
        output = (result.stdout + result.stderr).decode(errors="replace")
        (tmp_path / f"replay-{number}.log").write_text(output)
        assert result.returncode == 77 and fault(output, format=FAULT_V2)["signature"] == row["fault"]["signature"]
        value = fault(output, format=FAULT_V3)
        assert value["class"] == "org.yaml.snakeyaml.constructor.ConstructorException"
        assert value["exception_class_status"] == "runtime" and value["exception_chain_complete"]
        assert value["frames"][0][0] == "org.yaml.snakeyaml.constructor.SafeConstructor.mergeNode"
        observed.append(value)
    assert observed[0] == observed[1]
    (tmp_path / "Reference.java").write_text('''import java.nio.file.*;
public class Reference {
 public static void main(String[] args) throws Exception {
  try { new org.yaml.snakeyaml.Yaml().load(new String(Files.readAllBytes(Paths.get(args[0])), java.nio.charset.StandardCharsets.UTF_8)); }
  catch(Throwable failure) {
   System.err.println("Exception in thread \\"main\\" " + failure.getClass().getName());
   failure.printStackTrace(); System.exit(1);
  }
 }
}''')
    cp = ":".join("/out/" + name for name in resolve_class_path(runtime["recipe"], build))
    def ordinary(argv):
        return docker.run_container(["docker", "run", "--rm", "--network", "none",
            *docker.resource_args(1024, 1, 128), "--user", docker.uid_gid(), "-w", "/control",
            *docker.bind_mount(build, "/out", "ro"), *docker.bind_mount(tmp_path, "/control"),
            "--entrypoint", argv[0], image, *argv[1:]], timeout=90)
    compiled = ordinary(["javac", "-cp", cp, "-d", "/control", "/control/Reference.java"])
    assert compiled.returncode == 0, compiled.stderr.decode(errors="replace")
    reference = ordinary(["java", "-cp", cp + ":/control", "Reference", "/control/input"])
    output = (reference.stdout + reference.stderr).decode(errors="replace")
    (tmp_path / "ordinary.log").write_text(output)
    expected = {"crash_class": observed[0]["class"], "top_frames": observed[0]["frames"], "jvm_fault_format": FAULT_V3}
    assert reference.returncode == 1 and same_fault(expected, output, reference.returncode)
    assert bundle_manifest(build) == runtime["files"]
    save(tmp_path / "result.json", {"source": metadata, "image": image, "input_sha256": row["input_sha256"],
        "legacy_fault": row["fault"], "new_fault": observed[0], "stable_replays": len(observed), "ordinary_java_matched": True})
