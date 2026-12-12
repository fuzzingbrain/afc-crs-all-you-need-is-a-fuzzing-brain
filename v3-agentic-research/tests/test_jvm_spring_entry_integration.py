"""Preserve the real Spring bean factory when selecting a controller entry."""
import hashlib
import json
import os
import subprocess
from pathlib import Path

import pytest

from fbv3.config import JvmConfig
from fbv3.jvm import entry_setup
from fbv3.jvm.evidence import bundle_manifest, save
from fbv3.jvm.java_tools import command
from fbv3.jvm.launch import resolve_analysis_class_path
from fbv3.jvm.probe import execute as execute_probe
from fbv3.sandbox import docker
from fbv3.source import git_metadata

pytestmark = pytest.mark.docker

ENTRY = ("org.springframework.samples.petclinic.owner.OwnerController.processFindForm(ILorg/springframework/"
         "samples/petclinic/owner/Owner;Lorg/springframework/validation/BindingResult;Lorg/springframework/"
         "ui/Model;Lorg/springframework/web/servlet/mvc/support/RedirectAttributes;)Ljava/lang/String;")
FACTORY = "org.springframework.beans.factory.BeanFactory.getBean(Ljava/lang/Class;)Ljava/lang/Object;"


def test_real_spring_controller_keeps_the_application_bean_and_h2_database(tmp_path):
    selected, source_path = os.environ.get("FBV3_TEST_PETCLINIC_REPORT"), os.environ.get("FBV3_TEST_PETCLINIC_SOURCE")
    if not selected or not source_path:
        pytest.skip("set the verified Petclinic report and unchanged source checkout")
    report, source = Path(selected).resolve(), Path(source_path).resolve()
    metadata = json.loads((report / "results/source.json").read_text())
    assert metadata["source_commit"] == git_metadata(source)["source_commit"] == "1a87d2987d2cb7bd4247859db286b068cad1c40c"
    assert not metadata["source_dirty"] and not git_metadata(source)["source_dirty"]
    runtime = json.loads((report / "results/jvm/jvm-runtime.json").read_text())
    build, recipe = report / "results/jvm/runtime", runtime["recipe"]
    assert bundle_manifest(build) == runtime["files"]
    image = subprocess.check_output(["docker", "image", "inspect", "--format", "{{.Id}}",
        os.environ.get("FBV3_TEST_JVM_IMAGE", JvmConfig().image)], text=True).strip()
    classpath = ":".join("/out/" + name for name in resolve_analysis_class_path(recipe, build))
    (tmp_path / "Fbv3EntrySetup.java").write_text(entry_setup.SOURCE)
    (tmp_path / "entries.txt").write_text(ENTRY + "\n")
    def invoke(argv):
        value = docker.run_container(["docker", "run", "--rm", "--network", "none",
            *docker.resource_args(4096, 2, 256), "--user", docker.uid_gid(), "-w", "/control",
            *docker.bind_mount(build, "/out", "ro"), *docker.bind_mount(tmp_path, "/control"),
            "--entrypoint", argv[0], image, *argv[1:]], timeout=150)
        assert value.returncode == 0, (value.stdout + value.stderr).decode(errors="replace")[-3000:]
        return value
    checks = {}
    for label, code in (("real-bean", recipe["harness_code"]), ("direct-constructor",
            recipe["harness_code"].replace("context.getBean(OwnerController.class)", "new OwnerController(null)"))):
        (tmp_path / "PetclinicFuzzer.java").write_text(code)
        value = invoke(command(["/control/Fbv3EntrySetup.java", "/control/entries.txt", classpath,
                                "UTF-8", "/control/PetclinicFuzzer.java"]))
        calls = entry_setup.inventory(value.stdout.decode())
        checks[label] = entry_setup.assess([{"entry": ENTRY, "kind": "required", "receiver_call": FACTORY}], calls)
        assert checks[label][0]["status"] == ("matched" if label == "real-bean" else "mismatch")
    (tmp_path / "Reference.java").write_text('''public class Reference {
 public static void main(String[] args) {
  org.springframework.samples.petclinic.owner.PetclinicFuzzer.fuzzerInitialize();
  try {
   org.springframework.samples.petclinic.owner.PetclinicFuzzer.fuzzerTestOneInput("Franklin".getBytes(java.nio.charset.StandardCharsets.UTF_8));
   System.out.println("REAL_CONTROLLER_OK");
  } finally { org.springframework.samples.petclinic.owner.PetclinicFuzzer.fuzzerTearDown(); }
 }
}''')
    invoke(["javac", "-cp", classpath, "-d", "/control/reference", "/control/Reference.java"])
    ordinary = invoke(["java", "-Xmx2048m", "-Dspring.devtools.restart.enabled=false", "-cp",
                       classpath + ":/control/reference", "Reference"])
    assert b"REAL_CONTROLLER_OK" in ordinary.stdout
    (tmp_path / "ordinary.log").write_bytes(ordinary.stdout + ordinary.stderr)
    campaign = tmp_path / "shared/fuzz/jvm/1"
    for part in ("corpus", "crashes"):
        (campaign / part).mkdir(parents=True)
    seed = tmp_path / "input"
    seed.write_bytes(b"Franklin")
    cfg = {"recipe": recipe, "image": image, "runtime_files": runtime["files"], "build_out": str(build),
        "source": str(source), "campaign": str(campaign), "memory_mb": 4096, "cpus": 2,
        "runtime_sha256": hashlib.sha256(json.dumps(runtime, sort_keys=True).encode()).hexdigest()}
    observed = execute_probe({"ws_root": str(tmp_path / "shared"), "jvm": cfg}, seed, 150)
    assert observed["fault"] is None and ENTRY in observed["coverage"]["covered_methods"]
    assert bundle_manifest(build) == runtime["files"]
    save(tmp_path / "result.json", {"source": metadata, "image": image, "runtime_sha256": cfg["runtime_sha256"],
        "entry": ENTRY, "factory": FACTORY, "checks": checks, "ordinary_java": "REAL_CONTROLLER_OK", "probe": observed})
