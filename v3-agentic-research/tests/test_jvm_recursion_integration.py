"""An independently discovered Lucene recursion fault on its original bytecode."""
import json
import os
import time
from pathlib import Path

import pytest

from fbv3.jvm.evidence import FAULT_V1, FAULT_V4, bundle_manifest, digest, fault, save
from fbv3.sandbox import docker
from fbv3.triage import same_fault

pytestmark = pytest.mark.docker
INPUT = "1d1bf0a03f4f8f598d72baf34fc468c5f1fc5e028958c76a8da5dc0e3a6af178"


def test_real_lucene_rotated_recursion_matches_ordinary_java(tmp_path):
    selected = os.environ.get("FBV3_TEST_JVM_RECURSION_RUN")
    if not selected:
        pytest.skip("set the original completed Lucene/Qwen run")
    root = Path(selected).resolve()
    source = json.loads((root / "results/source.json").read_text())
    assert source["source_commit"] == "eb7f67efc598ae69cdc795b97bcd04dfe2ff5128" and not source["source_dirty"]
    runtime = json.loads((root / "lg/jvm/jvm-runtime.json").read_text())
    build = root / "lg/jvm/out/address"
    assert bundle_manifest(build) == runtime["files"]
    campaign = root / "shared/fuzz/jvm/1"
    row = next(item for item in json.loads((campaign / "findings.json").read_text()) if item["input_sha256"] == INPUT)
    artifact = root / row["input"]
    assert digest(artifact) == INPUT and row["status"] == "not_reproduced" and len(row["replays"]) == 3
    outputs = []
    for replay in row["replays"]:
        saved = campaign / replay["path"]
        assert digest(saved) == replay["sha256"] and replay["exit_code"] == 77
        outputs.append(saved.read_text(errors="replace"))
    legacy = [fault(value, runtime["recipe"]["target_class"], format=FAULT_V1)["signature"] for value in outputs]
    observed = [fault(value, runtime["recipe"]["target_class"], format=FAULT_V4) for value in outputs]
    assert len(set(legacy)) > 1 and len({value["signature"] for value in observed}) == 1
    assert len(observed[0]["recursion_cycle"]) == 10
    expected = {"crash_class": observed[0]["class"], "top_frames": observed[0]["frames"],
                "jvm_fault_format": FAULT_V4, "jvm_recursion_cycle": observed[0]["recursion_cycle"]}
    (tmp_path / "input.bin").write_bytes(artifact.read_bytes())
    (tmp_path / "App.java").write_text('''import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import org.apache.lucene.util.automaton.RegExp;
public class App {
 public static void main(String[] args) throws Exception {
  String value = new String(Files.readAllBytes(Paths.get(args[0])), StandardCharsets.UTF_8);
  int split = value.indexOf((char)0);
  new RegExp(split < 0 ? value : value.substring(0, split));
 }
}''')
    def invoke(argv, name):
        result = docker.run_container(["docker", "run", "--rm", "--network", "none",
            *docker.resource_args(2048, 1, 256), "--user", docker.uid_gid(), "-w", "/control",
            *docker.bind_mount(build, "/out", "ro"), *docker.bind_mount(tmp_path, "/control"),
            "--entrypoint", argv[0], runtime["image"], *argv[1:]], timeout=90)
        (tmp_path / name).write_bytes(result.stdout + result.stderr)
        return result
    actual = []
    for number in range(2):
        result = invoke(["/out/fbv3-jvm", "--keep_going=1", "-runs=1", "/control/input.bin"], f"jazzer-{number}.log")
        text = (result.stdout + result.stderr).decode(errors="replace")
        assert result.returncode == 77 and same_fault(expected, text, result.returncode)
        actual.append({"log": f"jazzer-{number}.log", "sha256": digest(tmp_path / f"jazzer-{number}.log"), "exit_code": result.returncode})
    result = invoke(["bash", "-lc", 'javac -g -cp /out/project/lucene-core.jar -d /control /control/App.java && exec java -Xmx640m -cp /out/project/lucene-core.jar:/control App /control/input.bin'], "ordinary.log")
    assert result.returncode == 1 and same_fault(expected, (result.stdout + result.stderr).decode(errors="replace"), result.returncode)
    assert digest(artifact) == INPUT and bundle_manifest(build) == runtime["files"]
    save(tmp_path / "control.json", {"source": source, "runtime": runtime["image"], "input_sha256": INPUT,
        "original_status": row["status"], "legacy_signatures": legacy, "signature": observed[0]["signature"],
        "recursion_cycle": observed[0]["recursion_cycle"], "jazzer": actual,
        "ordinary_java": {"exit_code": result.returncode, "log_sha256": digest(tmp_path / "ordinary.log")}})


def test_real_lucene_recursion_survives_source_build_collection_and_export(tmp_path):
    from fbv3.bundles import export_bundle, verify_bundle
    from fbv3.config import JvmConfig, Task
    from fbv3.jvm.runner import run
    from fbv3.replay import replay_report
    selected = os.environ.get("FBV3_TEST_JVM_RECURSION_RUN")
    image = JvmConfig().image + "-jdk25"
    if not selected or not docker.image_exists(image):
        pytest.skip("set the original Lucene/Qwen run and install the Java 25 toolchain")
    previous = Path(selected).resolve()
    source = json.loads((previous / "results/source.json").read_text())
    assert source["source_commit"] == "eb7f67efc598ae69cdc795b97bcd04dfe2ff5128" and not source["source_dirty"]
    rows = json.loads((previous / "shared/fuzz/jvm/1/findings.json").read_text())
    row = next(item for item in rows if item["input_sha256"] == INPUT)
    artifact = previous / row["input"]
    assert digest(artifact) == INPUT
    recipe = json.loads((previous / "lg/jvm/jvm-build.json").read_text())
    recipe["fault_format"] = FAULT_V4
    save(tmp_path / "recipe.json", recipe)
    seeds = tmp_path / "seeds"
    seeds.mkdir()
    (seeds / "discovered-input").write_bytes(artifact.read_bytes())
    (seeds / "ordinary").write_bytes(b"abc")
    root = tmp_path / "run"
    task = Task.from_dict({"name": "lucene-recursion", "project": "lucene", "language": "jvm",
        "source_dir": str(previous / "source"), "output": str(root), "resource_profile": "standard",
        "stages": ["integrate", "directed"], "agents": {"max_sessions": 1},
        "integrate": {"allow_network": True, "max_rounds": 1, "build_memory_mb": 4096, "build_cpus": 2},
        "jvm": {"image": image, "initial_build": str(tmp_path / "recipe.json"), "max_crashes": 1},
        "harness": {"review": False}, "directed": {"mode": "baseline", "duration_seconds": 1,
            "corpus_dirs": [str(seeds)], "fuzzer_memory_mb": 2048, "fuzzer_cpus": 1, "rss_limit_mb": 1024},
        "triage": {"enabled": False, "replay_attempts": 3}})
    result = run(task, deadline=time.monotonic() + 720)
    assert result["status"] == "completed", result.get("end_reason")
    reports = [p for p in (root / "results/findings").glob("*/crash.json")
               if json.loads(p.read_text())["crash_class"] == "java.lang.StackOverflowError"]
    assert len(reports) == 1
    observed = json.loads(reports[0].read_text())
    assert observed["jvm_fault_format"] == FAULT_V4 and len(observed["jvm_recursion_cycle"]) == 10
    archive = export_bundle(root, tmp_path / "report.tar.gz")
    verified = verify_bundle(archive)
    assert verified["ok"]
    reproduced = replay_report(archive, finding_id=reports[0].parent.name, harness=True,
                               timeout_s=120, output=tmp_path / "exported-replay")
    assert reproduced["matched"]
    save(tmp_path / "control.json", {"source": source, "input_sha256": INPUT,
        "runtime": json.loads((root / "lg/jvm/jvm-runtime.json").read_text())["image"],
        "status": result["status"], "fault": observed, "reportable_bugs": result["reportable_bugs"],
        "archive": verified, "exported_replay": reproduced})
