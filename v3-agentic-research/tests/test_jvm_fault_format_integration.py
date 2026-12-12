"""Export and replay an actual discovered Jazzer canary input."""
import json
import os
import time
from pathlib import Path

import pytest

from fbv3 import replay
from fbv3.bundles import export_bundle, verify_bundle
from fbv3.config import Task
from fbv3.jvm.evidence import FAULT_V2, FAULT_V3, FAULT_V4, UNKNOWN_THROWABLE, bundle_manifest, digest, fault, save
from fbv3.jvm.runner import run

pytestmark = pytest.mark.docker


def test_real_pretty_snakeyaml_throwable_preserves_evidence_without_inventing_a_class(tmp_path):
    selected = os.environ.get("FBV3_TEST_JVM_PRETTY_RUN")
    if not selected:
        pytest.skip("set the unchanged SnakeYAML run containing the pretty merge-node exception")
    from fbv3.jvm.launch import resolve_class_path
    from fbv3.sandbox import docker
    root = Path(selected).resolve()
    source = json.loads((root / "results/source.json").read_text())
    assert source["source_commit"] == "7f5106920d7754ecab734725ba577083e55c7204" and not source["source_dirty"]
    runtime = json.loads((root / "lg/jvm/jvm-runtime.json").read_text())
    build = root / "lg/jvm/out/address"
    assert bundle_manifest(build) == runtime["files"]
    campaign = root / "shared/fuzz/jvm" / str(json.loads((root / "lg/jvm/campaign.json").read_text())["build"])
    row = next(item for item in json.loads((campaign / "findings.json").read_text())
               if item.get("stable_replay") and (item.get("fault") or {}).get("class") == "while")
    artifact = root / row["input"]
    assert digest(artifact) == row["input_sha256"]
    (tmp_path / "input").write_bytes(artifact.read_bytes())
    def invoke(argv):
        return docker.run_container(["docker", "run", "--rm", "--network", "none",
            *docker.resource_args(1024, 1, 128), "--user", docker.uid_gid(), "-w", "/control",
            *docker.bind_mount(build, "/out", "ro"), *docker.bind_mount(tmp_path, "/control"),
            "--entrypoint", argv[0], runtime["image"], *argv[1:]], timeout=90)
    result = invoke(["/out/fbv3-jvm", "-runs=1", "-timeout=25", "-rss_limit_mb=512", "/control/input"])
    output = (result.stdout + result.stderr).decode(errors="replace")
    (tmp_path / "jazzer.log").write_text(output)
    assert result.returncode == 77 and fault(output, format=FAULT_V2)["signature"] == row["fault"]["signature"]
    observed = fault(output, format=FAULT_V3)
    assert observed["class"] == UNKNOWN_THROWABLE and observed["exception_class_status"] == "unavailable"
    assert observed["frames"][0][0] == "org.yaml.snakeyaml.constructor.SafeConstructor.mergeNode"
    (tmp_path / "Reference.java").write_text('''import java.nio.file.*;
public class Reference {
 public static void main(String[] args) throws Exception {
  try { fuzz.ParserFuzzer.fuzzerTestOneInput(Files.readAllBytes(Paths.get(args[0]))); }
  catch(Throwable failure) { System.out.println("ACTUAL_CLASS=" + failure.getClass().getName()); }
 }
}''')
    cp = ":".join("/out/" + name for name in resolve_class_path(runtime["recipe"], build))
    compiled = invoke(["javac", "-cp", cp, "-d", "/control", "/control/Reference.java"])
    assert compiled.returncode == 0, compiled.stderr.decode(errors="replace")
    ordinary = invoke(["java", "-cp", cp + ":/control", "Reference", "/control/input"])
    assert ordinary.returncode == 0
    assert ordinary.stdout.decode().strip() == "ACTUAL_CLASS=org.yaml.snakeyaml.constructor.ConstructorException"
    save(tmp_path / "result.json", {"source": source, "image": runtime["image"], "input_sha256": row["input_sha256"],
        "legacy_fault": row["fault"], "new_fault": observed, "ordinary_java": ordinary.stdout.decode().strip()})


def test_real_discovered_canary_has_project_signature_and_exported_replay(tmp_path):
    selected = os.environ.get("FBV3_TEST_JVM_REPLAY_RUN")
    if not selected:
        pytest.skip("set the completed unchanged SnakeYAML blind run")
    previous = Path(selected).resolve()
    outcome = json.loads((previous / "result.json").read_text())
    assert outcome["source"]["source_commit"] == "7f5106920d7754ecab734725ba577083e55c7204"
    assert outcome["source"]["source_dirty"] is False
    runtime = json.loads((previous / "lg/jvm/jvm-runtime.json").read_text())
    number = json.loads((previous / "lg/jvm/campaign.json").read_text())["build"]
    rows = json.loads((previous / "shared/fuzz/jvm" / str(number) / "findings.json").read_text())
    found = next(row for row in rows if row.get("stable_replay") and (row.get("fault") or {}).get("class")
                 == "com.code_intelligence.jazzer.api.FuzzerSecurityIssueHigh")
    artifact = previous / found["input"]
    assert digest(artifact) == found["input_sha256"]
    seeds = tmp_path / "seeds"
    seeds.mkdir()
    (seeds / "actual-discovered-input").write_bytes(artifact.read_bytes())
    recipe = {"build_sh": '''mkdir -p "$OUT/project" "$OUT/harness"
find "$SRC/src/main/java" -name '*.java' -print > "$OUT/sources.list"
javac --release 8 -g -d "$OUT/project" @"$OUT/sources.list"
javac --release 8 -g -cp "$OUT/project" -d "$OUT/harness" "$HARNESS/fuzz/CanaryFuzzer.java"''',
        "target_class": "fuzz.CanaryFuzzer", "harness_path": "fuzz/CanaryFuzzer.java",
        "harness_code": '''package fuzz;
import java.nio.charset.StandardCharsets;
import org.yaml.snakeyaml.Yaml;
public final class CanaryFuzzer {
 public static void fuzzerTestOneInput(byte[] data) {
  new Yaml().load(new String(data,StandardCharsets.UTF_8));
 }
}''', "class_path": ["project", "harness"], "project_classes": ["project"],
        "instrumentation_includes": ["org.yaml.snakeyaml.**"]}
    save(tmp_path / "recipe.json", recipe)
    root = tmp_path / "run"
    task = Task.from_dict({"name": "snakeyaml-canary", "project": "snakeyaml", "language": "jvm",
        "source_dir": str(previous / "source"), "output": str(root), "resource_profile": "small",
        "agents": {"max_sessions": 1}, "stages": ["integrate", "directed"],
        "integrate": {"max_rounds": 1, "build_memory_mb": 1024, "build_cpus": 1},
        "jvm": {"image": runtime["image"], "initial_build": str(tmp_path / "recipe.json"), "max_crashes": 1},
        "harness": {"review": False}, "directed": {"mode": "baseline", "duration_seconds": 1,
            "corpus_dirs": [str(seeds)], "fuzzer_memory_mb": 1024, "fuzzer_cpus": 1, "rss_limit_mb": 512},
        "triage": {"enabled": False, "replay_attempts": 2}})
    result = run(task, deadline=time.monotonic() + 420)
    assert result["status"] == "completed", result.get("end_reason")
    reports = [path for path in (root / "results/findings").glob("*/crash.json")
               if json.loads(path.read_text())["crash_class"] == "com.code_intelligence.jazzer.api.FuzzerSecurityIssueHigh"]
    assert len(reports) == 1
    observed = json.loads(reports[0].read_text())
    assert observed["jvm_fault_format"] == FAULT_V4
    assert observed["top_frames"][0][0].startswith("org.yaml.snakeyaml.")
    archive = export_bundle(root, tmp_path / "report.tar.gz")
    assert verify_bundle(archive)["ok"]
    reproduced = replay.replay_report(archive, finding_id=reports[0].parent.name, harness=True,
                                     timeout_s=120, output=tmp_path / "exported-replay")
    assert reproduced["matched"]
    save(tmp_path / "result.json", {"source": outcome["source"], "input_sha256": found["input_sha256"],
        "previous_signature": found["fault"]["signature"], "new_fault": observed,
        "reportable_bugs": result["reportable_bugs"], "exported_replay": reproduced})
