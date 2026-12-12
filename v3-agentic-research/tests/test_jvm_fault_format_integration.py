"""Export and replay an actual discovered Jazzer canary input."""
import json
import os
import time
from pathlib import Path

import pytest

from fbv3 import replay
from fbv3.bundles import export_bundle, verify_bundle
from fbv3.config import Task
from fbv3.jvm.evidence import FAULT_V2, digest, save
from fbv3.jvm.runner import run

pytestmark = pytest.mark.docker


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
    assert observed["jvm_fault_format"] == FAULT_V2
    assert observed["top_frames"][0][0].startswith("org.yaml.snakeyaml.")
    archive = export_bundle(root, tmp_path / "report.tar.gz")
    assert verify_bundle(archive)["ok"]
    reproduced = replay.replay_report(archive, finding_id=reports[0].parent.name, harness=True,
                                     timeout_s=120, output=tmp_path / "exported-replay")
    assert reproduced["matched"]
    save(tmp_path / "result.json", {"source": outcome["source"], "input_sha256": found["input_sha256"],
        "previous_signature": found["fault"]["signature"], "new_fault": observed,
        "reportable_bugs": result["reportable_bugs"], "exported_replay": reproduced})
