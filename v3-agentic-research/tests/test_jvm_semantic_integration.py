"""A real documented JSON output-property defect and its unchanged fixed release."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

from fbv3 import replay
from fbv3.bundles import export_bundle, verify_bundle
from fbv3.config import JvmConfig, Task
from fbv3.continuation import prepare
from fbv3.jvm.evidence import save
from fbv3.jvm.runner import run
from fbv3.reproduction_oracle import configure
from fbv3.sandbox import docker
from fbv3.source import git_metadata
from fbv3.triage import prepare_reproducer_bundle, run_reproducer, write_reproducer_sources

pytestmark = pytest.mark.docker
COMMITS = ("b3ebd8beb0f56d06e9ccd30f0eda605e243b5359", "c999c7f93096f927273c87bf439d7a992e3a39dc")
INPUT = b'x</\\script>'
OLD_OUTPUT = b'"x</script>"'


def recipe():
    return {"build_sh": '''mkdir -p "$OUT/project" "$OUT/harness"
javac -g -d "$OUT/project" "$SRC/src/main/java/com/google/json/JsonSanitizer.java"
javac -g -cp "$OUT/project:$FBV3_PROPERTY_CLASSPATH" -d "$OUT/harness" "$HARNESS/fuzz/ContractFuzzer.java"''',
        "target_class": "fuzz.ContractFuzzer", "harness_path": "fuzz/ContractFuzzer.java",
        "harness_code": '''package fuzz;
import com.google.json.JsonSanitizer;
import java.nio.charset.StandardCharsets;
import fbv3.api.PropertyChecks;
public final class ContractFuzzer {
 public static void fuzzerTestOneInput(byte[] input) {
  String actual=JsonSanitizer.sanitize(new String(input,StandardCharsets.UTF_8));
  PropertyChecks.check("html_script_embedding",actual);
 }
}''', "class_path": ["project", "harness"], "project_classes": ["project"],
        "instrumentation_includes": ["com.google.json.**"],
        "semantic_properties": [{"id": "html_script_embedding", "description": "Public sanitizer output cannot contain a case-insensitive HTML script end tag",
            "citations": ["json-sanitizer/src/main/java/com/google/json/JsonSanitizer.java:50-70"],
            "check": {"kind": "forbidden_bytes", "value_base64": base64.b64encode(b"</script").decode(), "ascii_case_insensitive": True}}]}


def test_real_json_sanitizer_property_replays_and_fixed_output_satisfies_contract(tmp_path):
    locations = [os.environ.get(key) for key in ("FBV3_TEST_JVM_PROPERTY_SOURCE", "FBV3_TEST_JVM_PROPERTY_FIXED_SOURCE")]
    image = JvmConfig().image
    if not all(locations) or not docker.image_exists(image):
        pytest.skip("set the pinned json-sanitizer 1.2.1 and 1.2.2 checkouts")
    sources = [Path(location).resolve() for location in locations]
    for source, commit in zip(sources, COMMITS):
        metadata = git_metadata(source)
        assert metadata["source_commit"] == commit and not metadata["source_dirty"]
    build = tmp_path / "recipe.json"
    save(build, recipe())
    seeds = tmp_path / "seeds"
    seeds.mkdir()
    trigger = seeds / "documented-contract"
    trigger.write_bytes(INPUT)
    (seeds / "ordinary").write_bytes(b'{}')
    sha = hashlib.sha256(INPUT).hexdigest()
    for source, version in zip(sources, ("1.2.1", "1.2.2")):
        root = tmp_path / version
        task = Task.from_dict({"name": "json-output-property-" + version, "project": "json-sanitizer", "language": "jvm",
            "source_dir": str(source), "output": str(root), "resource_profile": "small",
            "stages": ["integrate", "directed"], "agents": {"max_sessions": 1},
            "integrate": {"max_rounds": 1, "build_memory_mb": 1024, "build_cpus": 1},
            "jvm": {"image": image, "initial_build": str(build), "max_crashes": 2},
            "harness": {"review": False}, "directed": {"mode": "baseline", "duration_seconds": 1,
                "corpus_dirs": [str(seeds)], "fuzzer_memory_mb": 1024, "fuzzer_cpus": 1, "rss_limit_mb": 512},
            "triage": {"enabled": False, "replay_attempts": 2}})
        result = run(task, deadline=time.monotonic() + 600)
        assert result["status"] == "completed", result.get("end_reason")
        measured = json.loads((root / "results/jvm.json").read_text())
        assert measured["after"]["counters"]["METHOD"]["covered"] > 0
        matching = [row for row in measured["findings"] if row["input_sha256"] == sha
                    and (row.get("fault") or {}).get("class") == "jvm-property:html_script_embedding"]
        assert bool(matching) == (version == "1.2.1")
        if matching:
            assert matching[0]["stable_replay"]
            fid = "jvm-" + matching[0]["fault"]["signature_short"]
        assert verify_bundle(export_bundle(root, tmp_path / ("semantic-" + version + ".tar.gz")))["ok"]
    finding = tmp_path / "1.2.1/results/findings" / fid
    expected = replay.saved_fault(finding)
    assert expected["semantic_property"]["id"] == "html_script_embedding"
    continued = prepare(tmp_path / "1.2.1", output=str(tmp_path / "continued"), duration=1, budget=5, no_triage=True)
    assert run(continued, deadline=time.monotonic() + 300)["status"] == "completed"
    assert replay.saved_fault(tmp_path / "continued/results/findings" / fid)["semantic_property"] == expected["semantic_property"]
    app = finding / "reproducer"
    write_reproducer_sources(app, '''mkdir -p "$FBV3_OUTPUT/classes"
javac -g -d "$FBV3_OUTPUT/classes" "$FBV3_SOURCE/src/main/java/com/google/json/JsonSanitizer.java"
javac -g -cp "$FBV3_OUTPUT/classes" -d "$FBV3_OUTPUT/classes" "$FBV3_BUNDLE/App.java"''',
        '''exec java -Xmx256m -cp "$FBV3_OUTPUT/classes" App "$FBV3_INPUT" "$FBV3_OUTPUT/result.bin"''',
        {"App.java": '''import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import com.google.json.JsonSanitizer;
public final class App {
 public static void main(String[] args) throws Exception {
  String actual=JsonSanitizer.sanitize(new String(Files.readAllBytes(Paths.get(args[0])),StandardCharsets.UTF_8));
  Files.write(Paths.get(args[1]),actual.getBytes(StandardCharsets.UTF_8));
 }
}'''})
    configure(app, trigger, expected, {"kind": "property_output", "property_id": "html_script_embedding",
                                      "path": "result.bin", "sha256": hashlib.sha256(OLD_OUTPUT).hexdigest()})
    assert prepare_reproducer_bundle(app, trigger)
    runtime = json.loads((tmp_path / "1.2.1/lg/jvm/jvm-runtime.json").read_text())
    for source, version in zip(sources, ("1.2.1", "1.2.2")):
        for attempt in range(2):
            result = run_reproducer(image=runtime["image"], source=source, artifact=trigger, bundle=app,
                out=tmp_path / f"ordinary-{version}-{attempt}", expected=expected,
                timeout_s=90, memory_mb=1024, cpus=1)
            assert result["phase"] == "run" and not result["incomplete_reason"]
            assert result["matched"] == (version == "1.2.1")
            assert result["production_oracle"]["property_violated"] == (version == "1.2.1")
            assert result["exit_code"] == 0 and not result["crash_class"]
    portable = export_bundle(tmp_path / "1.2.1", tmp_path / "semantic-production.tar.gz")
    assert verify_bundle(portable)["ok"]
    exported = replay.replay_report(portable, finding_id=fid, timeout_s=90, output=tmp_path / "exported-production")
    assert exported["matched"] and exported["exit_code"] == 0
    assert exported["production_oracle"]["property_violated"]


@pytest.mark.skipif(os.name != "posix", reason="requires an independently killable process group")
def test_interrupted_real_property_run_recovers_its_original_contract(tmp_path):
    from fbv3.collect_crashes import collect
    from fbv3.config import ConfigError
    from fbv3.jvm.properties import API_DIR
    from fbv3.jvm.recovery import accepted_campaign
    from fbv3.recovery import recover
    from fbv3.store import Store
    location = os.environ.get("FBV3_TEST_JVM_PROPERTY_SOURCE")
    image = JvmConfig().image
    if not location or not docker.image_exists(image):
        pytest.skip("set the pinned json-sanitizer 1.2.1 checkout")
    source = Path(location).resolve()
    metadata = git_metadata(source)
    assert metadata["source_commit"] == COMMITS[0] and not metadata["source_dirty"]
    root, build, seeds = tmp_path / "interrupted", tmp_path / "recipe.json", tmp_path / "seeds"
    save(build, recipe())
    seeds.mkdir()
    (seeds / "documented-contract").write_bytes(INPUT)
    task = tmp_path / "task.json"
    save(task, {"name": "json-property-recovery", "project": "json-sanitizer", "language": "jvm",
        "source_dir": str(source), "output": str(root), "resource_profile": "small",
        "stages": ["integrate", "directed"], "agents": {"max_sessions": 1},
        "integrate": {"max_rounds": 1, "build_memory_mb": 1024, "build_cpus": 1},
        "jvm": {"image": image, "initial_build": str(build), "max_crashes": 8},
        "harness": {"review": False}, "directed": {"mode": "baseline", "duration_seconds": 120,
            "corpus_dirs": [str(seeds)], "fuzzer_memory_mb": 1024, "fuzzer_cpus": 1, "rss_limit_mb": 512},
        "triage": {"enabled": False, "replay_attempts": 2}, "limits": {"wall_time_seconds": 180}})
    process = None
    with (tmp_path / "scan.log").open("wb") as log:
        try:
            process = subprocess.Popen(["timeout", "200", sys.executable, "-m", "fbv3", "run", str(task)],
                stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
            campaign = root / "shared/fuzz/jvm/1"
            until = time.monotonic() + 100
            while time.monotonic() < until and process.poll() is None:
                if ((root / "lg/jvm/campaign.json").is_file()
                        and (campaign / "coverage-before.xml").is_file()
                        and any((campaign / "crashes").glob("crash-*"))):
                    break
                time.sleep(.2)
            assert process.poll() is None, (tmp_path / "scan.log").read_text()[-4000:]
            assert any((campaign / "crashes").glob("crash-*"))
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=20)
            # Exercise recovery's interrupted-publication path, with the accepted
            # source, runtime and receipt retained exactly as produced.
            receipt = root / "lg/jvm/property-contracts.json"
            expected_receipt = json.loads(receipt.read_text())
            (root / "results/jvm/property-contracts.json").unlink(missing_ok=True)
            assert recover(root)["recovered"]
            assert json.loads((root / "results/jvm/property-contracts.json").read_text()) == expected_receipt
            result = collect(root, budget=3, workers=1)
            assert result["attempted"] >= 1 and result["pending"] == 0
            store = Store(root)
            try:
                crash = next(c for c in store.crashes() if c["crash_class"] == "jvm-property:html_script_embedding")
                assert not store.sessions()
            finally:
                store.close()
            bound = crash["semantic_property"]
            assert bound["api_source_sha256"] == expected_receipt["source_sha256"]
            assert bound["api_class_sha256"] == expected_receipt["files"]["fbv3/api/PropertyChecks.class"]
            assert (root / "results/jvm/runtime" / API_DIR / "PropertyChecks.java").is_file()
            assert verify_bundle(export_bundle(root, tmp_path / "recovered-property.tar.gz"))["ok"]
            original = receipt.read_bytes()
            try:
                save(receipt, {**expected_receipt, "source_sha256": "0" * 64})
                with pytest.raises(ConfigError, match="property checker differs"):
                    accepted_campaign(root)
            finally:
                receipt.write_bytes(original)
        finally:
            if process is not None and process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=20)
            if (root / "fbv3.sqlite").is_file():
                store = Store(root)
                try:
                    rows = store._rows("SELECT id FROM runs ORDER BY started_at DESC LIMIT 1")
                    if rows:
                        docker.kill_run_containers(rows[0]["id"])
                finally:
                    store.close()
