"""Build and exercise an unchanged Maven project with a real multi-release JAR."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import time
import zipfile
from pathlib import Path

import pytest

from fbv3.bundles import export_bundle, verify_bundle
from fbv3.config import JvmConfig, Task
from fbv3.jvm.evidence import save
from fbv3.jvm.runner import run
from fbv3.sandbox import docker
from fbv3.source import git_metadata

pytestmark = pytest.mark.docker
COMMIT = "fc1bc9382c4405c789b7757dc2dae19c9c3b2317"


def recipe():
    return {"build_sh": '''export MAVEN_OPTS=-Xmx1024m
mvn -B -ntp -Dmaven.repo.local=/tmp/fbv3-m2 -Dmaven.test.skip=true package
mkdir -p "$OUT/project" "$OUT/harness" "$OUT/build-deps"
cp target/jackson-core-2.18.2.jar "$OUT/project/jackson-core.jar"
cp /tmp/fbv3-m2/ch/randelshofer/fastdoubleparser/1.0.90/fastdoubleparser-1.0.90.jar "$OUT/build-deps/fastdoubleparser.jar"
javac -g -cp "$OUT/project/jackson-core.jar" -d "$OUT/harness" "$HARNESS/fuzz/JacksonFuzzer.java"''',
        "target_class": "fuzz.JacksonFuzzer", "harness_path": "fuzz/JacksonFuzzer.java",
        "harness_code": '''package fuzz;
import com.fasterxml.jackson.core.*;
import java.io.IOException;
public final class JacksonFuzzer {
 private static final JsonFactory FACTORY=JsonFactory.builder().enable(StreamReadFeature.USE_FAST_DOUBLE_PARSER).build();
 public static void fuzzerTestOneInput(byte[] input) {
  try (JsonParser parser=FACTORY.createParser(input)) {
   while (parser.nextToken()!=null) {
    if (parser.currentToken().isNumeric()) parser.getDoubleValue();
    else parser.getText();
   }
  } catch (IOException expected) { }
 }
}''', "class_path": ["project/jackson-core.jar", "harness"],
        "project_classes": ["project/jackson-core.jar"], "build_dependencies": ["build-deps/fastdoubleparser.jar"],
        "source_roots": ["src/main/java"], "instrumentation_includes": ["com.fasterxml.jackson.core.**"],
        "expected_exceptions": [{"exception": "IOException", "reason": "The public parser API rejects invalid JSON or failed input reads",
            "citations": ["jackson-core/src/main/java/com/fasterxml/jackson/core/JsonFactory.java:1295-1305",
                          "jackson-core/src/main/java/com/fasterxml/jackson/core/JsonParser.java:1075-1089"]}]}


def task(source: Path, root: Path, build: Path, seeds: Path) -> Task:
    return Task.from_dict({"name": "jackson-core-mr", "project": "jackson-core", "language": "jvm",
        "source_dir": str(source), "output": str(root), "resource_profile": "standard",
        "stages": ["integrate", "directed"], "agents": {"max_sessions": 1},
        "integrate": {"allow_network": True, "max_rounds": 1, "build_timeout_s": 600, "build_memory_mb": 4096, "build_cpus": 2},
        "jvm": {"image": JvmConfig().image + "-jdk25", "initial_build": str(build), "max_crashes": 2},
        "harness": {"review": False}, "directed": {"mode": "baseline", "duration_seconds": 1,
            "corpus_dirs": [str(seeds)], "fuzzer_memory_mb": 2048, "fuzzer_cpus": 1, "rss_limit_mb": 1024},
        "triage": {"enabled": False, "replay_attempts": 2}})


def test_real_jackson_maven_multirelease_jar_retains_measured_coverage(tmp_path):
    location = os.environ.get("FBV3_TEST_JACKSON_SOURCE")
    if not location or not docker.image_exists(JvmConfig().image + "-jdk25"):
        pytest.skip("set pinned Jackson Core source and install the JDK 25 image")
    source = Path(location).resolve()
    info = git_metadata(source)
    assert info["source_commit"] == COMMIT and not info["source_dirty"]
    build = tmp_path / "recipe.json"
    save(build, recipe())
    seeds = tmp_path / "seeds"
    seeds.mkdir()
    (seeds / "numbers.json").write_bytes(b'{"numbers":[1.23456789012345678901234567890e123,-0.001,42]}')
    root = tmp_path / "run"
    result = run(task(source, root, build, seeds), deadline=time.monotonic() + 1200)
    assert result["status"] == "completed", result.get("end_reason")
    jar = root / "lg/jvm/out/address/project/jackson-core.jar"
    with zipfile.ZipFile(jar) as archive:
        assert any(name.startswith("META-INF/versions/21/") and name.endswith(".class") for name in archive.namelist())
    measured = json.loads((root / "results/jvm.json").read_text())
    assert measured["after"]["counters"]["BRANCH"]["covered"] > 0
    assert any(row["covered"] and ".getDoubleValue(" in row["name"] for row in measured["after"]["methods"])
    receipt = root / "shared/fuzz/jvm/1/coverage-after-classfiles.tsv"
    selected = [base64.b64decode(line.split("\t")[1]).decode() for line in receipt.read_text().splitlines() if line.startswith("C\t")]
    assert any("!/META-INF/versions/21/" in name or "!/META-INF/versions/22/" in name for name in selected)
    # Single-input context evidence must retain the same class-selection proof.
    from fbv3.jvm.guidance import Ledger, features
    from fbv3.jvm.evidence import INPUT_COVERAGE_FORMAT
    from fbv3.jvm.probe import execute
    runtime = json.loads((root / "lg/jvm/jvm-runtime.json").read_text())
    ctx = {"ws_root": str(root / "shared"), "jvm": {"context_guidance": True, "project": "jackson-core",
        "recipe": runtime["recipe"], "image": runtime["image"], "runtime_files": runtime["files"],
        "runtime_sha256": hashlib.sha256(json.dumps(runtime, sort_keys=True).encode()).hexdigest(),
        "build_out": str(root / "lg/jvm/out/address"), "campaign": str(root / "shared/fuzz/jvm/1"),
        "source": str(root / "source"), "memory_mb": 2048, "cpus": 1}}
    witness = execute(ctx, seeds / "numbers.json", 90)
    assert witness["coverage"]["classfile_selection"]["target_java"] == 25
    ledger = Ledger(ctx)
    ledger.initialize(runtime)
    saved, _ = ledger.measured(witness)
    assert saved["coverage"]["format"] == INPUT_COVERAGE_FORMAT
    legacy = ledger.measured_coverage(ledger.root / "evidence" / saved["sha256"] / "coverage.xml")
    assert features(legacy) == features(saved["coverage"])
    assert sum(map(len, saved["coverage"]["lines"].values())) < sum(map(len, legacy["lines"].values()))
    assert ledger.get("seeds", saved["sha256"])["coverage"]["classfile_selection"] == witness["coverage"]["classfile_selection"]
    assert (ledger.root / "evidence" / saved["sha256"] / "coverage-classfiles.tsv").is_file()
    shutil.copytree(ledger.root, root / "results/context/jvm")
    assert verify_bundle(export_bundle(root, tmp_path / "jackson.tar.gz"))["ok"]
