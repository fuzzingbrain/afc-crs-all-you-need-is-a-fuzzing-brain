"""Real ZT Zip CVE-2018-1002201: Jazzer, ordinary Java, and fixed-release control."""
from __future__ import annotations

import hashlib
import io
import json
import os
import time
import zipfile
from pathlib import Path

import pytest

from fbv3 import replay
from fbv3.config import JvmConfig, Task
from fbv3.jvm.evidence import save
from fbv3.jvm.reproduction import copy_dependencies
from fbv3.jvm.runner import run
from fbv3.reproduction_oracle import configure
from fbv3.sandbox import docker
from fbv3.source import git_metadata
from fbv3.triage import prepare_reproducer_bundle, run_reproducer, write_reproducer_sources

pytestmark = pytest.mark.docker
IMAGE = os.environ.get("FBV3_TEST_JVM_IMAGE", JvmConfig().image)
COMMITS = ("bd3f3d77f3709f901fd5180a493ef32e4dfebfa6", "2aa8c72a6b2a2cb14e8a5cd3891fbba4d6cbd905")
DEPENDENCY = "deps/slf4j-api-1.6.6.jar"
DEPENDENCY_SHA = "43456b2ee31529a9c512d581e53e285c65feddec204a2c146945e032b07810ba"
CONTENT = b"FBv3 authentic Zip Slip control\n"
HARNESS = '''package fuzz;
import java.io.*;
import java.nio.file.*;
import org.zeroturnaround.zip.ZipUtil;
import com.code_intelligence.jazzer.api.BugDetectors;
public final class ZipFuzzer {
 public static void fuzzerInitialize() {
  BugDetectors.setFilePathTraversalTarget(() -> Paths.get("jazzer-traversal"));
 }
 public static void fuzzerTestOneInput(byte[] input) {
  ZipUtil.unpack(new ByteArrayInputStream(input),new File("destination"));
 }
}'''


@pytest.fixture(scope="module")
def sources():
    paths = [os.environ.get(key) for key in ("FBV3_TEST_ZTZIP_SOURCE", "FBV3_TEST_ZTZIP_FIXED_SOURCE")]
    if not all(paths):
        pytest.skip("set both pinned ZT Zip checkout paths")
    assert docker.image_exists(IMAGE), IMAGE
    result = tuple(Path(path).resolve() for path in paths)
    for path, commit in zip(result, COMMITS):
        info = git_metadata(path)
        assert info["source_commit"] == commit and not info["source_dirty"], info
    return result


def recipe():
    return {"build_sh": '''mkdir -p "$OUT/project" "$OUT/harness" "$OUT/deps"
curl -fLSs --retry 2 https://repo.maven.apache.org/maven2/org/slf4j/slf4j-api/1.6.6/slf4j-api-1.6.6.jar -o "$OUT/deps/slf4j-api-1.6.6.jar"
printf '%s  %s\\n' ''' + DEPENDENCY_SHA + ''' "$OUT/deps/slf4j-api-1.6.6.jar" | sha256sum -c -
find "$SRC/src/main/java" -name '*.java' -print > "$OUT/sources.list"
javac --release 8 -g -cp "$OUT/deps/slf4j-api-1.6.6.jar" -d "$OUT/project" @"$OUT/sources.list"
javac -g -cp "$OUT/project:$OUT/deps/slf4j-api-1.6.6.jar:$JAZZER_HOME/jazzer_standalone.jar" -d "$OUT/harness" "$HARNESS/fuzz/ZipFuzzer.java"''',
        "target_class": "fuzz.ZipFuzzer", "harness_path": "fuzz/ZipFuzzer.java", "harness_code": HARNESS,
        "class_path": ["project", "harness", DEPENDENCY], "project_classes": ["project"],
        "instrumentation_includes": ["org.zeroturnaround.zip.**"],
        "runtime_setup_sh": "mkdir -p destination", "expected_exceptions": []}


def test_real_zip_slip_is_observed_without_jazzer_and_fixed_release_does_not_write(sources, tmp_path):
    seeds = tmp_path / "seeds"
    seeds.mkdir()
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w", compression=zipfile.ZIP_STORED) as archive:
        archive.writestr(zipfile.ZipInfo("../jazzer-traversal", (2020, 1, 1, 0, 0, 0)), CONTENT)
    trigger = seeds / "zip-slip.zip"
    trigger.write_bytes(data.getvalue())
    sha = hashlib.sha256(data.getvalue()).hexdigest()
    assert sha == "d35465ed74feb8da14d2750fe38306f2502435efcce396860d7ccc8c1df7dcc0"
    build = tmp_path / "recipe.json"
    save(build, recipe())
    for source, version in zip(sources, ("1.12", "1.13")):
        root = tmp_path / version
        task = Task.from_dict({"name": "zt-zip-" + version, "project": "zt-zip", "language": "jvm",
            "source_dir": str(source), "output": str(root), "resource_profile": "small",
            "stages": ["integrate", "directed"], "integrate": {"allow_network": True},
            "jvm": {"image": IMAGE, "initial_build": str(build), "max_crashes": 1},
            "harness": {"review": False}, "directed": {"mode": "baseline", "duration_seconds": 1,
                "corpus_dirs": [str(seeds)]}, "triage": {"enabled": False, "replay_attempts": 2}})
        assert run(task, deadline=time.monotonic() + 480)["status"] == "completed"
        measured = json.loads((root / "results/jvm.json").read_text())
        assert measured["after"]["counters"]["METHOD"]["covered"] > 0
        matching = [row for row in measured["findings"] if row["input_sha256"] == sha and
                    row["fault"]["class"] == "com.code_intelligence.jazzer.api.FuzzerSecurityIssueCritical"]
        assert bool(matching) == (version == "1.12")
        if matching:
            assert matching[0]["stable_replay"]
            fid = "jvm-" + matching[0]["fault"]["signature_short"]
    expected = replay.saved_fault(tmp_path / "1.12/results/findings" / fid)
    app = tmp_path / "production"
    write_reproducer_sources(app, '''mkdir -p "$FBV3_OUTPUT/classes"
find "$FBV3_SOURCE/src/main/java" -name '*.java' -print > "$FBV3_OUTPUT/sources.list"
javac --release 8 -g -cp "$FBV3_BUNDLE/dependencies/deps/slf4j-api-1.6.6.jar" -d "$FBV3_OUTPUT/classes" @"$FBV3_OUTPUT/sources.list" "$FBV3_BUNDLE/App.java"''',
        '''mkdir -p "$FBV3_OUTPUT/destination"
exec java -cp "$FBV3_OUTPUT/classes:$FBV3_BUNDLE/dependencies/deps/slf4j-api-1.6.6.jar" App "$FBV3_INPUT" "$FBV3_OUTPUT/destination"''',
        {"App.java": '''import java.io.*;
import org.zeroturnaround.zip.ZipUtil;
public final class App {
 public static void main(String[] args) throws Exception {
  try (InputStream in = new FileInputStream(args[0])) {
   ZipUtil.unpack(in, new File(args[1]));
  }
 }
}'''})
    group = tmp_path / "1.12/lg/jvm"
    runtime = json.loads((group / "jvm-runtime.json").read_text())
    copied = copy_dependencies(app, group / "out/address", runtime, [DEPENDENCY])
    assert copied["files"] == {DEPENDENCY: DEPENDENCY_SHA}
    configure(app, trigger, expected, {"kind": "file_created", "path": "jazzer-traversal",
              "allowed_directory": "destination", "sha256": hashlib.sha256(CONTENT).hexdigest()})
    assert prepare_reproducer_bundle(app, trigger)
    for source, version in zip(sources, ("1.12", "1.13")):
        for attempt in range(2):
            result = run_reproducer(image=runtime["image"], source=source, artifact=trigger, bundle=app,
                out=tmp_path / f"ordinary-{version}-{attempt}", expected=expected,
                timeout_s=120, memory_mb=1024, cpus=1)
            assert result["phase"] == "run" and not result["incomplete_reason"]
            assert result["matched"] == (version == "1.12")
            assert result["production_oracle"]["matched"] == result["matched"]
            if version == "1.12":
                assert result["exit_code"] == 0 and not result["crash_class"]
