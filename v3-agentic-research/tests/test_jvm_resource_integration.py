"""Real Commons Compress CVE-2021-35517 regression; no source modifications."""
from __future__ import annotations

import hashlib
import json
import os
import tarfile
import time
from pathlib import Path

import pytest

from fbv3.config import JvmConfig, Task
from fbv3.jvm.evidence import save
from fbv3.jvm.runner import run
from fbv3.sandbox import docker
from fbv3.source import git_metadata
from fbv3.store import Store

pytestmark = pytest.mark.docker
IMAGE = os.environ.get("FBV3_TEST_JVM_IMAGE", JvmConfig().image)
COMMITS = ("f7503adfbad8b44eb079d564f2784aeaa034647c", "60e3d9f6bef1e431f8738e881c051d706f81e6cf")
SOURCE = "src/main/java/org/apache/commons/compress/archivers/tar/TarArchiveInputStream.java"
HARNESS = '''package fuzz;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import org.apache.commons.compress.archivers.tar.TarArchiveInputStream;
public final class TarFuzzer {
 public static void fuzzerTestOneInput(byte[] input) {
  try (TarArchiveInputStream tar = new TarArchiveInputStream(new ByteArrayInputStream(input))) {
   byte[] block = new byte[4096];
   while (tar.getNextTarEntry() != null) while (tar.read(block) != -1) {}
  } catch (IOException expected) { }
 }
}
'''


@pytest.fixture(scope="module")
def sources():
    paths = [os.environ.get(key) for key in ("FBV3_TEST_COMPRESS_SOURCE", "FBV3_TEST_COMPRESS_FIXED_SOURCE")]
    if not all(paths):
        pytest.skip("set both pinned Commons Compress checkout paths")
    assert docker.image_exists(IMAGE), IMAGE
    result = tuple(Path(path).resolve() for path in paths)
    for source, commit in zip(result, COMMITS):
        info = git_metadata(source)
        assert info["source_commit"] == commit and not info["source_dirty"], info
    return result


def recipe(line):
    return {"build_sh": 'mkdir -p "$OUT/project" "$OUT/harness"\n'
                'javac --release 8 -g -sourcepath "$SRC/src/main/java" -d "$OUT/project" "$SRC/' + SOURCE + '"\n'
                'javac -g -cp "$OUT/project" -d "$OUT/harness" "$HARNESS/fuzz/TarFuzzer.java"',
        "target_class": "fuzz.TarFuzzer", "harness_path": "fuzz/TarFuzzer.java", "harness_code": HARNESS,
        "class_path": ["project", "harness"], "project_classes": ["project"],
        "instrumentation_includes": ["org.apache.commons.compress.**"],
        "expected_exceptions": [{"exception": "java.io.IOException", "reason": "Public API rejects malformed archives",
            "citations": [f"commons-compress/{SOURCE}:{line}-{line + 3}"]}]}


def test_real_jvm_resource_fault_matches_uninstrumented_java_and_fixed_release(sources, tmp_path):
    from fbv3.triage import prepare_reproducer_bundle, run_reproducer, write_reproducer_sources
    seeds = tmp_path / "seeds"
    seeds.mkdir()
    payload = b"2147483647 path=x\n"
    entry = tarfile.TarInfo("PaxHeader/test.txt")
    entry.type, entry.size = tarfile.XHDTYPE, len(payload)
    data = entry.tobuf(format=tarfile.USTAR_FORMAT) + payload + b"\0" * (-len(payload) % 512) + b"\0" * 1024
    trigger = seeds / "pax-length.tar"
    trigger.write_bytes(data)
    sha = hashlib.sha256(data).hexdigest()
    assert sha == "dabd2ec4965f0735ddec5daac1fe0ec92c81e88b01699f250638f5b09ffb6bbe"
    roots = []
    for source, version, line in zip(sources, ("1.20", "1.21"), (345, 355)):
        build = tmp_path / ("build-" + version + ".json")
        save(build, recipe(line))
        root = tmp_path / version
        task = Task.from_dict({"name": "commons-compress-" + version, "project": "commons-compress", "language": "jvm",
            "source_dir": str(source), "output": str(root), "resource_profile": "small",
            "stages": ["integrate", "directed"], "jvm": {"image": IMAGE, "initial_build": str(build), "max_crashes": 1},
            "harness": {"review": False}, "directed": {"mode": "baseline", "duration_seconds": 1,
                "corpus_dirs": [str(seeds)]}, "triage": {"enabled": False, "replay_attempts": 2}})
        assert run(task, deadline=time.monotonic() + 300)["status"] == "completed"
        measured = json.loads((root / "results/jvm.json").read_text())
        assert measured["after"]["counters"]["METHOD"]["covered"] > 0
        matching = [item for item in measured["findings"] if item["input_sha256"] == sha]
        if version == "1.20":
            assert matching and matching[0]["stable_replay"]
            assert matching[0]["fault"]["class"] == "java.lang.OutOfMemoryError"
        else:
            assert not matching
        roots.append(root)
    store = Store(roots[0])
    try:
        expected = next(row for row in store.crashes("jvm") if row["crash_class"] == "java.lang.OutOfMemoryError")
    finally:
        store.close()
    app = tmp_path / "production"
    write_reproducer_sources(app,
        'mkdir -p "$FBV3_OUTPUT/classes"\njavac --release 8 -g -sourcepath "$FBV3_SOURCE/src/main/java" '
        '-d "$FBV3_OUTPUT/classes" "$FBV3_SOURCE/' + SOURCE + '" "$FBV3_BUNDLE/App.java"',
        'exec java -Xmx128m -XX:-OmitStackTraceInFastThrow -cp "$FBV3_OUTPUT/classes" App "$FBV3_INPUT"',
        {"App.java": '''import java.io.*;
import java.nio.file.*;
import org.apache.commons.compress.archivers.tar.TarArchiveInputStream;
public final class App {
 public static void main(String[] args) throws Exception {
  try (TarArchiveInputStream tar = new TarArchiveInputStream(Files.newInputStream(Paths.get(args[0])))) {
   byte[] block = new byte[4096];
   while (tar.getNextTarEntry() != null) while (tar.read(block) != -1) {}
  } catch (IOException rejected) { System.out.println("Rejected malformed archive"); }
 }
}
'''})
    assert prepare_reproducer_bundle(app, trigger)
    image = json.loads((roots[0] / "lg/jvm/jvm-runtime.json").read_text())["image"]
    for source, version in zip(sources, ("1.20", "1.21")):
        for attempt in range(2):
            result = run_reproducer(image=image, source=source, artifact=trigger, bundle=app,
                out=tmp_path / f"production-{version}-{attempt}", expected=expected,
                timeout_s=60, memory_mb=1024, cpus=1)
            assert result["phase"] == "run"
            assert result["matched"] if version == "1.20" else not result["matched"] and result["exit_code"] == 0
