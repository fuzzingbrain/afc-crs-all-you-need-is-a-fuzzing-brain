"""Run unchanged vulnerable and fixed Java sources on actual target JDKs."""
from __future__ import annotations

import json
import os
import time
from pathlib import Path

import pytest

from fbv3.bundles import export_bundle, verify_bundle
from fbv3.config import JvmConfig, Task
from fbv3.jvm.call_graph import INVENTORY_SOURCE, build_graph
from fbv3.jvm.evidence import save
from fbv3.jvm.java_tools import command as analysis_java
from fbv3.jvm.runner import run
from fbv3.sandbox import docker
from fbv3.source import git_metadata
from fbv3.store import Store
from fbv3.triage import prepare_reproducer_bundle, run_reproducer, write_reproducer_sources

pytestmark = pytest.mark.docker
COMMITS = ("3c41873bb623d04f103c4c689c4efd44fa1eb03f", "d9b27685daa23ec65a055a2fc58c5ed677ee155c")
JAVA_SOURCE = "src/main/java/com/google/json/JsonSanitizer.java"


@pytest.mark.parametrize("version", (8, 11, 17, 21, 25, 26, 27))
def test_real_java_versions_keep_coverage_calls_crash_replay_and_exports(version, tmp_path):
    from fbv3.jvm.toolchain import JAVA27_IMAGE
    image = (JAVA27_IMAGE if version == 27 else JvmConfig().image) + ("-jdk" + str(version) if version != 21 else "")
    _check_real_java_version(version, image, tmp_path)


def test_explicit_java_toolchain_keeps_the_complete_workflow(tmp_path):
    version = os.environ.get("FBV3_TEST_JVM_EXTRA_JDK_VERSION")
    image = os.environ.get("FBV3_TEST_JVM_EXTRA_JDK_IMAGE")
    if not version or not image:
        pytest.skip("set an additional real target JDK version and Jazzer image")
    _check_real_java_version(int(version), image, tmp_path)


def _check_real_java_version(version, image, tmp_path):
    locations = [os.environ.get(key) for key in ("FBV3_TEST_JVM_SOURCE", "FBV3_TEST_JVM_FIXED_SOURCE")]
    if not all(locations) or not docker.image_exists(image):
        pytest.skip("install the requested target JDK and both pinned json-sanitizer checkouts")
    sources = [Path(value).resolve() for value in locations]
    for source, commit in zip(sources, COMMITS):
        metadata = git_metadata(source)
        assert metadata["source_commit"] == commit and not metadata["source_dirty"]
    expected_version = "1.8" if version == 8 else str(version)
    recipe = {
        "build_sh": 'mkdir -p "$OUT/project" "$OUT/harness"\n'
            'javac -g -d "$OUT/project" "$SRC/' + JAVA_SOURCE + '"\n'
            'javac -g -cp "$OUT/project" -d "$OUT/harness" "$HARNESS/fuzz/JsonFuzzer.java"',
        "target_class": "fuzz.JsonFuzzer", "harness_path": "fuzz/JsonFuzzer.java",
        "harness_code": '''package fuzz;
import com.google.json.JsonSanitizer;
import java.nio.charset.StandardCharsets;
public final class JsonFuzzer {
 public static void fuzzerInitialize() {
  if (!System.getProperty("java.specification.version").equals("''' + expected_version + '''"))
   throw new AssertionError("wrong target JVM");
 }
 public static void fuzzerTestOneInput(byte[] data) {
  JsonSanitizer.sanitize(new String(data, StandardCharsets.UTF_8));
 }
}''',
        "class_path": ["project", "harness"], "project_classes": ["project"],
        "instrumentation_includes": ["com.google.json.**"],
    }
    build = tmp_path / "recipe.json"
    save(build, recipe)
    seeds = tmp_path / "seeds"
    seeds.mkdir()
    trigger = seeds / "nesting.json"
    trigger.write_bytes(b"[" * 65 + b"0" + b"]" * 65)
    (seeds / "ordinary.json").write_bytes(b'{"a":[1,2]}')
    roots = []
    for source, label in zip(sources, ("old", "fixed")):
        root = tmp_path / label
        task = Task.from_dict({"name": "json-sanitizer-jdk" + str(version), "project": "json-sanitizer",
            "language": "jvm", "source_dir": str(source), "output": str(root), "resource_profile": "small",
            "stages": ["integrate", "directed"], "agents": {"max_sessions": 1},
            "jvm": {"image": image, "initial_build": str(build), "max_crashes": 2},
            "integrate": {"max_rounds": 1}, "harness": {"review": False},
            "directed": {"mode": "baseline", "duration_seconds": 1, "corpus_dirs": [str(seeds)]},
            "triage": {"enabled": False, "replay_attempts": 2}})
        result = run(task, deadline=time.monotonic() + 300)
        assert result["status"] == "completed", result.get("end_reason")
        clazz = root / "lg/jvm/out/address/project/com/google/json/JsonSanitizer.class"
        assert int.from_bytes(clazz.read_bytes()[6:8], "big") == version + 44
        measured = json.loads((root / "results/jvm.json").read_text())
        assert measured["after"]["counters"]["METHOD"]["covered"] > 0
        assert measured["after"]["counters"]["BRANCH"]["covered"] > 0
        roots.append(root)
    store = Store(roots[0])
    try:
        crash = next(row for row in store.crashes("jvm") if row["crash_class"] == "java.lang.ArrayIndexOutOfBoundsException")
    finally:
        store.close()
    store = Store(roots[1])
    try:
        assert not store.crashes()
    finally:
        store.close()
    analysis = tmp_path / "analysis"
    analysis.mkdir()
    (analysis / "Fbv3CallGraph.java").write_text(INVENTORY_SOURCE)
    measured = json.loads((roots[0] / "results/jvm.json").read_text())["after"]
    (analysis / "methods.txt").write_text("".join(row["name"] + "\n" for row in measured["methods"]))
    argv = analysis_java(["-Xmx384m", "-cp", "/opt/jazzer/jacococli.jar", "/analysis/Fbv3CallGraph.java",
                          "/analysis/methods.txt", "/out/project"], target_version=True)
    proc = docker.run_container(["docker", "run", "--rm", "--network", "none", "--entrypoint", argv[0],
        *docker.resource_args(768, 1, 128), "--user", docker.uid_gid(),
        *docker.bind_mount(analysis, "/analysis", "ro"),
        *docker.bind_mount(roots[0] / "lg/jvm/out/address", "/out", "ro"), image, *argv[1:]], timeout=60)
    (analysis / "inventory.tsv").write_bytes(proc.stdout)
    (analysis / "inventory.log").write_bytes(proc.stderr)
    assert proc.returncode == 0, proc.stderr.decode()
    graph = build_graph(proc.stdout.decode(), measured, "a" * 64, "json-sanitizer")
    assert any(edge["caller"].startswith("com.google.json.JsonSanitizer.sanitize(") for edge in graph["edges"])
    app = tmp_path / "production"
    write_reproducer_sources(app,
        'mkdir -p "$FBV3_OUTPUT/classes"\njavac -g -d "$FBV3_OUTPUT/classes" '
        '"$FBV3_SOURCE/' + JAVA_SOURCE + '" "$FBV3_BUNDLE/App.java"',
        'exec java -cp "$FBV3_OUTPUT/classes" App "$FBV3_INPUT"',
        {"App.java": '''import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import com.google.json.JsonSanitizer;
public final class App {
 public static void main(String[] args) throws Exception {
  JsonSanitizer.sanitize(new String(Files.readAllBytes(Paths.get(args[0])), StandardCharsets.UTF_8));
 }
}'''})
    assert prepare_reproducer_bundle(app, trigger)
    for source, label, matched in zip(sources, ("old", "fixed"), (True, False)):
        for attempt in range(2):
            result = run_reproducer(image=image, source=source, artifact=trigger, bundle=app,
                out=tmp_path / ("production-" + label + "-" + str(attempt)), expected=crash, timeout_s=60)
            assert result["matched"] is matched and result["phase"] == "run"
            if not matched:
                assert result["exit_code"] == 0
    assert verify_bundle(export_bundle(roots[0], tmp_path / "old.tar.gz"))["ok"]
