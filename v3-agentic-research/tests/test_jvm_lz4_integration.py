"""Authentic LZ4 Java CVE-2025-12183 through JNI and ordinary Java."""
from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path

import pytest

from fbv3 import replay
from fbv3.bundles import export_bundle, verify_bundle
from fbv3.config import Task
from fbv3.jvm.evidence import save
from fbv3.jvm.reproduction import copy_dependencies
from fbv3.jvm.runner import run
from fbv3.jvm.toolchain import NATIVE_IMAGE
from fbv3.sandbox import docker
from fbv3.source import git_metadata
from fbv3.triage import prepare_reproducer_bundle, run_reproducer, write_reproducer_sources

pytestmark = pytest.mark.docker
IMAGE = os.environ.get("FBV3_TEST_JVM_NATIVE_IMAGE", NATIVE_IMAGE)
COMMITS = ("78eae489e8163e4df56735a79dd8ef9c4f4ec056", "d041c28d3d4cd734d7c238206a27fd4768abb21d")
C_COMMIT = "d44371841a2f1728a3f36839fd4b7e872d0927d3"
GENERATOR = "build-deps/mvel.jar"
GENERATOR_SHA = "16b3d801a27ab50829f24b20d99938b84b52d9e2cc45dfedfb88ad5c7cad632e"
TRIGGER = bytes.fromhex("f0114141f011414141")
TRIGGER_SHA = "78c7d0db161ffada06da6fadcb123bf13061f75ffbae6da9e84a1f41c0f21ff2"
HARNESS = '''package fuzz;
import java.nio.ByteBuffer;
import net.jpountz.lz4.LZ4Factory;
import net.jpountz.lz4.LZ4Exception;
public final class Lz4Fuzzer {
 public static void fuzzerTestOneInput(byte[] input) {
  if(input.length==0) return;
  ByteBuffer source=ByteBuffer.allocateDirect(input.length);
  source.put(input);
  ByteBuffer target=ByteBuffer.allocateDirect(32);
  try { LZ4Factory.nativeInstance().fastDecompressor().decompress(source,0,target,0,32); }
  catch (LZ4Exception expected) { }
 }
}'''
JAVA_BUILD = '''(cd "$SRC/src/build/source_templates" && "$JAVA17_HOME/bin/java" -Dout.dir="$OUT/generated" -cp "$GENERATOR_JAR" org.mvel2.sh.Main "$SRC/src/build/gen_sources.mvel")
find "$SRC/src/java" "$SRC/src/java-unsafe" "$OUT/generated" -name '*.java' -print > "$OUT/sources.list"
"$JAVA17_HOME/bin/javac" -source 8 -target 8 -g -h "$OUT/headers" -d "$OUT/project" @"$OUT/sources.list"'''
NATIVE_BUILD = '''clang-18 -g -O1 -fPIC -shared -fsanitize=SANITIZERS -fno-omit-frame-pointer -I"$JAVA_HOME/include" -I"$JAVA_HOME/include/linux" -I"$OUT/headers" -I"$SRC/src/lz4/lib" "$SRC/src/jni/net_jpountz_lz4_LZ4JNI.c" "$SRC/src/jni/net_jpountz_xxhash_XXHashJNI.c" "$SRC/src/lz4/lib/lz4.c" "$SRC/src/lz4/lib/lz4hc.c" "$SRC/src/lz4/lib/xxhash.c" -o "$OUT/native/liblz4-java.so"'''


@pytest.fixture(scope="module")
def sources():
    paths = [os.environ.get(key) for key in ("FBV3_TEST_LZ4_SOURCE", "FBV3_TEST_LZ4_FIXED_SOURCE")]
    if not all(paths):
        pytest.skip("set both pinned LZ4 Java checkout paths, including the real C submodule")
    assert docker.image_exists(IMAGE), IMAGE
    result = tuple(Path(path).resolve() for path in paths)
    for path, commit in zip(result, COMMITS):
        info = git_metadata(path)
        assert info["source_commit"] == commit and not info["source_dirty"], info
        assert git_metadata(path / "src/lz4")["source_commit"] == C_COMMIT
    return result


def recipe():
    return {"build_sh": '''mkdir -p "$OUT/project" "$OUT/harness" "$OUT/generated" "$OUT/native" "$OUT/headers" "$OUT/build-deps"
curl -fLSs --retry 2 https://repo.maven.apache.org/maven2/org/mvel/mvel2/2.3.2.Final/mvel2-2.3.2.Final.jar -o "$OUT/build-deps/mvel.jar"
printf '%s  %s\\n' ''' + GENERATOR_SHA + ''' "$OUT/build-deps/mvel.jar" | sha256sum -c -
export GENERATOR_JAR="$OUT/build-deps/mvel.jar"
''' + JAVA_BUILD + "\n" + NATIVE_BUILD.replace("SANITIZERS", "fuzzer-no-link,address") + '''
javac -g -cp "$OUT/project" -d "$OUT/harness" "$HARNESS/fuzz/Lz4Fuzzer.java"''',
        "target_class": "fuzz.Lz4Fuzzer", "harness_path": "fuzz/Lz4Fuzzer.java", "harness_code": HARNESS,
        "class_path": ["project", "harness"], "project_classes": ["project"],
        "build_dependencies": [GENERATOR], "source_roots": ["src/java", "src/java-unsafe"],
        "instrumentation_includes": ["net.jpountz.**"],
        "jvm_args": ["-Djava.library.path={runtime}/native"], "runtime_files": ["native/liblz4-java.so"],
        "native_sanitizers": ["address"], "expected_exceptions": [{"exception": "net.jpountz.lz4.LZ4Exception",
            "reason": "The public LZ4Exception type represents compression or decompression errors.",
            "citations": ["src/java/net/jpountz/lz4/LZ4Exception.java:22"]}]}


def test_real_jni_overread_is_rebuilt_offline_and_fixed_public_api_is_safe(sources, tmp_path):
    assert hashlib.sha256(TRIGGER).hexdigest() == TRIGGER_SHA
    seeds = tmp_path / "seeds"
    seeds.mkdir()
    trigger = seeds / "native-overread"
    trigger.write_bytes(TRIGGER)
    (seeds / "valid-literals").write_bytes(b"\xf0\x11" + b"A" * 32)
    build = tmp_path / "recipe.json"
    save(build, recipe())
    for source, version in zip(sources, ("1.8.0", "1.8.1")):
        root = tmp_path / version
        task = Task.from_dict({"name": "lz4-java-" + version, "project": "lz4-java", "language": "jvm",
            "source_dir": str(source), "output": str(root), "resource_profile": "standard", "agents": {"max_sessions": 1},
            "stages": ["integrate", "directed"], "integrate": {"allow_network": True, "max_rounds": 1,
                "build_timeout_s": 600, "build_memory_mb": 4096, "build_cpus": 2},
            "jvm": {"image": IMAGE, "initial_build": str(build), "max_crashes": 1}, "harness": {"review": False},
            "directed": {"mode": "baseline", "duration_seconds": 1, "corpus_dirs": [str(seeds)],
                "fuzzer_memory_mb": 2048, "fuzzer_cpus": 1, "rss_limit_mb": 1024},
            "triage": {"enabled": False, "replay_attempts": 2}})
        result = run(task, deadline=time.monotonic() + 900)
        assert result["status"] == "completed", result.get("end_reason")
        measured = json.loads((root / "results/jvm.json").read_text())
        assert measured["before"]["counters"]["METHOD"]["covered"] > 0
        matching = [row for row in measured["findings"] if row["input_sha256"] == TRIGGER_SHA
                    and row["fault"]["class"] == "heap-buffer-overflow"]
        assert bool(matching) == (version == "1.8.0")
        if matching:
            assert matching[0]["stable_replay"]
            assert measured["before"]["excluded_fatal_inputs"][0]["input_sha256"] == TRIGGER_SHA
            fid = "jvm-" + matching[0]["fault"]["signature_short"]
        assert verify_bundle(export_bundle(root, tmp_path / (version + ".tar.gz")))["ok"]
    expected = replay.saved_fault(tmp_path / "1.8.0/results/findings" / fid)
    app = tmp_path / "production"
    write_reproducer_sources(app, '''export SRC="$FBV3_SOURCE" OUT="$FBV3_OUTPUT" GENERATOR_JAR="$FBV3_BUNDLE/dependencies/build-deps/mvel.jar"
mkdir -p "$OUT/project" "$OUT/generated" "$OUT/native" "$OUT/headers"
''' + JAVA_BUILD + "\n" + NATIVE_BUILD.replace("SANITIZERS", "address") + '''
javac -g -cp "$OUT/project" -d "$OUT/project" "$FBV3_BUNDLE/App.java"''',
        '''export LD_PRELOAD="$(clang-18 --print-file-name=libclang_rt.asan-x86_64.so)"
exec java -Xms16m -Xmx256m -XX:ActiveProcessorCount=1 -Djava.library.path="$FBV3_OUTPUT/native" -cp "$FBV3_OUTPUT/project" App "$FBV3_INPUT"''',
        {"App.java": '''import java.nio.ByteBuffer;
import java.nio.file.*;
import net.jpountz.lz4.LZ4Factory;
public final class App {
 public static void main(String[] args) throws Exception {
  byte[] input=Files.readAllBytes(Paths.get(args[0]));
  ByteBuffer source=ByteBuffer.allocateDirect(input.length);
  source.put(input);
  ByteBuffer target=ByteBuffer.allocateDirect(32);
  LZ4Factory.nativeInstance().fastDecompressor().decompress(source,0,target,0,32);
 }
}'''})
    group = tmp_path / "1.8.0/lg/jvm"
    runtime = json.loads((group / "jvm-runtime.json").read_text())
    assert copy_dependencies(app, group / "out/address", runtime, [GENERATOR])["files"] == {GENERATOR: GENERATOR_SHA}
    assert prepare_reproducer_bundle(app, trigger)
    for source, version in zip(sources, ("1.8.0", "1.8.1")):
        for attempt in range(2):
            result = run_reproducer(image=runtime["image"], source=source, artifact=trigger, bundle=app,
                out=tmp_path / f"ordinary-{version}-{attempt}", expected=expected,
                timeout_s=180, memory_mb=2048, cpus=1)
            assert result["phase"] == "run" and not result["incomplete_reason"], result
            assert result["matched"] == (version == "1.8.0"), result
