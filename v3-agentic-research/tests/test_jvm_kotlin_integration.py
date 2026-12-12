"""Unchanged Okio: Java API, Kotlin implementation, source coverage and replay."""
import json
import os
import time
from pathlib import Path

import pytest

from fbv3.bundles import export_bundle, verify_bundle
from fbv3.config import JvmConfig, Task
from fbv3.jvm.evidence import coverage_xml, fault, recipe_sources, save
from fbv3.jvm.runner import run
from fbv3.recovery import recover
from fbv3.sandbox import docker
from fbv3.source import git_metadata

pytestmark = pytest.mark.docker
COMMIT = "8b870e8eaacecb1c1ceffbbb47246112604a1f92"
IMAGE = os.environ.get("FBV3_TEST_JVM_IMAGE", JvmConfig().image)


def recipe():
    return {"build_sh": '''export GRADLE_USER_HOME=/work/gradle
./gradlew --no-daemon --max-workers=1 -Dorg.gradle.jvmargs='-Xmx1024m -XX:MaxMetaspaceSize=512m -XX:ActiveProcessorCount=1 -Dfile.encoding=UTF-8' -Pkotlin.compiler.execution.strategy=in-process -Dkjs=false -Dknative=false -Dkwasm=false :okio:jvmJar
mkdir -p "$OUT/project" "$OUT/deps" "$OUT/harness"
cp okio/build/libs/okio-jvm-3.9.1.jar "$OUT/project/okio.jar"
cp "$GRADLE_USER_HOME"/caches/modules-2/files-2.1/org.jetbrains.kotlin/kotlin-stdlib/1.9.25/*/kotlin-stdlib-1.9.25.jar "$OUT/deps/kotlin-stdlib.jar"
javac --release 8 -g -cp "$OUT/project/okio.jar:$OUT/deps/kotlin-stdlib.jar" -d "$OUT/harness" "$HARNESS/fuzz/OkioFuzzer.java"''',
        "target_class": "fuzz.OkioFuzzer", "harness_path": "fuzz/OkioFuzzer.java",
        "harness_code": '''package fuzz;
import okio.ByteString;
public final class OkioFuzzer {
 public static void fuzzerTestOneInput(byte[] input) {
  ByteString.decodeHex(ByteString.of(input).hex());
 }
}''',
        "class_path": ["project/okio.jar", "deps/kotlin-stdlib.jar", "harness"],
        "project_classes": ["project/okio.jar"], "source_languages": ["java", "kotlin"],
        "source_roots": ["okio/src/jvmMain/kotlin", "okio/src/commonMain/kotlin/okio/internal"],
        "instrumentation_includes": ["okio.**"]}


def test_real_java_api_of_kotlin_library_has_measured_sources_and_portable_evidence(tmp_path):
    location = os.environ.get("FBV3_TEST_OKIO_SOURCE")
    builder = os.environ.get("FBV3_TEST_JVM_BUILD_IMAGE")
    if not location or not builder:
        pytest.skip("set the pinned Okio checkout and installed JDK 17 build image")
    source = Path(location).resolve()
    info = git_metadata(source)
    assert info["source_commit"] == COMMIT and not info["source_dirty"], info
    assert docker.image_exists(IMAGE) and docker.image_exists(builder)
    value = recipe()
    build = tmp_path / "recipe.json"
    save(build, value)
    corpus = tmp_path / "seeds"
    corpus.mkdir()
    (corpus / "ordinary").write_bytes(b"plain Java calls real Kotlin\x00\xff")
    root = tmp_path / "okio"
    task = Task.from_dict({"name": "okio-kotlin", "project": "okio", "language": "jvm",
        "source_dir": str(source), "output": str(root), "resource_profile": "standard",
        "agents": {"max_sessions": 1}, "stages": ["integrate", "directed"],
        "integrate": {"allow_network": True, "max_rounds": 1, "build_timeout_s": 600,
            "build_memory_mb": 3072, "build_cpus": 1},
        "jvm": {"image": IMAGE, "build_image": builder, "initial_build": str(build), "max_crashes": 1,
            **({"initial_runtime": str(Path(os.environ["FBV3_TEST_OKIO_RUNTIME"]).resolve())}
               if os.environ.get("FBV3_TEST_OKIO_RUNTIME") else {})},
        "harness": {"review": False}, "directed": {"mode": "baseline", "duration_seconds": 1,
            "corpus_dirs": [str(corpus)], "fuzzer_memory_mb": 1024, "fuzzer_cpus": 1, "rss_limit_mb": 512},
        "triage": {"enabled": False, "replay_attempts": 2}})
    result = run(task, deadline=time.monotonic() + 900)
    assert result["status"] == "completed", result.get("end_reason")
    assert not result["crashes"], result["crashes"]
    measured = json.loads((root / "results/jvm.json").read_text())["after"]
    methods = [row for row in measured["methods"] if row["covered"]]
    # JaCoCo omits Kotlin's generated static forwarding bridge. The actual
    # companion implementation must have been executed and source-located.
    assert any(row["name"].startswith("okio.ByteString$Companion.decodeHex(")
               and row["file"] == "okio/src/jvmMain/kotlin/okio/ByteString.kt" for row in methods)
    assert all(row["file"].endswith((".java", ".kt", ".kts")) for row in methods)
    assert not any("kotlin-stdlib" in row["file"] for row in methods)
    xml = root / "results/jvm/coverage-after.xml"
    assert coverage_xml(xml, root / "source", sources=recipe_sources(root / "source", value))["counters"] == measured["counters"]
    assert not coverage_xml(xml, root / "source")["methods"]
    assert recover(root, refresh_reports=True)["report_repaired"]
    assert json.loads((root / "results/jvm.json").read_text())["after"]["counters"] == measured["counters"]
    runtime = root / "lg/jvm/out/address"
    (tmp_path / "Ordinary.java").write_text('''public class Ordinary {
 public static void main(String[] args) { okio.ByteString.decodeHex(args[0]); }
}''')
    cp = "/out/project/okio.jar:/out/deps/kotlin-stdlib.jar"
    args = ["bash", "-c", 'javac -g -cp "$1" -d /control /control/Ordinary.java && java -cp "$1:/control" Ordinary z', "bash", cp]
    ordinary = docker.run_container(["docker", "run", "--rm", "--network", "none", "--user", docker.uid_gid(),
        "--entrypoint", args[0], *docker.resource_args(1024, 1, 128), *docker.bind_mount(runtime, "/out", "ro"),
        *docker.bind_mount(tmp_path, "/control"), IMAGE, *args[1:]], timeout=60)
    output = (ordinary.stdout + ordinary.stderr).decode(errors="replace")
    (tmp_path / "ordinary-invalid-hex.log").write_text(output)
    actual = fault(output)
    assert ordinary.returncode == 1 and actual["class"] == "java.lang.IllegalArgumentException", output
    assert any(frame[1].endswith(".kt") for frame in actual["source_frames"])
    assert verify_bundle(export_bundle(root, tmp_path / "okio.tar.gz"))["ok"]
