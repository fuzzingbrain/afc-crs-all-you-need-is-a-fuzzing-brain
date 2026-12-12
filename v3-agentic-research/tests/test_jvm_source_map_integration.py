"""Check source-package identities against real javac class-file output."""
import hashlib
import json
import os
import time
from pathlib import Path

import pytest

from fbv3.config import JvmConfig
from fbv3.jvm.source_map import declared_package
from fbv3.sandbox import docker

pytestmark = pytest.mark.docker


def test_real_javac_agrees_on_translated_header_packages(tmp_path):
    image = os.environ.get("FBV3_TEST_JVM_IMAGE", JvmConfig().image)
    if not docker.image_exists(image):
        pytest.skip("install the pinned Jazzer image")
    sources = {
        "Comment": "// \\u000a package hidden;\npublic final class Comment {}",
        "Escaped": "package \\uuuu0070; public final class Escaped {}",
        "Literal": r"// \\u000a package fake;" + "\npackage correct; public final class Literal {}",
        "Supplementary": "package p.\\uD835\\uDC00; public final class Supplementary {}",
        "Currency": "package p.€; public final class Currency {}",
        "Connector": "package p.‿x; public final class Connector {}",
        "Format": "package p.a\\u200cb; public final class Format {}",
        "Control": "package p.a\\u0000b; public final class Control {}",
        "Carriage": "// comment\rpackage real.cr; public final class Carriage {}",
        "EscapedCarriage": "// \\u000d package real.escaped; public final class EscapedCarriage {}",
        "Keyword": "pa\\u0000ckage real.keyword; public final class Keyword {}",
    }
    for name, body in sources.items():
        (tmp_path / (name + ".java")).write_text(body)
    result = docker.run_container(["docker", "run", "--rm", "--network", "none", "--user", docker.uid_gid(),
        "-e", "LANG=C.UTF-8", "-e", "LC_ALL=C.UTF-8", "--entrypoint", "javac",
        *docker.resource_args(512, 1, 128), *docker.bind_mount(tmp_path, "/control"),
        image, "-g", "-d", "/control/classes", *("/control/" + name + ".java" for name in sources)], timeout=60)
    (tmp_path / "javac.log").write_bytes(result.stdout + result.stderr)
    assert result.returncode == 0, result.stderr.decode(errors="replace")
    for name in sources:
        package = declared_package(tmp_path / (name + ".java"))
        assert package is not None
        assert (tmp_path / "classes" / package / (name + ".class")).is_file(), (name, package)


def test_real_declared_package_coverage_survives_guidance_restore_and_export(tmp_path):
    from fbv3.bundles import export_bundle, verify_bundle
    from fbv3.config import Task
    from fbv3.jvm.evidence import coverage_xml, save
    from fbv3.jvm.guidance import Ledger
    from fbv3.jvm.probe import execute
    from fbv3.jvm.runner import run
    from fbv3.recovery import recover
    from fbv3.source import git_metadata
    location = os.environ.get("FBV3_TEST_JVM_FIXED_SOURCE")
    if not location:
        pytest.skip("set the pinned fixed json-sanitizer checkout")
    source = Path(location).resolve()
    metadata = git_metadata(source)
    assert metadata["source_commit"] == "d9b27685daa23ec65a055a2fc58c5ed677ee155c" and not metadata["source_dirty"]
    image = os.environ.get("FBV3_TEST_JVM_IMAGE", JvmConfig().image)
    value = {"build_sh": '''mkdir -p "$OUT/project" "$OUT/harness"
javac -g -d "$OUT/project" "$SRC/src/main/java/com/google/json/JsonSanitizer.java"
javac -g -cp "$OUT/project" -d "$OUT/harness" "$HARNESS/fuzz/Entry.java"''',
        "target_class": "fuzz.Entry", "harness_path": "fuzz/Entry.java",
        "harness_code": '''package fuzz; import java.nio.charset.StandardCharsets;
public final class Entry { public static void fuzzerTestOneInput(byte[] data) {
 com.google.json.JsonSanitizer.sanitize(new String(data, StandardCharsets.UTF_8));
}}''', "class_path": ["project", "harness"], "project_classes": ["project"],
        "instrumentation_includes": ["com.google.json.**"], "source_roots": ["src/main/java"],
        "source_languages": ["java"], "source_mapping": "package-v1"}
    build, root = tmp_path / "recipe.json", tmp_path / "run"
    save(build, value)
    task = Task.from_dict({"name": "package-mapping", "project": "json-sanitizer", "language": "jvm",
        "source_dir": str(source), "output": str(root), "resource_profile": "small",
        "stages": ["integrate", "directed"], "jvm": {"image": image, "initial_build": str(build)},
        "harness": {"review": False}, "directed": {"mode": "baseline", "duration_seconds": 1},
        "triage": {"enabled": False}})
    result = run(task, deadline=time.monotonic() + 240)
    assert result["status"] == "completed", result.get("end_reason")
    measured = json.loads((root / "results/jvm.json").read_text())["after"]
    legacy = coverage_xml(root / "results/jvm/coverage-after.xml", root / "source")
    assert measured["counters"] == legacy["counters"]
    assert measured["source_mapping"]["mapping"] == "package-v1"
    runtime = json.loads((root / "lg/jvm/jvm-runtime.json").read_text())
    identity = hashlib.sha256(json.dumps(runtime, sort_keys=True).encode()).hexdigest()
    ctx = {"ws_root": str(root / "shared"), "jvm": {"project": "json-sanitizer", "recipe": value,
        "image": runtime["image"], "build_out": str(root / "lg/jvm/out/address"), "runtime_files": runtime["files"],
        "campaign": str(root / "shared/fuzz/jvm/1"), "source": str(root / "source"),
        "runtime_sha256": identity, "context_guidance": False, "memory_mb": 1024, "cpus": 1}}
    ledger = Ledger(ctx)
    ledger.initialize(runtime)
    ordinary = tmp_path / "ordinary"
    ordinary.write_bytes(b'{"a":[1,2],"b":true}')
    seed, _ = ledger.measured(execute(ctx, ordinary, 120))
    assert seed["coverage"]["source_mapping"] == measured["source_mapping"]
    ledger.publish(root / "results/context/jvm")
    assert recover(root, refresh_reports=True)["report_repaired"]
    published = json.loads((root / "results/context/jvm/summary.json").read_text())
    assert published["seeds"] == 1
    restored = Ledger({**ctx, "ws_root": str(tmp_path / "restored/shared")})
    restored.initialize(runtime, previous=root)
    assert restored.get("seeds", seed["sha256"])["coverage"] == seed["coverage"]
    assert verify_bundle(export_bundle(root, tmp_path / "package-mapping.tar.gz"))["ok"]


def coroutines_recipe():
    return {"build_sh": '''export GRADLE_USER_HOME=/work/gradle
./gradlew --no-daemon --max-workers=1 -Dorg.gradle.jvmargs='-Xmx1536m -XX:MaxMetaspaceSize=768m -XX:ActiveProcessorCount=1 -Dfile.encoding=UTF-8' -Pkotlin.compiler.execution.strategy=in-process :kotlinx-coroutines-core:jvmJar
mkdir -p "$OUT/project" "$OUT/deps" "$OUT/harness"
cp kotlinx-coroutines-core/build/libs/kotlinx-coroutines-core-jvm-1.10.2-SNAPSHOT.jar "$OUT/project/coroutines.jar"
cp "$GRADLE_USER_HOME"/caches/modules-2/files-2.1/org.jetbrains.kotlin/kotlin-stdlib/2.1.0/*/kotlin-stdlib-2.1.0.jar "$OUT/deps/kotlin-stdlib.jar"
javac --release 8 -g -cp "$OUT/project/coroutines.jar:$OUT/deps/kotlin-stdlib.jar" -d "$OUT/harness" "$HARNESS/fuzz/CoroutineFuzzer.java"''',
        "target_class": "fuzz.CoroutineFuzzer", "harness_path": "fuzz/CoroutineFuzzer.java",
        "harness_code": '''package fuzz;
import java.nio.charset.StandardCharsets;
import kotlinx.coroutines.CoroutineName;
public final class CoroutineFuzzer {
 public static void fuzzerTestOneInput(byte[] input) {
  String text=new String(input,StandardCharsets.UTF_8);
  CoroutineName value=new CoroutineName(text);
  value.getName(); value.toString(); value.hashCode();
  value.equals(new CoroutineName(text.toUpperCase(java.util.Locale.ROOT)));
 }
}''', "class_path": ["project/coroutines.jar", "deps/kotlin-stdlib.jar", "harness"],
        "project_classes": ["project/coroutines.jar"], "instrumentation_includes": ["kotlinx.coroutines.**"],
        "source_languages": ["java", "kotlin"], "source_mapping": "package-v1",
        "source_roots": ["kotlinx-coroutines-core/common/src", "kotlinx-coroutines-core/concurrent/src",
                         "kotlinx-coroutines-core/jvm/src"],
        "source_excludes": ["kotlinx-coroutines-core/concurrent/src/Dispatchers.kt"]}


def test_real_flat_kotlin_packages_have_measured_coverage_and_portable_evidence(tmp_path):
    from fbv3.bundles import export_bundle, verify_bundle
    from fbv3.config import Task
    from fbv3.jvm.evidence import coverage_xml, recipe_sources, save
    from fbv3.jvm.runner import run
    from fbv3.recovery import recover
    from fbv3.source import git_metadata
    location = os.environ.get("FBV3_TEST_COROUTINES_SOURCE")
    builder = os.environ.get("FBV3_TEST_COROUTINES_BUILD_IMAGE")
    if not location or not builder:
        pytest.skip("set the pinned kotlinx.coroutines checkout and installed JDK 11 build image")
    source = Path(location).resolve()
    metadata = git_metadata(source)
    assert metadata["source_commit"] == "5f8900478a8e20c073145b1608fbc71fe3d7378b" and not metadata["source_dirty"]
    image = os.environ.get("FBV3_TEST_JVM_IMAGE", JvmConfig().image)
    assert docker.image_exists(image) and docker.image_exists(builder)
    value = coroutines_recipe()
    build, root = tmp_path / "recipe.json", tmp_path / "run"
    save(build, value)
    seeds = tmp_path / "seeds"
    seeds.mkdir()
    (seeds / "ordinary").write_text("real Java API and Kotlin package")
    task = Task.from_dict({"name": "coroutines-packages", "project": "kotlinx-coroutines", "language": "jvm",
        "source_dir": str(source), "output": str(root), "resource_profile": "standard",
        "agents": {"max_sessions": 1}, "stages": ["integrate", "directed"],
        "integrate": {"allow_network": True, "max_rounds": 1, "build_timeout_s": 780,
            "build_memory_mb": 3072, "build_cpus": 1},
        "jvm": {"image": image, "build_image": builder, "initial_build": str(build), "max_crashes": 1,
            **({"initial_runtime": str(Path(os.environ["FBV3_TEST_COROUTINES_RUNTIME"]).resolve())}
               if os.environ.get("FBV3_TEST_COROUTINES_RUNTIME") else {})},
        "harness": {"review": False}, "directed": {"mode": "baseline", "duration_seconds": 1,
            "corpus_dirs": [str(seeds)], "fuzzer_memory_mb": 1024, "fuzzer_cpus": 1, "rss_limit_mb": 512},
        "triage": {"enabled": False, "replay_attempts": 2}})
    result = run(task, deadline=time.monotonic() + 1020)
    assert result["status"] == "completed", result.get("end_reason")
    assert not result["crashes"], result["crashes"]
    measured = json.loads((root / "results/jvm.json").read_text())["after"]
    assert any(row["covered"] and row["name"].startswith("kotlinx.coroutines.CoroutineName.toString(")
               and row["file"] == "kotlinx-coroutines-core/common/src/CoroutineName.kt" for row in measured["methods"])
    assert measured["source_mapping"]["unresolved_headers"] == 0
    assert measured["source_mapping"]["ambiguous_source_groups"] == 0
    xml = root / "results/jvm/coverage-after.xml"
    old_recipe = {**value, "source_mapping": "path-v1"}
    assert not coverage_xml(xml, root / "source", sources=recipe_sources(root / "source", old_recipe))["methods"]
    assert recover(root, refresh_reports=True)["report_repaired"]
    assert json.loads((root / "results/jvm.json").read_text())["after"]["counters"] == measured["counters"]
    assert verify_bundle(export_bundle(root, tmp_path / "coroutines.tar.gz"))["ok"]
