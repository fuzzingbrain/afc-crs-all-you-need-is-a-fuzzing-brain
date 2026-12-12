"""Unchanged Okio: Java API, Kotlin implementation, source coverage and replay."""
import json
import hashlib
import os
import time
from pathlib import Path

import pytest

from fbv3.bundles import export_bundle, verify_bundle
from fbv3.config import JvmConfig, Task
from fbv3.jvm.evidence import bundle_manifest, coverage_xml, digest, fault, recipe_sources, save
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


def test_real_kotlin_static_bridge_preserves_observed_calls_and_coverage(tmp_path):
    from fbv3.jvm.call_graph import INVENTORY_SOURCE, build_graph
    from fbv3.jvm.call_trace import parse, plan, source as observer_source
    from fbv3.jvm.coverage_report import command as report_command
    from fbv3.jvm.java_tools import command, jar_view_args
    from fbv3.jvm.launch import resolve_class_path
    location = os.environ.get("FBV3_TEST_OKIO_RUN")
    if not location:
        pytest.skip("set a completed unchanged Okio JVM run")
    root = Path(location).resolve()
    metadata = json.loads((root / "result.json").read_text())["source"]
    assert metadata["source_commit"] == COMMIT and not metadata["source_dirty"]
    runtime = json.loads((root / "lg/jvm/jvm-runtime.json").read_text())
    value, image = runtime["recipe"], runtime["image"]
    build = root / "lg/jvm/out/address"
    assert bundle_manifest(build) == runtime["files"]
    identity = hashlib.sha256(json.dumps(runtime, sort_keys=True).encode()).hexdigest()
    measured = json.loads((root / "results/jvm.json").read_text())["after"]
    (tmp_path / "Fbv3CallGraph.java").write_text(INVENTORY_SOURCE)
    (tmp_path / "methods.txt").write_text("".join(row["name"] + "\n" for row in measured["methods"]
        if row.get("file") and row.get("line", 0) > 0))
    def invoke(args):
        result = docker.run_container(["docker", "run", "--rm", "--network", "none",
            "--user", docker.uid_gid(), "--entrypoint", args[0], *docker.resource_args(1024, 1, 128),
            *docker.bind_mount(tmp_path, "/trace"), *docker.bind_mount(build, "/out", "ro"),
            image, *args[1:]], timeout=90)
        assert result.returncode == 0, (result.stdout + result.stderr).decode(errors="replace")[-3000:]
        return result
    inspected = invoke(command([*jar_view_args(value), "-Xmx768m", "-cp", "/opt/jazzer/jacococli.jar",
        "/trace/Fbv3CallGraph.java", "/trace/methods.txt", *("/out/" + name for name in value["project_classes"])], target_version=True))
    graph = tmp_path / "graph.json"
    indexed = build_graph(inspected.stdout.decode(), measured, identity, "okio", source_root=root / "source")
    save(graph, indexed)
    inline = "okio.ByteString$Companion.of([B)Lokio/ByteString;"
    assert indexed["methods"][inline]["line"] == indexed["methods"][inline]["end_line"] == 234
    assert any(edge["caller"] == inline and edge["callee"] == "okio.ByteString.<init>([B)V"
               and edge["callsite"].endswith("/ByteString.kt:234") and edge.get("bytecode_line") == 365
               for edge in indexed["edges"])
    assert indexed["source_mapping"]["remapped_lines"] > 0
    source_lines = {}
    for method in indexed["methods"].values():
        filename = method["file"].removeprefix("okio/")
        if filename not in source_lines:
            with (root / "source" / filename).open(encoding="utf-8", errors="replace") as stream:
                source_lines[filename] = sum(1 for _ in stream)
        assert 1 <= method["line"] <= method["end_line"] <= source_lines[filename]
    hexadecimal = "okio.ByteString.hex()Ljava/lang/String;"
    decode = "okio.ByteString$Companion.decodeHex(Ljava/lang/String;)Lokio/ByteString;"
    assert any(edge["caller"] == decode and edge["callee"] == "okio.internal.-ByteString.decodeHexDigit(C)I"
               and edge["source"] == "compiled_bridge_candidate"
               and edge["via"] == ["okio.internal.-ByteString.access$decodeHexDigit(C)I"]
               and edge["callsite"].endswith("/ByteString.kt:262") for edge in indexed["edges"])
    from fbv3.jvm.runner import rank_frontier
    frontier = rank_frontier(measured, "okio", [decode], indexed)
    assert frontier[0]["file"].endswith("/internal/ByteString.kt") and 312 <= frontier[0]["line"] <= 316
    selected = plan({"runtime_sha256": identity, "recipe": value, "call_graph": str(graph),
                     "call_graph_sha256": digest(graph)}, [hexadecimal, decode])
    (tmp_path / "CallHooks.java").write_text(observer_source(selected))
    invoke(command(["--release", "8", "-g", "-cp", "/opt/jazzer/jazzer_standalone.jar", "-d", "/trace/hooks", "/trace/CallHooks.java"], tool="javac"))
    invoke(["jar", "cf", "/trace/hooks.jar", "-C", "/trace/hooks", "."])
    cp = ":".join("/out/" + name for name in resolve_class_path(value, build))
    (tmp_path / "Ordinary.java").write_text('''import java.nio.file.*;import java.nio.charset.StandardCharsets;
public class Ordinary {public static void main(String[] args)throws Exception{
 String hex=okio.ByteString.of(Files.readAllBytes(Paths.get(args[0]))).hex();
 okio.ByteString.decodeHex(hex);Files.write(Paths.get(args[1]),hex.getBytes(StandardCharsets.US_ASCII));
}}''')
    invoke(["javac", "-g", "-cp", cp, "-d", "/trace/ordinary", "/trace/Ordinary.java"])
    original = b"ordinary Java\x00\xff"
    (tmp_path / "input").write_bytes(original)
    invoke(["java", "-cp", cp + ":/trace/ordinary", "Ordinary", "/trace/input", "/trace/result.bin"])
    assert (tmp_path / "result.bin").read_text() == original.hex()
    for label, extra in (("ordinary", []), ("traced", ["--cp=" + cp + ":/trace/hooks.jar", "--custom_hooks=fbv3.trace.CallHooks"])):
        execution = invoke(["/out/fbv3-jvm", *extra, "--coverage_dump=/trace/" + label + ".exec", "--keep_going=1", "-runs=1", "/trace/input"])
        (tmp_path / (label + ".log")).write_bytes(execution.stdout + execution.stderr)
        invoke(report_command(value, build, tmp_path, "/trace", label))
    calls = parse(tmp_path / "calls.tsv", selected)
    events = {event["declared_method"]: event for event in calls["events"]}
    assert events[hexadecimal]["return_value"]["text"] == original.hex()
    assert events[decode]["arguments"][0]["text"] == original.hex()
    assert events[decode]["return_value"]["runtime_type"] == "okio.ByteString"
    index = recipe_sources(root / "source", value)
    plain = coverage_xml(tmp_path / "ordinary.xml", root / "source", sources=index)
    traced = coverage_xml(tmp_path / "traced.xml", root / "source", sources=index)
    assert plain["methods"] == traced["methods"] and plain["lines"] == traced["lines"]
    assert plain["counters"] == traced["counters"]
    # A second hook must not accidentally make the forwarding class visible.
    (tmp_path / "calls.tsv").rename(tmp_path / "combined-calls.tsv")
    only_decode = plan({"runtime_sha256": identity, "recipe": value, "call_graph": str(graph),
                        "call_graph_sha256": digest(graph)}, [decode])
    (tmp_path / "CallHooks.java").write_text(observer_source(only_decode))
    invoke(command(["--release", "8", "-g", "-cp", "/opt/jazzer/jazzer_standalone.jar", "-d", "/trace/only-hooks", "/trace/CallHooks.java"], tool="javac"))
    invoke(["jar", "cf", "/trace/only-hooks.jar", "-C", "/trace/only-hooks", "."])
    invoke(["/out/fbv3-jvm", "--cp=" + cp + ":/trace/only-hooks.jar", "--custom_hooks=fbv3.trace.CallHooks", "--keep_going=1", "-runs=1", "/trace/input"])
    alone = parse(tmp_path / "calls.tsv", only_decode)
    assert any(event["declared_method"] == decode and event["arguments"][0]["text"] == original.hex()
               for event in alone["events"])
    save(tmp_path / "comparison.json", {"runtime_sha256": identity, "image": image,
        "call_source_mapping": indexed["source_mapping"],
        "observed_methods": list(events), "ordinary_output_sha256": digest(tmp_path / "result.bin"),
        "coverage": plain["counters"], "project_coverage_identical": True,
        "independent_decode_events": alone["event_count"]})
