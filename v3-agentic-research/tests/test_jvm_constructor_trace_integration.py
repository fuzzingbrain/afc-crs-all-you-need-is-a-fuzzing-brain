"""Observe an unchanged Lucene parser constructor without changing its result."""
import hashlib
import json
import os
from pathlib import Path

import pytest

from fbv3.jvm.call_graph import INVENTORY_SOURCE, build_graph
from fbv3.jvm.call_trace import parse, plan, source
from fbv3.jvm.coverage_report import command as report_command
from fbv3.jvm.evidence import bundle_manifest, coverage_xml, digest, save
from fbv3.jvm.java_tools import command, jar_view_args
from fbv3.jvm.launch import resolve_class_path
from fbv3.sandbox import docker

pytestmark = pytest.mark.docker
METHOD = "org.apache.lucene.util.automaton.RegExp.<init>(Ljava/lang/String;)V"
HARNESS = '''package fuzz;
import java.nio.charset.StandardCharsets;
import org.apache.lucene.util.automaton.RegExp;
public final class ConstructorArguments {
 public static void fuzzerTestOneInput(byte[] input) {
  String value=new String(input,StandardCharsets.UTF_8);
  System.out.println("FBV3_RESULT="+new RegExp(value).toString());
 }
}'''


def test_real_lucene_constructor_entry_and_return_match_ordinary_java(tmp_path):
    location = os.environ.get("FBV3_TEST_JVM_ENTRY_LUCENE_RUN")
    if not location:
        pytest.skip("set the retained unchanged Lucene run")
    value = control(tmp_path, Path(location).resolve(), "eb7f67efc598ae69cdc795b97bcd04dfe2ff5128", "lucene",
                    METHOD, HARNESS, "(ab|cd)+[0-9]?")
    for phase, receipt in value["observations"].items():
        row = next(event for event in receipt["events"] if event["arguments"][0].get("text") == "(ab|cd)+[0-9]?")
        assert row["outcome"] == ("entered" if phase == "entry" else "returned")
        if phase == "entry":
            assert "return_value" not in row
        else:
            assert row["receiver_class"] == "org.apache.lucene.util.automaton.RegExp"
            assert row["return_value"]["kind"] == "null"


def test_real_ant_inner_constructor_observes_the_enclosing_instance(tmp_path):
    location = os.environ.get("FBV3_TEST_JVM_ENTRY_ANT_RUN")
    if not location:
        pytest.skip("set a completed unchanged Apache Ant run")
    method = "org.apache.tools.ant.types.Path$PathElement.<init>(Lorg/apache/tools/ant/types/Path;)V"
    harness = '''package fuzz;
import java.nio.charset.StandardCharsets;
import org.apache.tools.ant.types.Path;
public final class ConstructorArguments {
 public static void fuzzerTestOneInput(byte[] input) {
  Path parent=new Path(null);
  Path.PathElement element=parent.new PathElement();
  element.setPath(new String(input,StandardCharsets.UTF_8));
  System.out.println("FBV3_RESULT="+element.getParts().length);
 }
}'''
    value = control(tmp_path, Path(location).resolve(), "92fe5ca29625d30b98704806d6379fe9acb001e3", "ant",
                    method, harness, "/tmp/input")
    assert value["ordinary_result"] == ["FBV3_RESULT=1"]
    for phase, receipt in value["observations"].items():
        row = receipt["events"][0]
        assert row["argument_count"] == 1
        assert row["arguments"][0]["runtime_type"] == "org.apache.tools.ant.types.Path"
        if phase == "return":
            assert row["receiver_class"] == "org.apache.tools.ant.types.Path$PathElement"


def control(tmp_path, root, commit, project, method, harness, pattern):
    metadata = json.loads((root / "results/source.json").read_text())
    assert metadata["source_commit"] == commit and not metadata["source_dirty"]
    runtime = json.loads((root / "lg/jvm/jvm-runtime.json").read_text())
    build, image = root / "lg/jvm/out/address", runtime["image"]
    assert bundle_manifest(build) == runtime["files"]
    recipe = {**runtime["recipe"], "target_class": "fuzz.ConstructorArguments"}
    measured = json.loads((root / "results/jvm.json").read_text())["after"]
    identity = hashlib.sha256(json.dumps([runtime, harness], sort_keys=True).encode()).hexdigest()
    (tmp_path / "Fbv3CallGraph.java").write_text(INVENTORY_SOURCE)
    (tmp_path / "methods.txt").write_text("".join(row["name"] + "\n" for row in measured["methods"]
        if row.get("file") and row.get("line", 0) > 0))
    def invoke(argv):
        result = docker.run_container(["docker", "run", "--rm", "--network", "none",
            *docker.resource_args(2048, 1, 256), "--user", docker.uid_gid(), "--entrypoint", argv[0],
            *docker.bind_mount(tmp_path, "/trace"), *docker.bind_mount(build, "/out", "ro"), image, *argv[1:]], timeout=150)
        assert result.returncode == 0, (result.stdout + result.stderr).decode(errors="replace")[-3000:]
        return result
    inspected = invoke(command([*jar_view_args(recipe), "-Xmx1024m", "-cp", "/opt/jazzer/jacococli.jar",
        "/trace/Fbv3CallGraph.java", "/trace/methods.txt", *("/out/" + name for name in recipe["project_classes"])], target_version=True))
    graph = tmp_path / "graph.json"
    save(graph, build_graph(inspected.stdout.decode(), measured, identity, project, source_root=root / "source"))
    cfg = {"runtime_sha256": identity, "recipe": recipe, "call_graph": str(graph), "call_graph_sha256": digest(graph)}
    cp = ":".join("/out/" + name for name in resolve_class_path(recipe, build))
    (tmp_path / "ConstructorArguments.java").write_text(harness)
    (tmp_path / "Ordinary.java").write_text('''import java.nio.file.*;
public final class Ordinary {public static void main(String[] args)throws Exception{
 fuzz.ConstructorArguments.fuzzerTestOneInput(Files.readAllBytes(Path.of(args[0])));
}}''')
    invoke(["javac", "-g", "-cp", cp, "-d", "/trace/harness", "/trace/ConstructorArguments.java", "/trace/Ordinary.java"])
    (tmp_path / "input").write_text(pattern)
    ordinary = invoke(["java", "-cp", cp + ":/trace/harness", "Ordinary", "/trace/input"])
    def results(output):
        return [line for line in output.decode(errors="replace").splitlines() if line.startswith("FBV3_RESULT=")]
    expected = results(ordinary.stdout)
    assert len(expected) == 1
    observations, coverage = {}, []
    for phase in ("ordinary", "entry", "return"):
        extra = []
        if phase != "ordinary":
            selected = plan(cfg, [method], phase=phase)
            (tmp_path / "CallHooks.java").write_text(source(selected))
            invoke(command(["--release", "8", "-g", "-cp", "/opt/jazzer/jazzer_standalone.jar",
                "-d", "/trace/hooks-" + phase, "/trace/CallHooks.java"], tool="javac"))
            invoke(["jar", "cf", "/trace/hooks-" + phase + ".jar", "-C", "/trace/hooks-" + phase, "."])
            extra = ["--custom_hooks=fbv3.trace.CallHooks"]
        executed = invoke(["/out/fbv3-jvm", "--target_class=fuzz.ConstructorArguments",
            "--cp=" + cp + ":/trace/harness" + (":/trace/hooks-" + phase + ".jar" if extra else ""), *extra,
            "--coverage_dump=/trace/" + phase + ".exec", "--keep_going=1", "-runs=1", "/trace/input"])
        assert results(executed.stdout) == expected
        (tmp_path / (phase + ".log")).write_bytes(executed.stdout + executed.stderr)
        invoke(report_command(recipe, build, tmp_path, "/trace", phase))
        coverage.append(coverage_xml(tmp_path / (phase + ".xml"), root / "source"))
        if phase != "ordinary":
            path = tmp_path / (phase + ".tsv")
            (tmp_path / "calls.tsv").rename(path)
            observations[phase] = parse(path, selected)
    for other in coverage[1:]:
        assert {k: coverage[0][k] for k in ("counters", "methods", "lines")} == {k: other[k] for k in ("counters", "methods", "lines")}
    assert bundle_manifest(build) == runtime["files"]
    value = {"source": metadata, "image": image, "runtime_sha256": identity,
        "ordinary_result": expected, "observations": observations, "coverage": coverage[0]["counters"],
        "project_coverage_identical": True}
    save(tmp_path / "comparison.json", value)
    return value
