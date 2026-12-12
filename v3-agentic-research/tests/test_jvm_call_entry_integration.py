"""Observe a real Commons Text output buffer before and after mutation."""
import base64
import hashlib
import json
import os
from pathlib import Path

import pytest

from fbv3.jvm.call_graph import INVENTORY_SOURCE, build_graph
from fbv3.jvm.call_trace import parse, plan, source
from fbv3.jvm.coverage_report import command as report_command
from fbv3.jvm.evidence import bundle_manifest, coverage_xml, digest, save
from fbv3.jvm.java_tools import command, jar_view_args, versions
from fbv3.jvm.launch import resolve_class_path
from fbv3.sandbox import docker

pytestmark = pytest.mark.docker
METHOD = "org.apache.commons.text.TextStringBuilder.getChars([C)[C"
HARNESS = '''package fuzz;
import java.nio.charset.StandardCharsets;
import org.apache.commons.text.TextStringBuilder;
public final class MutableArguments {
 public static void fuzzerTestOneInput(byte[] input) {
  String text=new String(input,StandardCharsets.UTF_8);
  char[] output=new char[text.length()];
  new TextStringBuilder(text).getChars(output);
 }
}'''


def test_real_mutating_array_has_distinct_entry_and_return_evidence(tmp_path):
    location = os.environ.get("FBV3_TEST_JVM_CALL_ENTRY_RUN")
    if not location:
        pytest.skip("set a completed unchanged Commons Text 1.9 run")
    root = Path(location).resolve()
    outcome = json.loads((root / "result.json").read_text())
    assert outcome["source"]["source_commit"] == "cb85bed468e99d34b88d0c81fe20eb3b1615660e"
    assert outcome["source"]["source_dirty"] is False
    runtime = json.loads((root / "lg/jvm/jvm-runtime.json").read_text())
    image = os.environ.get("FBV3_TEST_JVM_CALL_ENTRY_IMAGE", runtime["image"])
    assert image.startswith("sha256:"), "select an immutable installed image"
    build = root / "lg/jvm/out/address"
    assert bundle_manifest(build) == runtime["files"]
    recipe = {**runtime["recipe"], "target_class": "fuzz.MutableArguments"}
    measured = json.loads((root / "results/jvm.json").read_text())["after"]
    identity = hashlib.sha256(json.dumps([runtime, HARNESS], sort_keys=True).encode()).hexdigest()
    (tmp_path / "Fbv3CallGraph.java").write_text(INVENTORY_SOURCE)
    (tmp_path / "methods.txt").write_text("".join(row["name"] + "\n" for row in measured["methods"]
        if row.get("file") and row.get("line", 0) > 0))
    def invoke(args):
        result = docker.run_container(["docker", "run", "--rm", "--network", "none",
            *docker.resource_args(1024, 1, 128), "--user", docker.uid_gid(), "--entrypoint", args[0],
            *docker.bind_mount(tmp_path, "/trace"), *docker.bind_mount(build, "/out", "ro"), image, *args[1:]], timeout=120)
        assert result.returncode == 0, (result.stdout + result.stderr).decode(errors="replace")[-3000:]
        return result
    detected = invoke(command(["-XshowSettings:properties", "-version"], target_version=True))
    java_versions = versions((detected.stdout + detected.stderr).decode(errors="replace"))
    inspected = invoke(command([*jar_view_args(recipe), "-Xmx768m", "-cp", "/opt/jazzer/jacococli.jar",
        "/trace/Fbv3CallGraph.java", "/trace/methods.txt", *("/out/" + name for name in recipe["project_classes"])],
        target_version=True))
    graph = tmp_path / "graph.json"
    save(graph, build_graph(inspected.stdout.decode(), measured, identity, "commons-text"))
    cfg = {"runtime_sha256": identity, "recipe": recipe, "call_graph": str(graph), "call_graph_sha256": digest(graph)}
    cp = ":".join("/out/" + name for name in resolve_class_path(recipe, build))
    (tmp_path / "MutableArguments.java").write_text(HARNESS)
    (tmp_path / "Ordinary.java").write_text('''import java.nio.file.*;import java.nio.charset.StandardCharsets;
import org.apache.commons.text.TextStringBuilder;
public class Ordinary {public static void main(String[] args)throws Exception{
 String text=new String(Files.readAllBytes(Paths.get(args[0])),StandardCharsets.UTF_8);
 char[] result=new TextStringBuilder(text).getChars(new char[text.length()]);
 byte[] bytes=new byte[result.length*2];for(int i=0;i<result.length;i++){bytes[i*2]=(byte)(result[i]>>>8);bytes[i*2+1]=(byte)result[i];}
 Files.write(Paths.get(args[1]),bytes);
}}''')
    invoke(command(["--release", "8", "-g", "-cp", cp, "-d", "/trace/harness",
                    "/trace/MutableArguments.java", "/trace/Ordinary.java"], tool="javac"))
    original = "mutable héllo"
    (tmp_path / "input").write_text(original)
    invoke(["java", "-cp", cp + ":/trace/harness", "Ordinary", "/trace/input", "/trace/result.bin"])
    expected = (tmp_path / "result.bin").read_bytes()
    assert expected == original.encode("utf-16-be")
    observations = {}
    for phase in ("ordinary", "entry", "return"):
        extra = []
        if phase != "ordinary":
            selected = plan(cfg, [METHOD], phase=phase)
            (tmp_path / "CallHooks.java").write_text(source(selected))
            invoke(command(["--release", "8", "-g", "-cp", "/opt/jazzer/jazzer_standalone.jar",
                "-d", "/trace/hooks-" + phase, "/trace/CallHooks.java"], tool="javac"))
            invoke(["jar", "cf", "/trace/hooks-" + phase + ".jar", "-C", "/trace/hooks-" + phase, "."])
            extra = ["--custom_hooks=fbv3.trace.CallHooks"]
        execution = invoke(["/out/fbv3-jvm", "--target_class=fuzz.MutableArguments",
            "--cp=" + cp + ":/trace/harness" + (":/trace/hooks-" + phase + ".jar" if extra else ""), *extra,
            "--coverage_dump=/trace/" + phase + ".exec", "--keep_going=1", "-runs=1", "/trace/input"])
        (tmp_path / (phase + ".log")).write_bytes(execution.stdout + execution.stderr)
        invoke(report_command(recipe, build, tmp_path, "/trace", phase))
        if phase != "ordinary":
            calls = tmp_path / (phase + ".tsv")
            (tmp_path / "calls.tsv").rename(calls)
            observations[phase] = parse(calls, selected)
    entry = next(row for row in observations["entry"]["events"] if row["arguments"][0]["length"] == len(original))
    returned = next(row for row in observations["return"]["events"] if row["arguments"][0]["length"] == len(original))
    assert entry["outcome"] == "entered" and "return_value" not in entry
    assert base64.b64decode(entry["arguments"][0]["data_base64"]) == b"\0" * len(expected)
    assert base64.b64decode(returned["arguments"][0]["data_base64"]) == expected
    assert base64.b64decode(returned["return_value"]["data_base64"]) == expected
    coverage = [coverage_xml(tmp_path / (phase + ".xml"), root / "source") for phase in ("ordinary", "entry", "return")]
    for other in coverage[1:]:
        assert {k: coverage[0][k] for k in ("counters", "methods", "lines")} == {k: other[k] for k in ("counters", "methods", "lines")}
    assert bundle_manifest(build) == runtime["files"]
    save(tmp_path / "comparison.json", {"image": image, "java_versions": java_versions,
        "source": outcome["source"], "probe_sha256": identity,
        "ordinary_output_sha256": digest(tmp_path / "result.bin"), "observations": observations,
        "coverage": coverage[0]["counters"], "project_coverage_identical": True})
