"""Compare observed calls with ordinary Java on an unchanged saved JVM project."""
import base64
import hashlib
import json
import os
import shutil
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
PUBLIC = "com.google.json.JsonSanitizer.sanitize(Ljava/lang/String;)Ljava/lang/String;"
PRIVATE = "com.google.json.JsonSanitizer.sanitizeString(II)V"


def test_real_call_observer_matches_ordinary_java_and_keeps_project_coverage(tmp_path):
    location = os.environ.get("FBV3_TEST_JVM_CALL_TRACE_RUN")
    if not location:
        pytest.skip("set a completed unchanged json-sanitizer JVM run")
    root = Path(location).resolve()
    runtime = json.loads((root / "lg/jvm/jvm-runtime.json").read_text())
    recipe, image = runtime["recipe"], runtime["image"]
    build = root / "lg/jvm/out/address"
    assert bundle_manifest(build) == runtime["files"]
    identity = hashlib.sha256(json.dumps(runtime, sort_keys=True).encode()).hexdigest()
    measured = json.loads((root / "results/jvm.json").read_text())["after"]
    (tmp_path / "Fbv3CallGraph.java").write_text(INVENTORY_SOURCE)
    (tmp_path / "methods.txt").write_text("".join(row["name"] + "\n" for row in measured["methods"] if row.get("file") and row.get("line", 0) > 0))
    def invoke(args):
        value = docker.run_container(["docker", "run", "--rm", "--network", "none", *docker.resource_args(1024, 1, 128),
            "--user", docker.uid_gid(), "--entrypoint", args[0], *docker.bind_mount(tmp_path, "/trace"),
            *docker.bind_mount(build, "/out", "ro"), image, *args[1:]], timeout=90)
        assert value.returncode == 0, (value.stdout + value.stderr).decode(errors="replace")[-3000:]
        return value
    inspected = invoke(command([*jar_view_args(recipe), "-Xmx768m", "-cp", "/opt/jazzer/jacococli.jar",
        "/trace/Fbv3CallGraph.java", "/trace/methods.txt", *("/out/" + name for name in recipe["project_classes"])], target_version=True))
    graph = tmp_path / "graph.json"
    save(graph, build_graph(inspected.stdout.decode(), measured, identity, "json-sanitizer"))
    cfg = {"runtime_sha256": identity, "recipe": recipe, "call_graph": str(graph), "call_graph_sha256": digest(graph)}
    selected = plan(cfg, [PUBLIC, PRIVATE])
    (tmp_path / "CallHooks.java").write_text(source(selected))
    invoke(command(["--release", "8", "-g", "-cp", "/opt/jazzer/jazzer_standalone.jar", "-d", "/trace/hooks", "/trace/CallHooks.java"], tool="javac"))
    invoke(["jar", "cf", "/trace/hooks.jar", "-C", "/trace/hooks", "."])
    cp = ":".join("/out/" + name for name in resolve_class_path(recipe, build))
    (tmp_path / "Ordinary.java").write_text('''import java.nio.file.*;import java.nio.charset.StandardCharsets;
public class Ordinary {public static void main(String[] args)throws Exception{
 String result=com.google.json.JsonSanitizer.sanitize(new String(Files.readAllBytes(Paths.get(args[0])),StandardCharsets.UTF_8));
 byte[] bytes=new byte[result.length()*2];for(int i=0;i<result.length();i++){char c=result.charAt(i);bytes[i*2]=(byte)(c>>>8);bytes[i*2+1]=(byte)c;}
 Files.write(Paths.get(args[1]),bytes);
}}''')
    (tmp_path / "ordinary").mkdir()
    invoke(["javac", "-g", "-cp", cp, "-d", "/trace/ordinary", "/trace/Ordinary.java"])
    original = '{"greeting":"héllo","list":[1,2]}'.encode()
    (tmp_path / "input").write_bytes(original)
    invoke(["java", "-cp", cp + ":/trace/ordinary", "Ordinary", "/trace/input", "/trace/result.bin"])
    for label, extra in (("ordinary", []), ("traced", ["--cp=" + cp + ":/trace/hooks.jar", "--custom_hooks=fbv3.trace.CallHooks"])):
        execution = invoke(["/out/fbv3-jvm", *extra, "--coverage_dump=/trace/" + label + ".exec", "--keep_going=1", "-runs=1", "/trace/input"])
        (tmp_path / (label + ".log")).write_bytes(execution.stdout + execution.stderr)
        invoke(report_command(recipe, build, tmp_path, "/trace", label))
    calls = parse(tmp_path / "calls.tsv", selected)
    returned = [event for event in calls["events"] if event["declared_method"] == PUBLIC]
    assert len(returned) == 1
    assert base64.b64decode(returned[0]["arguments"][0]["data_base64"]) == original.decode().encode("utf-16-be")
    assert base64.b64decode(returned[0]["return_value"]["data_base64"]) == (tmp_path / "result.bin").read_bytes()
    assert any(event["declared_method"] == PRIVATE and len(event["arguments"]) == 2
               and all(arg["kind"] == "scalar" for arg in event["arguments"]) for event in calls["events"])
    normal = coverage_xml(tmp_path / "ordinary.xml", root / "source")
    traced = coverage_xml(tmp_path / "traced.xml", root / "source")
    assert {k: normal[k] for k in ("counters", "methods", "lines")} == {k: traced[k] for k in ("counters", "methods", "lines")}
    assert bundle_manifest(build) == runtime["files"]
    save(tmp_path / "comparison.json", {"image": image, "runtime_sha256": identity,
        "source_sha256": hashlib.sha256((tmp_path / "CallHooks.java").read_bytes()).hexdigest(),
        "ordinary_output_sha256": digest(tmp_path / "result.bin"), "calls": calls,
        "coverage": normal["counters"], "project_coverage_identical": True})


def test_real_call_observation_is_cached_restored_and_tamper_checked(tmp_path):
    from fbv3.jvm.call_trace import context_evidence, execute, verify_all
    from fbv3.jvm.guidance import Ledger
    from fbv3.jvm.probe import execute as probe
    location = os.environ.get("FBV3_TEST_JVM_CALL_TRACE_RUN")
    if not location:
        pytest.skip("set a completed unchanged json-sanitizer JVM run")
    root = Path(location).resolve()
    graph = Path(os.environ.get("FBV3_TEST_JVM_CALL_TRACE_GRAPH") or root / "results/jvm-call-graph.json")
    if not graph.is_file():
        pytest.skip("saved run has no compiled call graph")
    runtime = json.loads((root / "lg/jvm/jvm-runtime.json").read_text())
    identity = hashlib.sha256(json.dumps(runtime, sort_keys=True).encode()).hexdigest()
    campaign = tmp_path / "run/shared/fuzz/jvm/1"
    for name in ("corpus", "crashes"):
        (campaign / name).mkdir(parents=True)
    ctx = {"ws_root": str(tmp_path / "run/shared"), "jvm": {
        "project": "json-sanitizer", "recipe": runtime["recipe"], "image": runtime["image"],
        "build_out": str(root / "lg/jvm/out/address"), "runtime_files": runtime["files"],
        "campaign": str(campaign), "source": str(root / "source"), "runtime_sha256": identity,
        "context_guidance": True, "memory_mb": 1024, "cpus": 1,
        "call_graph": str(graph), "call_graph_sha256": digest(graph)}}
    ledger = Ledger(ctx)
    ledger.initialize(runtime)
    original = tmp_path / "input.json"
    original.write_text('{"a":[1,2],"b":true}')
    measured, _ = ledger.measured(probe(ctx, original, 180))
    assert measured["exit_code"] == 0 and measured["fault"] is None
    observed = execute(ctx, measured["sha256"], [PUBLIC, PRIVATE], 180)
    assert observed["ok"] and observed["event_count"] >= 2
    assert any(event["declared_method"] == PUBLIC for event in observed["events"])
    tools = [path for path in (ledger.root / "call-tools").iterdir() if path.is_dir()]
    assert len(tools) == 1
    cached = bundle_manifest(tools[0])
    again = execute(ctx, measured["sha256"], [PUBLIC, PRIVATE], 180)
    assert again["ok"] and again["cached"] and again["trace_id"] == observed["trace_id"]
    refreshed = execute(ctx, measured["sha256"], [PUBLIC, PRIVATE], 180, refresh=True)
    assert refreshed["ok"] and not refreshed["cached"] and refreshed["trace_id"] != observed["trace_id"]
    assert bundle_manifest(tools[0]) == cached
    independent = execute(ctx, measured["sha256"], [PRIVATE], 180)
    assert independent["ok"] and independent["event_count"] >= 1
    entered = execute(ctx, measured["sha256"], [PUBLIC], 180, phase="entry")
    assert entered["ok"] and entered["events"][0]["outcome"] == "entered"
    assert "return_value" not in entered["events"][0]
    entry_again = execute(ctx, measured["sha256"], [PUBLIC], 180, phase="entry")
    assert entry_again["cached"] and entry_again["trace_id"] == entered["trace_id"]
    assert len(list((ledger.root / "call-tools").glob("*/manifest.json"))) == 3
    assert list((ledger.root / "call-graphs").glob("*.json")) == [ledger.root / "call-graphs" / (digest(graph) + ".json")]
    assert not list((ledger.root / "call-tools").glob("*/call-graph.json"))
    event = next(event for event in observed["events"] if event["declared_method"] == PUBLIC)
    reference = {"trace_id": observed["trace_id"], "sequence": event["sequence"]}
    binding = context_evidence(ledger, measured["sha256"], reference)
    with pytest.raises(ValueError, match="different measured input"):
        context_evidence(ledger, "0" * 64, reference)
    with pytest.raises(ValueError, match="was not observed"):
        context_evidence(ledger, measured["sha256"], {**reference, "sequence": 128})
    method = json.loads(graph.read_text())["methods"][PUBLIC]
    context_id = ledger.put("contexts", {"seed_sha256": measured["sha256"], "jvm_call": binding,
        "location": {"file": method["file"].removeprefix("json-sanitizer/"), "line": method["line"]},
        "condition": "public sanitizer returns", "description": "observed normal return",
        "condition_status": "unproven", "kind": "path", "call_path": [],
        "citations": [method["file"] + ":" + str(method["line"])], "parent_context_id": ""})
    entry_binding = context_evidence(ledger, measured["sha256"],
        {"trace_id": entered["trace_id"], "sequence": entered["events"][0]["sequence"]})
    assert entry_binding["outcome"] == "entered"
    entry_context = ledger.put("contexts", {**{k: v for k, v in ledger.get("contexts", context_id).items() if k != "id"},
        "jvm_call": entry_binding, "condition": "public sanitizer receives input", "description": "observed callsite entry"})
    publication = tmp_path / "run/results/context/jvm"
    published = ledger.publish(publication, {"worker_seconds": 1.5, "call_observations": 999})
    assert published["call_observations"] == 4 and published["worker_seconds"] == 1.5
    assert published["evidence"] == "results/context/jvm"
    assert json.loads((publication / "summary.json").read_text()) == published
    published_manifest = bundle_manifest(publication)
    original_trace = ledger.root / "call-traces" / observed["trace_id"] / "calls.tsv"
    original_bytes = original_trace.read_bytes()
    original_trace.write_bytes(original_bytes + b"changed\n")
    try:
        with pytest.raises(ValueError, match="observation changed"):
            ledger.publish(publication)
        assert bundle_manifest(publication) == published_manifest
    finally:
        original_trace.write_bytes(original_bytes)
    shutil.copytree(publication, tmp_path / "report-only/results/context/jvm")
    restored = Ledger({**ctx, "ws_root": str(tmp_path / "delivered/shared")})
    restored.initialize(runtime, previous=tmp_path / "report-only")
    assert restored.get("contexts", context_id)["jvm_call"] == binding
    assert restored.get("contexts", entry_context)["jvm_call"] == entry_binding
    assert verify_all(restored) == {"call_observations": 4, "available_call_observations": 4}
    retained = restored.root / "call-traces" / observed["trace_id"] / "calls.tsv"
    data = retained.read_bytes()
    retained.write_bytes(data + b"changed\n")
    with pytest.raises(ValueError, match="observation changed"):
        restored.rebuild_features()
    retained.write_bytes(data)
    tool_graph = restored.root / "call-graphs" / (digest(graph) + ".json")
    tool_graph.write_text("{}")
    with pytest.raises(ValueError, match="call graph is missing or changed"):
        restored.rebuild_features()
    shutil.copyfile(ledger.root / "call-graphs" / tool_graph.name, tool_graph)
    restored.rebuild_features()
    legacy_result = None
    if previous := os.environ.get("FBV3_TEST_JVM_LEGACY_CALL_LEDGER"):
        legacy = Ledger({**ctx, "ws_root": str(tmp_path / "legacy-delivered/shared")})
        legacy.initialize(runtime, previous=Path(previous))
        legacy_result = verify_all(legacy)
        assert legacy_result["available_call_observations"] >= 1
        assert list((legacy.root / "call-tools").glob("*/call-graph.json"))
    assert bundle_manifest(Path(ctx["jvm"]["build_out"])) == runtime["files"]
    save(tmp_path / "result.json", {"runtime_sha256": identity, "image": runtime["image"],
        "first": observed, "second": again, "context_id": context_id, "context_call": binding,
        "published": published, "changed_source_preserved_previous_publication": True,
        "restored": verify_all(restored), "legacy_restored": legacy_result, "shared_graphs": 1, "observers": 3,
        "entry": entered, "entry_context": entry_context, "entry_binding": entry_binding,
        "cache_reused": True, "changed_raw_trace_rejected": True, "changed_call_graph_rejected": True})
