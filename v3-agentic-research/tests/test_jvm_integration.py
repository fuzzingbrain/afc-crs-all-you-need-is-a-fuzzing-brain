"""Real, unchanged json-sanitizer regression; requires two pinned upstream checkouts.

FBV3_TEST_JVM_SOURCE=/path/to/v1.2.3 \
FBV3_TEST_JVM_FIXED_SOURCE=/path/to/merged-fix pytest -m docker tests/test_jvm_integration.py
No target is patched and no substitute library is generated.
"""
from __future__ import annotations

import json
import hashlib
import os
import shutil
import sqlite3
import signal
import subprocess
import sys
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
VULNERABLE = "3c41873bb623d04f103c4c689c4efd44fa1eb03f"
FIXED = "d9b27685daa23ec65a055a2fc58c5ed677ee155c"
IMAGE = os.environ.get("FBV3_TEST_JVM_IMAGE", JvmConfig().image)


@pytest.fixture(scope="module")
def sources():
    paths = [os.environ.get(key) for key in ("FBV3_TEST_JVM_SOURCE", "FBV3_TEST_JVM_FIXED_SOURCE")]
    if not all(paths):
        pytest.skip("set both pinned json-sanitizer checkout paths")
    assert docker.image_exists(IMAGE), IMAGE
    result = tuple(Path(p).resolve() for p in paths)
    for source, commit in zip(result, (VULNERABLE, FIXED)):
        info = git_metadata(source)
        assert info["source_commit"] == commit and not info["source_dirty"], info
    return result


def recipe():
    return {"build_sh": 'mkdir -p "$OUT/project" "$OUT/harness"\n'
                'javac -g -d "$OUT/project" "$SRC/src/main/java/com/google/json/JsonSanitizer.java"\n'
                'javac -g -cp "$OUT/project" -d "$OUT/harness" "$HARNESS/fuzz/JsonSanitizerFuzzer.java"',
        "target_class": "fuzz.JsonSanitizerFuzzer", "harness_path": "fuzz/JsonSanitizerFuzzer.java",
        "harness_code": "package fuzz;\nimport com.google.json.JsonSanitizer;\n"
            "import java.nio.charset.StandardCharsets;\npublic final class JsonSanitizerFuzzer {\n"
            " public static void fuzzerTestOneInput(byte[] data) {\n"
            "  JsonSanitizer.sanitize(new String(data, StandardCharsets.UTF_8));\n }\n}\n",
        "class_path": ["project", "harness"], "project_classes": ["project"],
        "instrumentation_includes": ["com.google.json.**"]}


def test_real_jvm_separate_jdk_and_initialized_application(sources, tmp_path):
    from fbv3.bundles import export_bundle, verify_bundle
    from fbv3.continuation import prepare
    builder = os.environ.get("FBV3_TEST_JVM_BUILD_IMAGE")
    if not builder:
        pytest.skip("set an installed Maven/JDK17 image for cross-JDK acceptance")
    assert docker.image_exists(builder)
    value = recipe()
    value["build_sh"] = ('java -version\njavac -version\n' + value["build_sh"].replace(
        '"$HARNESS/fuzz/JsonSanitizerFuzzer.java"', '"$HARNESS"/fuzz/*.java') +
        '\nmkdir -p "$OUT/config"\nprintf real-resource > "$OUT/config/value.txt"')
    value["harness_code"] = '''package fuzz;
import com.google.json.JsonSanitizer;
public final class JsonSanitizerFuzzer {
 public static void fuzzerInitialize(String[] args) throws Exception { InputAdapter.check(args); }
 public static void fuzzerTestOneInput(byte[] input) { JsonSanitizer.sanitize(InputAdapter.text(input)); }
}
'''
    value.update(harness_sources={"fuzz/InputAdapter.java": '''package fuzz;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
public final class InputAdapter {
 public static void check(String[] args) throws Exception {
  if (args.length != 2 || !args[0].equals("has space") || !args[1].equals("a:b")) throw new AssertionError("arguments");
  if (!System.getProperty("test.url").equals("http://localhost:8080")) throw new AssertionError("property");
  if (!System.getenv("APP_LITERAL").equals("$(printf unexpected)")) throw new AssertionError("environment");
  if (!Files.readString(Path.of("config/value.txt")).equals("real-resource")) throw new AssertionError("resource");
  if (!Files.readString(Path.of("ready")).equals("ready")) throw new AssertionError("initialization");
 }
 public static String text(byte[] input) { return new String(input, StandardCharsets.UTF_8); }
}
'''}, runtime_files=["config"], workdir_files=["config"],
        runtime_setup_sh="test -f config/value.txt\nprintf ready > ready",
        runtime_env={"APP_LITERAL": "$(printf unexpected)"}, jvm_args=["-Dtest.url=http://localhost:8080"],
        target_args=["has space", "a:b"], source_roots=["src/main/java"])
    build = tmp_path / "build.json"
    save(build, value)
    root = tmp_path / "initialized"
    task = Task.from_dict({"name": "json-sanitizer-app", "project": "json-sanitizer", "language": "jvm",
        "source_dir": str(sources[1]), "output": str(root), "resource_profile": "small",
        "stages": ["integrate", "directed"], "jvm": {"image": IMAGE, "build_image": builder, "initial_build": str(build)},
        "harness": {"review": False}, "directed": {"mode": "baseline", "duration_seconds": 1},
        "triage": {"enabled": False}})
    result = run(task, deadline=time.monotonic() + 300)
    assert result["status"] == "completed", result.get("end_reason")
    assert not result["crashes"]
    runtime = root / "lg/jvm/out/address"
    assert (runtime / "config/value.txt").read_text() == "real-resource"
    environment = json.loads((root / "results/runtime-environment.json").read_text())
    assert environment["toolchain"]["id"] != environment["runner"]["id"]
    assert "javac 17" in (root / "builds/1/build.log").read_text()
    assert json.loads((root / "results/jvm.json").read_text())["after"]["counters"]["METHOD"]["covered"] > 0
    continued = prepare(root, output=str(tmp_path / "continued"), duration=1, budget=5, no_triage=True)
    assert run(continued, deadline=time.monotonic() + 300)["status"] == "completed"
    assert verify_bundle(export_bundle(root, tmp_path / "initialized.tar.gz"))["ok"]


@pytest.mark.skipif(os.name != "posix", reason="requires an independently killable process group")
def test_real_jvm_killed_scan_recovers_measured_evidence(sources, tmp_path):
    from fbv3.bundles import export_bundle, verify_bundle
    from fbv3.jvm.evidence import coverage_xml, digest
    from fbv3.recovery import recover
    root = tmp_path / "interrupted"
    build = tmp_path / "build.json"
    packaged = recipe()
    packaged["build_sh"] += ('\njar --create --file "$OUT/project.jar" -C "$OUT/project" .\n'
                             'jar --create --file "$OUT/harness.jar" -C "$OUT/harness" .')
    packaged.update(class_path=["project.jar", "harness.jar"], project_classes=["project.jar"])
    save(build, packaged)
    seeds = tmp_path / "seeds"
    seeds.mkdir()
    (seeds / "nested.json").write_bytes(b"[" * 65 + b"0" + b"]" * 65)
    task = tmp_path / "task.json"
    save(task, {"name": "json-sanitizer", "project": "json-sanitizer", "language": "jvm",
        "source_dir": str(sources[0]), "output": str(root), "resource_profile": "small",
        "stages": ["integrate", "directed"], "jvm": {"image": IMAGE, "initial_build": str(build)},
        "harness": {"review": False}, "directed": {"mode": "baseline", "duration_seconds": 120,
            "corpus_dirs": [str(seeds)]}, "triage": {"enabled": False},
        "limits": {"wall_time_seconds": 180}})
    process = None
    with (tmp_path / "scan.log").open("wb") as log:
        try:
            process = subprocess.Popen(["timeout", "200", sys.executable, "-m", "fbv3", "run", str(task)],
                stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
            until = time.monotonic() + 100
            campaign = root / "shared/fuzz/jvm/1"
            while time.monotonic() < until and process.poll() is None:
                if ((root / "lg/jvm/campaign.json").is_file()
                        and (campaign / "coverage-before.xml").is_file()
                        and any((campaign / "crashes").glob("crash-*"))):
                    break
                time.sleep(.2)
            assert process.poll() is None, (tmp_path / "scan.log").read_text()[-4000:]
            assert (root / "lg/jvm/campaign.json").is_file()
            before = coverage_xml(campaign / "coverage-before.xml", root / "source")
            assert before["counters"]["METHOD"]["covered"] > 0
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=20)
            original = {p.name: digest(p) for p in (campaign / "crashes").glob("crash-*")}
            assert original
            result = recover(root)
            assert result["recovered"] and result["status"] == "incomplete"
            summary = json.loads((root / "result.json").read_text())
            group = next(g for g in summary["logic_groups"] if g["lg"] == "jvm")
            assert group["coverage_initial"]["functions_covered"] == before["counters"]["METHOD"]["covered"]
            assert group["corpus_inputs"] > 0 and group["status"] == "incomplete"
            retained = json.loads((root / "results/jvm/inputs.json").read_text())
            assert all(any(row["name"] == name and row["sha256"] == sha for row in retained)
                       for name, sha in original.items())
            assert digest(root / "results/jvm/coverage-before.xml") == before["xml_sha256"]
            assert not summary["reportable_bugs"]
            archive = export_bundle(root, tmp_path / "interrupted.tar.gz")
            assert verify_bundle(archive)["ok"]
            from fbv3.config import ConfigError
            from fbv3.jvm.recovery import accepted_campaign
            marker = root / "lg/jvm/campaign.json"
            saved_marker = json.loads(marker.read_text())
            save(marker, {**saved_marker, "runtime_sha256": "0" * 64})
            with pytest.raises(ConfigError, match="campaign identity changed"):
                accepted_campaign(root)
            save(marker, saved_marker)
            retired = tmp_path / "retired-build"
            (root / "builds/1").rename(retired)
            try:
                assert accepted_campaign(root)[0] == campaign
            finally:
                retired.rename(root / "builds/1")
            # Force the legacy campaign lookup, then repair the finished report.
            marker.unlink()
            assert (root / "builds/1/out/project").is_dir()
            assert not (root / "lg/jvm/out/address/project").exists()
            assert recover(root, refresh_reports=True)["report_repaired"]
            again = json.loads((root / "result.json").read_text())
            assert again["logic_groups"][0]["coverage_initial"] == group["coverage_initial"]
            assert again["raw_crashes"]["pending"] >= 1
            from fbv3.collect_crashes import collect
            collected = collect(root, budget=2, workers=2)
            assert collected["attempted"] >= 1 and collected["pending"] == 0 and collected["new_findings"] >= 1
            assert not collect(root, budget=1)["attempted"]
            final = json.loads((root / "result.json").read_text())
            assert final["status"] == "incomplete" and final["raw_crashes"]["pending"] == 0
            assert final["crashes"] and not final["reportable_bugs"]
            store = Store(root)
            try:
                assert not store.sessions()
            finally:
                store.close()
            assert verify_bundle(export_bundle(root, tmp_path / "collected.tar.gz"))["ok"]
        finally:
            if process is not None and process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=20)
            if (root / "fbv3.sqlite").is_file():
                store = Store(root)
                rows = store._rows("SELECT id FROM runs ORDER BY started_at DESC LIMIT 1")
                store.close()
                if rows:
                    docker.kill_run_containers(rows[0]["id"])


def test_real_jvm_crash_fixed_version_resume_and_archive(sources, tmp_path, monkeypatch):
    from fbv3.bundles import export_bundle, verify_bundle
    from fbv3.continuation import prepare
    from fbv3.replay import replay_report
    from fbv3.triage import prepare_reproducer_bundle, run_reproducer, write_reproducer_sources
    from fbv3.jvm.contracts import INVENTORY_SOURCE, inventory, validate_filters
    from fbv3.config import ConfigError
    validation = tmp_path / "validation"
    validation.mkdir()
    (validation / "Fbv3CatchInventory.java").write_text(INVENTORY_SOURCE)
    parsed = docker.run_container(["docker", "run", "--rm", "--network", "none", "--entrypoint", "java",
        *docker.resource_args(1024, 1), *docker.bind_mount(validation, "/validation", "ro"),
        *docker.bind_mount(sources[0], "/source", "ro"), IMAGE,
        "/validation/Fbv3CatchInventory.java", "/source/src/test/java/com/google/json/JsonSanitizerTest.java"], timeout=60)
    (tmp_path / "exception-inventory.log").write_bytes(parsed.stdout + parsed.stderr)
    assert parsed.returncode == 0
    historical = [row for row in inventory(parsed.stdout.decode()) if row["exception"] == "ArrayIndexOutOfBoundsException"]
    assert historical
    with pytest.raises(ConfigError, match="public API contract"):
        validate_filters({"expected_exceptions": [{"exception": "ArrayIndexOutOfBoundsException",
            "reason": "historical test expects it", "citations": ["json-sanitizer/src/test/java/com/google/json/JsonSanitizerTest.java:181-195"]}]},
            historical, sources[0], "json-sanitizer")
    build = tmp_path / "build.json"
    save(build, recipe())
    seeds = tmp_path / "seeds"
    seeds.mkdir()
    trigger = seeds / "nesting.json"
    trigger.write_bytes(b"[" * 65 + b"0" + b"]" * 65)
    (seeds / "ordinary.json").write_bytes(b'{"a":[1,2]}')
    def task(source, output):
        return Task.from_dict({"name": "json-sanitizer", "project": "json-sanitizer", "language": "jvm",
            "source_dir": str(source), "output": str(output), "resource_profile": "small",
            "stages": ["integrate", "directed"], "jvm": {"image": IMAGE, "initial_build": str(build)},
            "harness": {"review": False}, "directed": {"mode": "baseline", "duration_seconds": 1,
                "corpus_dirs": [str(seeds)]}, "triage": {"enabled": False, "replay_attempts": 2}})
    old, fixed = tmp_path / "old", tmp_path / "fixed"
    assert run(task(sources[0], old), deadline=time.monotonic() + 300)["status"] == "completed"
    assert run(task(sources[1], fixed), deadline=time.monotonic() + 300)["status"] == "completed"
    store = Store(old)
    try:
        crashes = store.crashes("jvm")
        assert len(store.coverage("jvm")) == 2
        assert all(sample["functions_covered"] > 0 for sample in store.coverage("jvm"))
    finally:
        store.close()
    assert len(crashes) == 1 and crashes[0]["crash_class"] == "java.lang.ArrayIndexOutOfBoundsException"
    inputs = json.loads((old / "results/jvm/inputs.json").read_text())
    assert inputs and all((old / "results/jvm" / item["path"]).is_file() for item in inputs)
    store = Store(fixed)
    try:
        assert not store.crashes()
    finally:
        store.close()
    for root in (old, fixed):
        measured = json.loads((root / "results/jvm.json").read_text())
        assert measured["before"]["counters"]["METHOD"]["covered"] > 0
        assert measured["after"]["counters"]["BRANCH"]["covered"] > 0
    continued = prepare(old, output=str(tmp_path / "continued"), duration=1, budget=5, no_triage=True)
    assert run(continued, deadline=time.monotonic() + 300)["status"] == "completed"
    assert json.loads((old / "lg/jvm/jvm-runtime.json").read_text()) == json.loads((tmp_path / "continued/lg/jvm/jvm-runtime.json").read_text())
    app = tmp_path / "production"
    write_reproducer_sources(app,
        'mkdir -p "$FBV3_OUTPUT/classes"\njavac -g -d "$FBV3_OUTPUT/classes" '
        '"$FBV3_SOURCE/src/main/java/com/google/json/JsonSanitizer.java" "$FBV3_BUNDLE/App.java"',
        'exec java -cp "$FBV3_OUTPUT/classes" App "$FBV3_INPUT"',
        {"App.java": "import java.nio.file.*;\nimport java.nio.charset.StandardCharsets;\n"
         "import com.google.json.JsonSanitizer;\npublic final class App {\n"
         " public static void main(String[] args) throws Exception {\n"
         "  JsonSanitizer.sanitize(Files.readString(Path.of(args[0]), StandardCharsets.UTF_8));\n }\n}\n"})
    assert prepare_reproducer_bundle(app, trigger)
    image = json.loads((old / "lg/jvm/jvm-runtime.json").read_text())["image"]
    old_result = run_reproducer(image=image, source=sources[0], artifact=trigger, bundle=app,
        out=tmp_path / "production-old", expected=crashes[0], timeout_s=60)
    fixed_result = run_reproducer(image=image, source=sources[1], artifact=trigger, bundle=app,
        out=tmp_path / "production-fixed", expected=crashes[0], timeout_s=60)
    assert old_result["matched"] and old_result["phase"] == "run"
    assert not fixed_result["matched"] and fixed_result["exit_code"] == 0
    # Exercise the actual MCP guidance tools against that same unchanged runtime.
    from fbv3.jvm.guidance import Ledger
    from fbv3.sandbox.workspace import Workspace
    from fbv3.tools import server
    runtime = json.loads((old / "lg/jvm/jvm-runtime.json").read_text())
    identity = hashlib.sha256(json.dumps(runtime, sort_keys=True).encode()).hexdigest()
    ws = Workspace(tmp_path / "guidance-run/shared", run_id="jvm-guidance-test").layout()
    ws.copy_source(sources[0], "json-sanitizer")
    shutil.copytree(old / "lg/jvm/harness", ws.path("harness"), dirs_exist_ok=True)
    campaign = ws.path("fuzz/jvm/1")
    for part in ("corpus", "crashes", "reproducers"):
        (campaign / part).mkdir(parents=True, exist_ok=True)
    ws.path("coverage/ordinary.json").write_bytes(b"{}")
    session = ws.path("sessions/control")
    (session / "out").mkdir(parents=True)
    ws.start(image, memory_mb=1024, cpus=1, pids=256)
    ctx = {"language": "jvm", "ws_root": str(ws.root), "container": ws.container,
        "run_id": ws.run_id, "role": "breaker", "session_id": "control", "session_dir": str(session),
        "seed_corpus": str(campaign / "corpus"), "jvm": {"project": "json-sanitizer", "recipe": runtime["recipe"],
            "image": image, "build_out": str(old / "lg/jvm/out/address"), "campaign": str(campaign),
            "source": str(sources[0]), "runtime_sha256": identity, "runtime_files": runtime["files"],
            "context_guidance": True, "memory_mb": 1024, "cpus": 1}}
    ledger = Ledger(ctx)
    ledger.initialize(runtime)
    from fbv3.jvm.call_graph import INVENTORY_SOURCE as CALL_INVENTORY, build_graph
    from fbv3.directed.conditions import ConditionQueue, reconcile
    graph_work = ws.path("jvm-call-graph")
    graph_work.mkdir()
    (graph_work / "Fbv3CallGraph.java").write_text(CALL_INVENTORY)
    baseline = json.loads((old / "results/jvm.json").read_text())["before"]
    (graph_work / "methods.txt").write_text("".join(row["name"] + "\n" for row in baseline["methods"]))
    parsed = docker.run_container(["docker", "run", "--rm", "--network", "none", "--entrypoint", "java",
        *docker.resource_args(1024, 1), *docker.bind_mount(graph_work, "/analysis", "ro"),
        *docker.bind_mount(old / "lg/jvm/out/address", "/out", "ro"), image,
        "-Xmx768m", "-cp", "/opt/jazzer/jacococli.jar", "/analysis/Fbv3CallGraph.java",
        "/analysis/methods.txt", "/out/project"], timeout=60)
    (graph_work / "inventory.tsv").write_bytes(parsed.stdout)
    (graph_work / "inventory.log").write_bytes(parsed.stderr)
    assert parsed.returncode == 0
    graph_path = graph_work / "graph.json"
    save(graph_path, build_graph(parsed.stdout.decode(), baseline, identity, "json-sanitizer"))
    ctx["jvm"].update(call_graph=str(graph_path), call_graph_sha256=hashlib.sha256(graph_path.read_bytes()).hexdigest())
    # An interrupted publication has no seed row. A real remeasurement must
    # retain the unfinished bytes and publish one complete, valid witness.
    ordinary_sha = hashlib.sha256(b"{}").hexdigest()
    unfinished = ledger.root / "evidence" / ordinary_sha
    unfinished.mkdir(parents=True)
    (unfinished / "execution.log").write_bytes(b"interrupted publication")
    (ledger.root / "inputs" / ordinary_sha).write_bytes(b"unfinished input")
    monkeypatch.setattr(server, "CTX", ctx)
    try:
        measured = server.read_seed_cov(input_path="/ws/coverage/ordinary.json")
        seed = measured["seeds"][0]["sha256"]
        assert seed == ordinary_sha and len(list((ledger.root / "orphans").iterdir())) == 2
        source_file = "json-sanitizer/src/main/java/com/google/json/JsonSanitizer.java"
        context = server.submit_context(target=source_file + ":124",
            condition="The instance sanitizer encounters more opening brackets than its configured nesting depth",
            description="Known upstream nesting-limit regression control", seed_sha256=seed, call_path=[],
            citations=[source_file + ":122-125", source_file + ":250-266"])
        queue = ConditionQueue(ledger.path, identity)
        root_task = server.queue_condition(context["context_id"],
            "com.google.json.JsonSanitizer.sanitize(Ljava/lang/String;I)Ljava/lang/String;", source_file)["condition_task_id"]
        def assigned():
            item = queue.claim()
            ctx.update(condition_task_id=item["id"], condition_lease_token=item["lease_token"])
            return item
        assert assigned()["id"] == root_task
        server.submit_condition_analysis(root_task, [{"kind": "callee", "description": "the public API invokes the instance parser",
            "condition": "bracketDepth reaches maximumNestingDepth before another opening bracket",
            "target": source_file + ":263", "callee": "com.google.json.JsonSanitizer.sanitize()V",
            "callee_file": source_file, "callsite": source_file + ":124", "citations": [source_file + ":122-125", source_file + ":250-266"]}])
        child_task = assigned()
        server.submit_condition_analysis(child_task["id"], [{"kind": "leaf", "description": "opening brackets increment the depth",
            "condition": "65 opening brackets exceed the default limit", "target": source_file + ":263",
            "citations": [source_file + ":250-266"]}])
        leaf_task = assigned()
        mutation = server.submit_mutator(leaf_task["context_id"],
            "def mutate(seed):\n    return b'[' * 65 + b'0' + b']' * 65\n",
            [{"function": "fuzz.JsonSanitizerFuzzer.fuzzerTestOneInput", "variable": "data",
              "source": "UTF-8 text supplied to the public sanitizer API", "citation": "/ws/harness/fuzz/JsonSanitizerFuzzer.java:6"},
             {"function": "com.google.json.JsonSanitizer.sanitize", "variable": "bracketDepth",
              "source": "opening bracket bytes increment the nesting depth", "citation": "/src/json-sanitizer/src/main/java/com/google/json/JsonSanitizer.java:250-266"}])
        assert mutation["ok"] and mutation["trial"]["fault"]["class"] == crashes[0]["crash_class"]
        server.submit_condition_mutator(leaf_task["id"], mutation["mutator_id"])
        assert reconcile(ledger, jvm=True) == 1
        with queue.connect() as db:
            observed = json.loads(db.execute("SELECT body FROM condition_observations").fetchone()[0])
        assert observed["kind"] == "jacoco_line" and observed["condition_status"] == "unproven"
        # The exception exits the invoked method before JaCoCo's next probe;
        # that lost caller line must not become a claimed condition success.
        assert observed["before"] and not observed["after"] and not observed["transition"]
        assert ledger.summary()["trials"] == 1
        # Copy an actual untaken bytecode edge from the unchanged upstream
        # parser, then require the recursive queue to measure its transition.
        parent_coverage = ledger.get("seeds", seed)["coverage"]
        child_coverage = ledger.get("seeds", mutation["trial"]["output_sha256"])["coverage"]
        changed = set(child_coverage["bytecode_branches"]["covered_ids"]) - set(parent_coverage["bytecode_branches"]["covered_ids"])
        edge = next(row for row in ledger.branch_inventory(parent_coverage)
                    if row["id"] in changed and 250 <= row["line"] <= 266 and row["function"].endswith(".sanitize()V"))
        exact_location = source_file + ":" + str(edge["line"])
        exact_goal = {"kind": "jvm_bytecode", "edge_id": edge["id"]}
        exposed = server.read_seed_cov(target=exact_location, input_path="/ws/coverage/ordinary.json")["seeds"][0]
        assert any(row["id"] == edge["id"] and not row["covered"] for row in exposed["target_branches"]["records"])
        exact_context = server.submit_context(target=exact_location,
            condition="The nested array traverses the measured outgoing parser edge", description="Measured nesting path control",
            seed_sha256=seed, call_path=[], citations=[source_file + ":250-266"], branch_goal=exact_goal)["context_id"]
        original_mutator = ledger.get("mutators", mutation["mutator_id"])
        direct_mutation = server.submit_mutator(exact_context, original_mutator["code"], original_mutator["dataflow_trace"])
        assert direct_mutation["ok"] and direct_mutation["trial"]["target_branch"] == {
            "goal": exact_goal, "parent_taken": False, "child_taken": True,
            "transition": True, "condition_status": "unproven"}
        exact_root = server.queue_condition(exact_context, edge["function"], source_file)["condition_task_id"]
        assert assigned()["id"] == exact_root
        server.submit_condition_analysis(exact_root, [{"kind": "leaf", "description": "nested opening brackets reach the parser edge",
            "condition": "65 opening brackets drive the nesting path", "target": exact_location,
            "citations": [source_file + ":250-266"]}])
        exact_leaf = assigned()
        exact_mutation = server.submit_mutator(exact_leaf["context_id"], original_mutator["code"], original_mutator["dataflow_trace"])
        assert exact_mutation["ok"]
        server.submit_condition_mutator(exact_leaf["id"], exact_mutation["mutator_id"])
        assert reconcile(ledger, jvm=True) == 1
        with queue.connect() as db:
            edge_observed = json.loads(db.execute("SELECT body FROM condition_observations WHERE task=?", (exact_leaf["id"],)).fetchone()[0])
        assert edge_observed["kind"] == "jvm_bytecode" and edge_observed["goal"] == exact_goal
        assert edge_observed["before"] is False and edge_observed["after"] is True and edge_observed["transition"] is True
        assert edge_observed["condition_status"] == "unproven"
        # The runtime worker keeps measuring real corpus additions and applies
        # the accepted script to new measured parents in later scheduling ticks.
        from fbv3.config import DirectedConfig
        from fbv3.jvm.worker import RuntimeGuidance
        from threading import Event
        (campaign / "corpus/ordinary-next").write_bytes(b'{"a":[]}')
        cfg = DirectedConfig(context_seed_batch=1, context_mutator_batch=1)
        worker = RuntimeGuidance(ledger, ws, cfg, time.monotonic() + 120, Event())
        worker.tick()
        worker.tick()
        worker_summary = worker.finish()
        trial_count = worker_summary["trials"]
        assert trial_count >= 3 and worker_summary["attempts"] == trial_count
        assert worker_summary["engine_scheduling"] == "jazzer_corpus"
        assert all(t["status"] == "measured" for t in ledger.records("trials"))
    finally:
        ws.stop()
    restored_ctx = {**ctx, "ws_root": str(tmp_path / "guidance-restored/shared")}
    original_ledger_hash = hashlib.sha256(ledger.path.read_bytes()).hexdigest()
    restored = Ledger(restored_ctx)
    restored.initialize(runtime, tmp_path / "guidance-run")
    assert restored.get("seeds", seed)["sha256"] == seed
    assert restored.summary()["trials"] == trial_count
    restored_queue = ConditionQueue(restored.path, identity)
    assert restored_queue.get(root_task)["state"] == "complete"
    assert restored_queue.get(leaf_task["id"])["resolution"]["mutator_id"] == mutation["mutator_id"]
    assert restored.branch_observation(seed, edge, exact_goal)["taken"] is False
    portable = tmp_path / "portable-guidance"
    shutil.copytree(ledger.root, portable / "results/context/jvm")
    with sqlite3.connect(portable / "results/context/jvm/evidence.sqlite3") as db:
        db.execute("INSERT INTO features VALUES (?)", ('["fabricated"]',))
    delivered = Ledger({**ctx, "ws_root": str(tmp_path / "guidance-delivered/shared")})
    delivered.initialize(runtime, portable)
    assert delivered.get("seeds", seed)["sha256"] == seed
    assert delivered.summary()["trials"] == trial_count
    assert delivered.summary()["features"] == ledger.summary()["features"]
    tampered = tmp_path / "tampered-guidance"
    shutil.copytree(ledger.root, tampered / "results/context/jvm")
    witness_path = tampered / "results/context/jvm/evidence" / seed / "witness.json"
    witness = json.loads(witness_path.read_text())
    witness["coverage"]["counters"]["METHOD"]["covered"] += 1
    save(witness_path, witness)
    with sqlite3.connect(tampered / "results/context/jvm/evidence.sqlite3") as db:
        body = json.loads(db.execute("SELECT body FROM seeds WHERE hash=?", (seed,)).fetchone()[0])
        body["coverage"] = witness["coverage"]
        db.execute("UPDATE seeds SET body=? WHERE hash=?", (json.dumps(body), seed))
    rejected = Ledger({**ctx, "ws_root": str(tmp_path / "guidance-rejected/shared")})
    with pytest.raises(ValueError, match="witness changed"):
        rejected.initialize(runtime, tampered)
    assert not rejected.root.exists()
    assert hashlib.sha256(ledger.path.read_bytes()).hexdigest() == original_ledger_hash
    archive = tmp_path / "old.tar.gz"
    export_bundle(old, archive)
    verify_bundle(archive)
    replay = replay_report(archive, harness=True, output=tmp_path / "archive-replay", timeout_s=60)
    assert replay["matched"]
