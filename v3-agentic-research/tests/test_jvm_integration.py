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
import time
from pathlib import Path

import pytest

from fbv3.config import Task
from fbv3.jvm.evidence import save
from fbv3.jvm.runner import run
from fbv3.sandbox import docker
from fbv3.source import git_metadata
from fbv3.store import Store

pytestmark = pytest.mark.docker
VULNERABLE = "3c41873bb623d04f103c4c689c4efd44fa1eb03f"
FIXED = "d9b27685daa23ec65a055a2fc58c5ed677ee155c"
IMAGE = os.environ.get("FBV3_TEST_JVM_IMAGE", "fbv3-jazzer:0.30.0")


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
        context = server.submit_context(target="/src/json-sanitizer/src/main/java/com/google/json/JsonSanitizer.java:263",
            condition="More than 64 opening brackets reach the default-depth array boundary",
            description="Known upstream nesting-limit regression control", seed_sha256=seed, call_path=[],
            citations=["/src/json-sanitizer/src/main/java/com/google/json/JsonSanitizer.java:250-266"])
        mutation = server.submit_mutator(context["context_id"],
            "def mutate(seed):\n    return b'[' * 65 + b'0' + b']' * 65\n",
            [{"function": "fuzz.JsonSanitizerFuzzer.fuzzerTestOneInput", "variable": "data",
              "source": "UTF-8 text supplied to the public sanitizer API", "citation": "/ws/harness/fuzz/JsonSanitizerFuzzer.java:6"},
             {"function": "com.google.json.JsonSanitizer.sanitize", "variable": "bracketDepth",
              "source": "opening bracket bytes increment the nesting depth", "citation": "/src/json-sanitizer/src/main/java/com/google/json/JsonSanitizer.java:250-266"}])
        assert mutation["ok"] and mutation["trial"]["fault"]["class"] == crashes[0]["crash_class"]
        assert ledger.summary()["trials"] == 1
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
