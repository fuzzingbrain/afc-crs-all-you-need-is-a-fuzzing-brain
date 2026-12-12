import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
from pathlib import Path

import pytest

from fbv3.config import Task
from fbv3.jvm import harness_feedback, recovery, replay
from fbv3.jvm.evidence import digest, save
from fbv3.provenance import source_fingerprint
from fbv3.store import Store


@pytest.fixture
def previous_review(tmp_path, monkeypatch):
    parent, workspace = tmp_path / "parent", tmp_path / "next/shared"
    source, campaign = parent / "source", parent / "shared/fuzz/jvm/1"
    source.mkdir(parents=True)
    (source / "Parser.java").write_text("class Parser {\n void parse() {}\n}\n")
    harness = parent / "lg/jvm/harness/Target.java"
    harness.parent.mkdir(parents=True)
    harness.write_text("class Target {}\n")
    (campaign / "crashes").mkdir(parents=True)
    artifact = campaign / "crashes/crash-original"
    artifact.write_bytes(b"actual retained input")
    task = Task(name="old", project="library", language="jvm")
    recipe = {"target_class": "fuzz.Target"}
    source_sha = source_fingerprint(source)
    runtime = {"recipe": recipe, "source_sha256": source_sha}
    identity = hashlib.sha256(json.dumps(runtime, sort_keys=True).encode()).hexdigest()
    store = Store(parent)
    run_id = store.start_run(task.name, task.to_dict())
    def execute(args, name, timeout):
        raw = b"== Java Exception: library.ParseException\n\tat library.Parser.parse(Parser.java:2)\n"
        (campaign / name).write_bytes(raw)
        return subprocess.CompletedProcess(args, 77, raw, b"")
    observed = replay.replay(parent, campaign, recipe, store, execute, attempts=3, timeout_s=30)["records"][0]
    identifier = "jvm-" + observed["fault"]["signature_short"]
    audit = {"principles": {"P1": {"verdict": "fail", "evidence": "The documented parse rejection escaped the harness.",
        "citations": ["/src/Parser.java:2", "/ws/harness/Target.java:1", "/src/missing.java:1"]}}}
    record = {"id": identifier, "status": "harness_issue", "triage_state": "finished", "path_audit": audit,
              "input_sha256": digest(artifact), "signatures": [observed["fault"]["signature"]], "reason": "P1"}
    directory = parent / "results/findings" / identifier
    save(directory / "triage.json", record)
    save(directory / "path_audit.json", audit)
    (directory / "crash_input.bin").write_bytes(artifact.read_bytes())
    store.set_triage(identifier, "jvm", "harness_issue", record)
    store.end_run("completed", "")
    store.close()
    monkeypatch.setattr(recovery, "accepted_campaign", lambda root: (campaign, runtime, identity))
    return parent, run_id, source_sha, workspace, directory


def test_same_source_harness_feedback_has_independent_replay_and_checked_citations(previous_review):
    parent, run_id, source_sha, workspace, directory = previous_review
    value = harness_feedback.previous(parent, run_id, source_sha, workspace)
    assert len(value["issues"]) == 1
    issue = value["issues"][0]
    assert issue["failed_principles"]["P1"]["citations"] == ["/src/library/Parser.java:2", issue["prior_harness_root"] + "/Target.java:1"]
    assert (workspace / issue["prior_harness_root"].removeprefix("/ws/") / "Target.java").read_bytes() == (parent / "lg/jvm/harness/Target.java").read_bytes()
    assert digest(workspace / issue["input_path"].removeprefix("/ws/")) == issue["input_sha256"]
    assert issue["triage_sha256"] == digest(directory / "triage.json")
    assert harness_feedback.previous(parent, "different", source_sha, workspace)["issues"] == []
    assert harness_feedback.previous(parent, run_id, "changed", workspace)["issues"] == []


@pytest.mark.parametrize("changed", ["input", "audit", "triage", "replay"])
def test_changed_harness_feedback_is_not_reused(previous_review, changed):
    parent, run_id, source_sha, workspace, directory = previous_review
    path = {"input": directory / "crash_input.bin", "audit": directory / "path_audit.json",
            "triage": directory / "triage.json", "replay": next((parent / "shared/fuzz/jvm/1").glob("replay-*.log"))}[changed]
    path.write_bytes(b"changed")
    assert harness_feedback.previous(parent, run_id, source_sha, workspace)["issues"] == []


def test_repaired_run_retains_checked_ancestor_regressions_and_stops_cycles(previous_review):
    parent, run_id, source_sha, workspace, directory = previous_review
    child = parent.parent / "repaired"
    task = Task(name="repaired", project="library", language="jvm",
                parent_run_id=run_id, parent_run_dir=str(parent))
    store = Store(child)
    child_id = store.start_run(task.name, task.to_dict())
    store.end_run("completed", "")
    store.close()
    # Even a malformed cyclic history is bounded; the actual ancestor audit
    # still has to pass its original input, source and replay checks.
    with sqlite3.connect(parent / "fbv3.sqlite") as db:
        old = json.loads(db.execute("SELECT task FROM runs WHERE id=?", (run_id,)).fetchone()[0])
        old.update(parent_run_id=child_id, parent_run_dir=str(child))
        db.execute("UPDATE runs SET task=? WHERE id=?", (json.dumps(old), run_id))
    value = harness_feedback.previous(child, child_id, source_sha, workspace)
    assert value["origin_run_id"] == child_id and len(value["issues"]) == 1
    assert value["issues"][0]["origin_run_id"] == run_id
    (directory / "path_audit.json").write_bytes(b"changed")
    assert not harness_feedback.previous(child, child_id, source_sha, workspace)["issues"]


def test_interrupted_rebuild_keeps_ancestor_feedback_only_for_intact_source(previous_review, monkeypatch):
    parent, run_id, source_sha, workspace, _ = previous_review
    child = parent.parent / "interrupted"
    shutil.copytree(parent / "source", child / "source")
    task = Task(name="interrupted", project="library", language="jvm",
                parent_run_id=run_id, parent_run_dir=str(parent))
    store = Store(child)
    child_id = store.start_run(task.name, task.to_dict())
    store.end_run("incomplete", "build interrupted")
    store.close()
    accepted = recovery.accepted_campaign
    monkeypatch.setattr(recovery, "accepted_campaign", lambda root: None if root == child else accepted(root))
    assert harness_feedback.previous(child, child_id, source_sha, workspace)["issues"][0]["origin_run_id"] == run_id
    (child / "source/Parser.java").write_text("changed source")
    assert not harness_feedback.previous(child, child_id, source_sha, workspace)["issues"]


def test_long_history_keeps_original_audit_and_honors_explicit_limit(previous_review, monkeypatch):
    origin, run_id, source_sha, workspace, directory = previous_review
    accepted = recovery.accepted_campaign
    monkeypatch.setattr(recovery, "accepted_campaign", lambda root: accepted(root) if root == origin else None)
    parent, parent_id = origin, run_id
    for index in range(9):
        child = origin.parent / ("continuation-" + str(index))
        shutil.copytree(origin / "source", child / "source")
        task = Task(name="continued", project="library", language="jvm",
                    parent_run_id=parent_id, parent_run_dir=str(parent))
        store = Store(child)
        parent_id = store.start_run(task.name, task.to_dict())
        store.end_run("completed", "")
        store.close()
        parent = child
    assert not harness_feedback.previous(parent, parent_id, source_sha, workspace, history_limit=8)["issues"]
    issue, = harness_feedback.previous(parent, parent_id, source_sha, workspace)["issues"]
    assert issue["origin_run_id"] == run_id
    (directory / "path_audit.json").write_bytes(b"changed")
    assert not harness_feedback.previous(parent, parent_id, source_sha, workspace)["issues"]


@pytest.mark.docker
def test_real_netty_harness_audit_is_available_to_a_same_source_rebuild(tmp_path):
    selected = os.environ.get("FBV3_TEST_JVM_HARNESS_FEEDBACK_RUN")
    if not selected:
        pytest.skip("set a completed Netty run with the independently audited harness issue")
    from fbv3.jvm.continuation import prepare
    previous = Path(selected).resolve()
    with sqlite3.connect((previous / "fbv3.sqlite").as_uri() + "?mode=ro", uri=True) as db:
        db.row_factory = sqlite3.Row
        row = dict(db.execute("SELECT * FROM runs ORDER BY started_at DESC LIMIT 1").fetchone())
    task = prepare(previous, row, restart=True, output=str(tmp_path / "rebuild"))
    assert task.parent_run_dir == str(previous) and not task.jvm.initial_runtime
    workspace = tmp_path / "shared"
    value = harness_feedback.previous(previous, row["id"], source_fingerprint(previous / "source"), workspace)
    assert len(value["issues"]) == 1
    issue = value["issues"][0]
    assert issue["fault"]["class"] == "io.netty.handler.codec.PrematureChannelClosureException"
    assert "P1" in issue["failed_principles"]
    assert digest(workspace / issue["input_path"].removeprefix("/ws/")) == issue["input_sha256"]
    save(tmp_path / "control.json", {"source": json.loads((previous / "results/source.json").read_text()),
                                    "feedback": value})


@pytest.mark.docker
def test_real_long_netty_history_keeps_its_original_checked_audit(tmp_path):
    selected = os.environ.get("FBV3_TEST_JVM_LONG_HISTORY_RUN")
    if not selected:
        pytest.skip("set a genuine Netty continuation whose audited ancestor is beyond eight runs")
    previous = Path(selected).resolve()
    with sqlite3.connect((previous / "fbv3.sqlite").as_uri() + "?mode=ro", uri=True) as db:
        run_id, status = db.execute("SELECT id,status FROM runs ORDER BY started_at DESC LIMIT 1").fetchone()
    assert status == "completed"
    source_sha = source_fingerprint(previous / "source")
    before = harness_feedback.previous(previous, run_id, source_sha, tmp_path / "before", history_limit=8)
    after = harness_feedback.previous(previous, run_id, source_sha, tmp_path / "after")
    assert before["issues"] == []
    issue, = after["issues"]
    assert issue["origin_run_id"] == "4d7ea3c07fc345418677463894c3cd11"
    assert issue["fault"]["class"] == "io.netty.handler.codec.PrematureChannelClosureException"
    assert digest(tmp_path / "after" / issue["input_path"].removeprefix("/ws/")) == issue["input_sha256"]
    save(tmp_path / "control.json", {"source": json.loads((previous / "results/source.json").read_text()),
        "run": str(previous), "run_id": run_id, "before_limit": 8, "after_limit": 32,
        "before": before, "after": after})
