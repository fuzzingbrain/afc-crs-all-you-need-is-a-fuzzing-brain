import hashlib
import json
import os
import shutil
import sqlite3
from pathlib import Path

import pytest

from fbv3.jvm.evidence import digest, save
from fbv3.jvm.recovery import recover_hypotheses
from fbv3.runtime.session import SessionResult
from fbv3.store import Store


@pytest.fixture
def interrupted(tmp_path):
    store = Store(tmp_path)
    store.start_run("interrupted", {"project": "p", "language": "jvm"})
    save(tmp_path / "task.json", {"project": "p", "language": "jvm"})
    (tmp_path / "source").mkdir()
    (tmp_path / "source/Parser.java").write_text("class Parser { void read() {} }\n")
    runtime = {"recipe": {}}
    identity = hashlib.sha256(json.dumps(runtime, sort_keys=True).encode()).hexdigest()
    function = {"name": "p.Parser.read()V", "file": "p/Parser.java", "line": 1}
    directory = tmp_path / "shared/sessions/finder-original"
    save(directory / "ctx.json", {"run_id": store.run_id, "session_id": "finder-session", "role": "finder",
        "language": "jvm", "jvm": {"runtime_sha256": identity}, "function": function})
    row = {"local_id": "a" * 12, "function_name": function["name"], "function_file": function["file"],
        "description": "an unverified source-based lead", "finder_score": .75,
        "important_controlflow": "", "sink_code": "", "sink_line": 1}
    path = directory / "out/vhs.jsonl"
    path.parent.mkdir()
    path.write_text(json.dumps(row) + "\n")
    store.record_session(SessionResult("finder-session", "finder", "local", "timeout",
        session_dir=str(directory)), "jvm", function["name"])
    state = {"status": "running", "runtime_sha256": identity, "assessments": [], "hypotheses": []}
    try:
        yield store, runtime, identity, state, directory, row
    finally:
        store.close()


def test_recovery_retains_uncollected_hypotheses_without_reopening_verified_work(tmp_path, interrupted):
    store, runtime, identity, state, directory, row = interrupted
    value = recover_hypotheses(tmp_path, store, runtime, identity, state)
    assert value["status"] == "incomplete" and len(value["hypotheses"]) == 1
    vid = value["hypotheses"][0]
    assert store.get_vh(vid)["status"] == "pending_verify"
    assert value["recovered_hypotheses"][0]["created"]
    store.move_vh(vid, "rejected", reason="independent review")
    assert recover_hypotheses(tmp_path, store, runtime, identity, value) == value
    assert len(store.vhs()) == 1 and store.get_vh(vid)["status"] == "rejected"
    path = directory / "out/vhs.jsonl"
    path.write_text(json.dumps({**row, "description": "altered after recovery"}) + "\n")
    altered = recover_hypotheses(tmp_path, store, runtime, identity, value)
    assert len(store.vhs()) == 1
    assert "submission changed" in altered["hypothesis_recovery_errors"][0]["reason"]


def test_a_truncated_final_submission_does_not_hide_complete_earlier_leads(tmp_path, interrupted):
    store, runtime, identity, state, directory, _ = interrupted
    with (directory / "out/vhs.jsonl").open("a") as stream:
        stream.write('{"local_id":"unfinished')
    value = recover_hypotheses(tmp_path, store, runtime, identity, state)
    assert len(store.vhs()) == len(value["hypotheses"]) == 1
    assert "final JSONL submission was interrupted" in value["hypothesis_recovery_errors"][0]["reason"]
    assert recover_hypotheses(tmp_path, store, runtime, identity, value) == value


@pytest.mark.parametrize("change", ["runtime", "run", "method", "source", "local_id", "score", "symlink"])
def test_changed_or_unbound_finder_output_is_not_imported(tmp_path, interrupted, change):
    store, runtime, identity, state, directory, row = interrupted
    context = json.loads((directory / "ctx.json").read_text())
    if change == "runtime": context["jvm"]["runtime_sha256"] = "0" * 64
    if change == "run": context["run_id"] = "other"
    if change == "method": context["function"]["name"] = "p.Parser.other()V"
    if change == "source": context["function"]["file"] = "p/../elsewhere.java"
    save(directory / "ctx.json", context)
    if change == "local_id": row["local_id"] = "not-an-id"
    if change == "score": row["finder_score"] = float("nan")
    path = directory / "out/vhs.jsonl"
    path.write_text(json.dumps(row) + "\n")
    if change == "symlink":
        moved = tmp_path / "elsewhere.jsonl"
        path.rename(moved)
        path.symlink_to(moved)
    value = recover_hypotheses(tmp_path, store, runtime, identity, state)
    assert not store.vhs() and not value["hypotheses"]
    assert len(value["hypothesis_recovery_errors"]) == 1


@pytest.mark.docker
def test_real_commons_compress_submission_is_idempotent_and_survives_an_uncommitted_checkpoint(tmp_path):
    selected = os.environ.get("FBV3_TEST_JVM_HYPOTHESIS_RECOVERY_RUN")
    if not selected:
        pytest.skip("set the retained Commons Compress continuation")
    root = Path(selected).resolve()
    from fbv3.jvm.recovery import accepted_campaign
    _, runtime, identity = accepted_campaign(root)
    directory = root / "shared/sessions/finder-e2b252280600"
    context = json.loads((directory / "ctx.json").read_text())
    row = json.loads((directory / "out/vhs.jsonl").read_text())
    assert row["local_id"] == "09e433c8a603"
    project = json.loads((root / "task.json").read_text())["project"]
    relative = context["function"]["file"].removeprefix(project + "/")
    copied_source = tmp_path / "source" / relative
    copied_source.parent.mkdir(parents=True)
    shutil.copyfile(root / "source" / relative, copied_source)
    shutil.copyfile(root / "task.json", tmp_path / "task.json")
    shutil.copytree(directory, tmp_path / "shared/sessions" / directory.name)
    with sqlite3.connect((root / "fbv3.sqlite").as_uri() + "?mode=ro", uri=True) as original:
        with sqlite3.connect(tmp_path / "fbv3.sqlite") as copied:
            original.backup(copied)
    state = json.loads((root / "results/jvm-analysis.json").read_text())
    store = Store(tmp_path)
    store.run_id = context["run_id"]
    try:
        old_count = len(store.vhs())
        first = recover_hypotheses(tmp_path, store, runtime, identity, state)
        binding = next(item for item in first["recovered_hypotheses"] if item["local_id"] == row["local_id"])
        assert not binding["created"] and len(store.vhs()) == old_count
        original_vh = store.get_vh(binding["vh_id"])
        # Reproduce the power-loss boundary only in this private SQLite copy.
        store._x("DELETE FROM vh_events WHERE vh_id=?", (binding["vh_id"],))
        store._x("DELETE FROM vhs WHERE id=?", (binding["vh_id"],))
        for item in store._rows("SELECT key,value FROM run_metadata WHERE key LIKE 'vh_submission:%'"):
            if json.loads(item["value"])["vh_id"] == binding["vh_id"]:
                store._x("DELETE FROM run_metadata WHERE key=?", (item["key"],))
        checkpoint = {**state, "hypotheses": [vid for vid in state["hypotheses"] if vid != binding["vh_id"]]}
        recovered = recover_hypotheses(tmp_path, store, runtime, identity, checkpoint)
        new = next(item for item in recovered["recovered_hypotheses"] if item["local_id"] == row["local_id"])
        assert new["created"] and store.get_vh(new["vh_id"])["status"] == "pending_verify"
        assert store.get_vh(new["vh_id"])["description"] == original_vh["description"]
        assert len(store.vhs()) == old_count
        assert recover_hypotheses(tmp_path, store, runtime, identity, recovered) == recovered
        save(tmp_path / "control.json", {"runtime_sha256": identity,
            "source_file": relative, "source_file_sha256": digest(copied_source),
            "original_vh_id": original_vh["id"], "original_status": original_vh["status"],
            "recovered": new, "recovered_status": "pending_verify", "idempotent": True,
            "scope": "Replay of an original accepted Commons Compress lead; checkpoint deletion occurs only in a private database copy."})
    finally:
        store.close()
