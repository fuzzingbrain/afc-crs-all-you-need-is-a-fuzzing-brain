import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from fbv3.config import Task
from fbv3.jvm.evidence import digest, fault_format, save
from fbv3.jvm.replay import artifacts, complete, records, replay
from fbv3.jvm.replay_continuation import restore
from fbv3.store import Store


def setup(tmp_path, monkeypatch):
    parent, root = tmp_path / "parent", tmp_path / "new"
    old, campaign = parent / "shared/fuzz/jvm/1", root / "shared/fuzz/jvm/1"
    for directory in (old, campaign):
        (directory / "crashes").mkdir(parents=True)
    task = Task(name="replay", project="library", language="jvm")
    recipe = {"target_class": "fuzz.Target"}
    runtime = {"image": "sha256:example", "recipe": recipe, "files": {"launcher": "hash"}}
    identity = hashlib.sha256(json.dumps(runtime, sort_keys=True).encode()).hexdigest()
    store = Store(parent)
    run_id = store.start_run(task.name, task.to_dict())
    for name in ("positive", "negative"):
        (old / "crashes" / ("crash-" + name)).write_bytes(name.encode())
    def execute(args, name, timeout):
        positive = args[-1].endswith("positive")
        output = (b"== Java Exception: java.lang.NumberFormatException: observed\n"
                  b"\tat library.Parser.parse(Parser.java:20)\n" if positive else b"ordinary exit\n")
        (old / name).write_bytes(output)
        return subprocess.CompletedProcess(args, 77 if positive else 0, output, b"")
    replay(parent, old, recipe, store, execute, attempts=3, timeout_s=60)
    store._x("UPDATE runs SET status='completed' WHERE id=?", (run_id,))
    store.close()
    for sha, path in artifacts(old).items():
        shutil.copyfile(path, campaign / "crashes" / ("crash-" + sha))
    task.parent_run_dir, task.parent_run_id = str(parent), run_id
    from fbv3.jvm import recovery
    monkeypatch.setattr(recovery, "accepted_campaign", lambda path: (old, runtime, identity))
    return parent, root, old, campaign, task, runtime


def test_reuse_positive_replay_redecodes_and_registers_in_fresh_store(tmp_path, monkeypatch):
    parent, root, old, campaign, task, runtime = setup(tmp_path, monkeypatch)
    positive = next(item for item in records(old) if item["stable_replay"])
    assert restore(root, campaign, task, runtime) == [positive["input_sha256"]]
    retained = records(campaign)[0]
    assert complete(retained, campaign, 3, "fuzz.Target")
    assert retained["continued_replay"]["run_id"] == task.parent_run_id
    assert retained["reportable"] is False
    store, calls = Store(root), []
    store.start_run("continued", task.to_dict())
    def execute(args, name, timeout):
        calls.append(args[-1])
        output = b"ordinary exit\n"
        (campaign / name).write_bytes(output)
        return subprocess.CompletedProcess(args, 0, output, b"")
    try:
        result = replay(root, campaign, runtime["recipe"], store, execute,
                        attempts=3, timeout_s=60, retry_all=False)
        assert result["pending"] == 0 and result["replayed"] == 1 and len(calls) == 3
        assert all(not path.endswith(positive["input_sha256"]) for path in calls)
        assert len(store.crashes("jvm")) == 1
        assert restore(root, campaign, task, runtime) == []
    finally:
        store.close()


@pytest.mark.parametrize("change", ["runtime", "settings", "run_id", "running", "log", "input", "symlink", "fault"])
def test_reuse_rejects_changed_evidence(tmp_path, monkeypatch, change):
    parent, root, old, campaign, task, runtime = setup(tmp_path, monkeypatch)
    item = next(row for row in records(old) if row["stable_replay"])
    if change == "runtime":
        runtime = {**runtime, "image": "changed"}
    elif change == "settings":
        task.directed.rss_limit_mb += 1
    elif change == "run_id":
        task.parent_run_id = "wrong"
    elif change == "running":
        import sqlite3
        with sqlite3.connect(parent / "fbv3.sqlite") as db:
            db.execute("UPDATE runs SET status='running'")
    elif change == "log":
        (old / item["replays"][0]["path"]).write_bytes(b"changed")
    elif change == "input":
        artifacts(campaign)[item["input_sha256"]].write_bytes(b"changed")
    elif change == "symlink":
        path = old / item["replays"][0]["path"]
        target = old / "saved.log"
        path.rename(target)
        path.symlink_to(target)
    else:
        rows = records(old)
        next(row for row in rows if row["stable_replay"])["fault"]["class"] = "invented"
        save(old / "findings.json", rows)
    assert restore(root, campaign, task, runtime) == []
    assert not (campaign / "findings.json").exists()


def test_real_saved_positive_replays_continue_without_new_executions(tmp_path):
    selected = os.environ.get("FBV3_TEST_JVM_REPLAY_CONTINUATION_RUN")
    if not selected:
        pytest.skip("set a retained completed JVM run with stable findings")
    from fbv3.jvm.recovery import accepted_campaign
    import sqlite3
    parent = Path(selected).resolve()
    old, runtime, identity = accepted_campaign(parent)
    with sqlite3.connect((parent / "fbv3.sqlite").as_uri() + "?mode=ro", uri=True) as db:
        row = db.execute("SELECT id,status,task FROM runs ORDER BY started_at DESC LIMIT 1").fetchone()
    assert row[1] != "running"
    task = Task.from_dict(json.loads(row[2]))
    task.parent_run_dir, task.parent_run_id = str(parent), row[0]
    campaign = tmp_path / "shared/fuzz/jvm/1"
    (campaign / "crashes").mkdir(parents=True)
    expected = {item["input_sha256"] for item in records(old) if item.get("stable_replay")
                and complete(item, old, task.triage.replay_attempts, runtime["recipe"]["target_class"],
                             fault_format(runtime["recipe"]))}
    assert expected
    inputs = artifacts(old)
    for sha in expected:
        shutil.copyfile(inputs[sha], campaign / "crashes" / ("crash-" + sha))
    save(tmp_path / "lg/jvm/jvm-runtime.json", runtime)
    assert set(restore(tmp_path, campaign, task, runtime)) == expected
    store = Store(tmp_path)
    store.start_run("real-replay-continuation", task.to_dict())
    def execute(*args):
        pytest.fail("completed historical observation was executed again")
    try:
        result = replay(tmp_path, campaign, runtime["recipe"], store, execute,
                        attempts=task.triage.replay_attempts, timeout_s=60, retry_all=False)
        assert result["pending"] == result["attempted"] == result["replayed"] == 0
        assert store.crashes("jvm")
        save(tmp_path / "control.json", {"parent_run_id": row[0], "runtime_sha256": identity,
            "source": json.loads((parent / "results/source.json").read_text()),
            "inputs": sorted(expected), "avoided_executions": len(expected) * task.triage.replay_attempts,
            "crash_groups": len(store.crashes("jvm")), "findings_sha256": digest(campaign / "findings.json")})
    finally:
        store.close()
