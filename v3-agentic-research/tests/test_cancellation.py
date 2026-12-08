import json
import os
import subprocess
import sys

import pytest

from fbv3 import cancellation, cli
from fbv3.config import ConfigError
from fbv3.runtime import process
from fbv3.store import Store


def test_cancel_requires_a_recorded_owner_and_never_targets_unknown_pids(tmp_path, monkeypatch):
    store = Store(tmp_path)
    store.start_run("test", {})
    store.close()
    monkeypatch.setattr(process.os, "kill", lambda *a: pytest.fail("unknown PID signalled"))
    with pytest.raises(ConfigError, match="original toolbox"):
        cancellation.cancel(tmp_path, wait_s=0)
    store = Store(tmp_path)
    store.run_id = store._rows("SELECT id FROM runs")[0]["id"]
    store.end_run("completed")
    store.close()
    assert cancellation.cancel(tmp_path)["status"] == "completed"


@pytest.mark.skipif(not process.identity(os.getpid()), reason="Linux process identity required")
def test_cancel_signals_only_the_owner_and_waits_for_saved_reports(tmp_path):
    store = Store(tmp_path)
    rid = store.start_run("test", {})
    store.close()
    script = """import signal,sqlite3,sys,time
def stop(sig, frame):
    with sqlite3.connect(sys.argv[1]) as db:
        db.execute("UPDATE runs SET status='cancelled' WHERE id=?", (sys.argv[2],))
        db.execute("INSERT OR REPLACE INTO run_metadata(key,value) VALUES ('finalization_state','complete')")
    raise SystemExit(0)
signal.signal(signal.SIGTERM, stop)
print('ready', flush=True)
while True: time.sleep(1)
"""
    child = subprocess.Popen([sys.executable, "-c", script, str(tmp_path / "fbv3.sqlite"), rid],
                             stdout=subprocess.PIPE, text=True)
    try:
        assert child.stdout.readline().strip() == "ready"
        store = Store(tmp_path)
        store._x("INSERT INTO run_metadata(key,value) VALUES ('orchestrator_process',?)", (json.dumps(process.identity(child.pid)),))
        store.close()
        result = cancellation.cancel(tmp_path, wait_s=5)
        assert result["requested"] and result["status"] == "cancelled" and "saved its reports" in result["reason"]
        assert child.wait(timeout=5) == 0
    finally:
        if child.poll() is None:
            child.kill()
        child.wait(timeout=5)


def test_cancel_wait_is_bounded_and_parser_maps_run_directory(tmp_path):
    for bad in (-1, float("nan"), float("inf"), 601):
        with pytest.raises(ConfigError, match="--wait"):
            cancellation.cancel(tmp_path, wait_s=bad)
    args = cli.build_parser().parse_args(["cancel", "runs/my library", "--wait", "0", "--json"])
    assert args.run_dir == "runs/my library" and args.wait == 0 and args.json


@pytest.mark.skipif(not process.identity(os.getpid()), reason="Linux process identity required")
def test_finished_scan_can_watch_and_cancel_a_verified_retriage_owner(tmp_path):
    from fbv3 import report
    store = Store(tmp_path)
    rid = store.start_run("test", {})
    store.end_run("completed")
    store.close()
    script = """import signal,sys,time
from pathlib import Path
from fbv3 import operations
from fbv3.store import Store
store=Store(Path(sys.argv[1]))
def stop(sig, frame):
    store._x(\"INSERT OR REPLACE INTO run_metadata(key,value) VALUES ('finalization_state','complete')\")
    operations.finish(store, operation, 'cancelled')
    store.close()
    raise SystemExit(0)
signal.signal(signal.SIGTERM,stop)
operation=operations.start(store,'triage',seconds=1200,subject='finding-one')
print('ready',flush=True)
while True: time.sleep(1)
"""
    child = subprocess.Popen([sys.executable, "-c", script, str(tmp_path)], stdout=subprocess.PIPE, text=True)
    try:
        assert child.stdout.readline().strip() == "ready"
        summary = report.load(tmp_path)
        assert summary["status"] == "completed" and summary["operation"]["running"]
        assert summary["operation"]["subject"] == "finding-one"
        result = cancellation.cancel(tmp_path, wait_s=5)
        assert result["requested"] and result["status"] == "completed"
        assert result["operation"] == "triage" and result["operation_status"] == "stopped"
        assert child.wait(timeout=5) == 0
        assert not report._metadata_value(tmp_path, "active_operation")
        assert json.loads(report._metadata_value(tmp_path, "last_operation"))["status"] == "cancelled"
    finally:
        if child.poll() is None:
            child.kill()
        child.wait(timeout=5)
