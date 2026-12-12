import hashlib
import json
import os
import shutil
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from fbv3.directed.conditions import ConditionQueue
from fbv3.jvm.runner import Campaign


def campaign():
    runner = Campaign.__new__(Campaign)
    runner.pool = SimpleNamespace(stopped=threading.Event())
    runner.task = SimpleNamespace(directed=SimpleNamespace(breaker_slice_s=240))
    runner.store = SimpleNamespace(emit=lambda *args, **kwargs: None)
    return runner


def test_condition_dispatch_keeps_short_budget_pending_and_checks_pool_budget(tmp_path, monkeypatch):
    queue = ConditionQueue(tmp_path / "evidence.sqlite3", "a" * 64).initialize()
    key = queue.add(queue.definition(context_id="b" * 64, root_context_id="b" * 64,
        function={"name": "p.Api.parse()V", "file": "project/Api.java", "line": 1, "end_line": 4},
        necessary_condition="length == 4", seed_sha256="c" * 64))
    ledger = SimpleNamespace(path=queue.path, identity=queue.identity, get=lambda *args: {})
    runner, calls = campaign(), []
    monkeypatch.setattr(time, "monotonic", lambda: 1000.0)
    def submit(*args, **kwargs):
        calls.append(kwargs)
        ctx = kwargs["ctx"]
        queue.finish(key, ctx["condition_lease_token"], {"kind": "analysis", "paths": [{"kind": "skip"}]})
    runner.session = submit
    assert not runner.condition_turn(ledger, 1031.0)
    assert queue.get(key)["state"] == "pending" and queue.get(key)["attempts"] == 0 and calls == []
    assert runner.condition_turn(ledger, 1061.0)
    assert calls[0]["min_runtime"] == 40 and calls[0]["deadline"] == 1061.0
    assert queue.get(key)["state"] == "complete"


def test_real_timed_out_netty_condition_is_left_for_continuation(tmp_path):
    location = os.environ.get("FBV3_TEST_JVM_CONDITION_BUDGET_RUN")
    saved = os.environ.get("FBV3_TEST_JVM_CONDITION_BUDGET_SNAPSHOT")
    if not location or not saved:
        pytest.skip("set the real timed-out Netty condition run and retained live ledger snapshot")
    root, snapshot = Path(location).resolve(), Path(saved).resolve()
    source = json.loads((root / "results/source.json").read_text())
    assert source["source_commit"] == "6416031822ea659beb0a684b16f15680b9282c78" and not source["source_dirty"]
    session = root / "shared/sessions/breaker-c1786a305890"
    ctx = json.loads((session / "ctx.json").read_text())
    result = json.loads((session / "result.json").read_text())
    assert ctx["session_timeout_s"] == 31 and result["status"] == "timeout"
    copied = tmp_path / "evidence.sqlite3"
    shutil.copyfile(snapshot, copied)
    queue = ConditionQueue(copied, ctx["jvm"]["runtime_sha256"])
    before = queue.get(ctx["condition_task_id"])
    assert before["state"] == "pending" and before["attempts"] == 1
    sha = hashlib.sha256(copied.read_bytes()).hexdigest()
    runner = campaign()
    runner.session = lambda *args, **kwargs: pytest.fail("insufficient-budget condition must remain queued")
    assert not runner.condition_turn(SimpleNamespace(path=copied, identity=queue.identity),
                                     time.monotonic() + ctx["session_timeout_s"])
    assert hashlib.sha256(copied.read_bytes()).hexdigest() == sha
    assert queue.get(ctx["condition_task_id"]) == before
    (tmp_path / "control.json").write_text(json.dumps({"source": source,
        "runtime_sha256": queue.identity, "session_id": result["session_id"],
        "original_status": result["status"], "original_timeout_s": ctx["session_timeout_s"],
        "original_duration_s": result["duration_s"], "task_id": ctx["condition_task_id"],
        "snapshot_sha256": sha, "queue_unchanged": True, "new_session_started": False,
        "source_files": {name: hashlib.sha256((session / name).read_bytes()).hexdigest()
                         for name in ("ctx.json", "result.json", "mcp_calls.jsonl")}}, indent=2) + "\n")
