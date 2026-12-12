"""Replay condition scheduling against retained real Okio bytecode evidence."""
import hashlib
import json
import os
import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest

from fbv3.directed.conditions import ConditionQueue
from fbv3.jvm.evidence import digest, save
from fbv3.jvm.guidance import Ledger, submit_context
from fbv3.tools import condition_guidance

pytestmark = pytest.mark.docker


def test_real_okio_repeated_project_prefix_preserves_condition_recursion(tmp_path):
    location = os.environ.get("FBV3_TEST_OKIO_CONTEXT_RUN")
    if not location:
        pytest.skip("set a completed real Okio context run with retained bytecode and measured seeds")
    root = Path(location).resolve()
    result = json.loads((root / "result.json").read_text())
    assert result["status"] == "completed"
    assert result["source"]["source_commit"] == "8b870e8eaacecb1c1ceffbbb47246112604a1f92"
    assert not result["source"]["source_dirty"]
    runtime = json.loads((root / "lg/jvm/jvm-runtime.json").read_text())
    graph = root / "results/jvm-call-graph.json"
    indexed = json.loads(graph.read_text())
    workspace = tmp_path / "shared"
    source = workspace / "src/okio"
    shutil.copytree(root / "source", source, symlinks=True)
    identity = hashlib.sha256(json.dumps(runtime, sort_keys=True).encode()).hexdigest()
    ctx = {"language": "jvm", "project": "okio", "ws_root": str(workspace), "jvm": {
        "project": "okio", "source": str(source), "image": runtime["image"],
        "recipe": runtime["recipe"], "runtime_sha256": identity, "runtime_files": runtime["files"],
        "build_out": str(root / "lg/jvm/out/address"), "call_graph": str(graph),
        "call_graph_sha256": digest(graph)}}
    ledger = Ledger(ctx)
    ledger.initialize(runtime, previous=root)
    server = SimpleNamespace(CTX=ctx, _ws_root=lambda: workspace)
    queue = ConditionQueue(ledger.path, identity)
    def claim(expected):
        task = queue.claim()
        assert task["id"] == expected
        ctx.update(condition_task_id=task["id"], condition_lease_token=task["lease_token"])
        return task
    def finish_blocked(task_id, citation):
        return condition_guidance.submit_condition_analysis(server, task_id, [{"kind": "blocked",
            "description": "The retained harness normalizes the public input; this control does not assert infeasibility.",
            "citations": [citation]}])
    # Reproduce the exact queue rejection from the first matched Qwen run.
    context = next(row for row in ledger.records("contexts")
                   if row["location"] == {"file": "okio/src/commonMain/kotlin/okio/internal/ByteString.kt", "line": 315})
    method = "okio.internal.-ByteString.decodeHexDigit(C)I"
    queued = condition_guidance.queue_condition(server, context["id"], method,
        "okio/okio/src/commonMain/kotlin/okio/internal/ByteString.kt")["condition_task_id"]
    claim(queued)
    finish_blocked(queued, "okio/okio/src/commonMain/kotlin/okio/internal/ByteString.kt:311-318")
    # Also exercise the same coordinate conversion for an actual compiled edge.
    edge = next(e for e in indexed["edges"] if e["source"] == "bytecode"
        and e["caller"] == "okio.ByteString.<clinit>()V" and e["callee"] == "okio.ByteString.<init>([B)V")
    caller, callee = (indexed["methods"][edge[key]] for key in ("caller", "callee"))
    target = callee["file"] + ":" + str(callee["line"])
    fresh = submit_context(server, edge["callsite"], "the real constructor receives a byte array",
        "retain the compiled initializer-to-constructor edge", context["seed_sha256"],
        [edge["callsite"]], [edge["callsite"]], "key_condition")["context_id"]
    parent = condition_guidance.queue_condition(server, fresh, caller["name"], caller["file"])["condition_task_id"]
    claim(parent)
    resolved = condition_guidance.submit_condition_analysis(server, parent, [{"kind": "callee",
        "description": "the compiled initializer invokes the ByteString constructor",
        "condition": "the constructor receives a byte array", "target": target,
        "callee": callee["name"], "callee_file": callee["file"], "callsite": edge["callsite"],
        "citations": [edge["callsite"], target]}])
    child = resolved["children"][0]
    assert claim(child)["depth"] == 1
    finish_blocked(child, target)
    published = tmp_path / "published/results/context/jvm"
    ledger.publish(published)
    restored = Ledger({**ctx, "ws_root": str(tmp_path / "restored/shared")})
    restored.initialize(runtime, previous=tmp_path / "published")
    saved = ConditionQueue(restored.path, identity)
    assert all(saved.get(key)["state"] == "complete" for key in (queued, parent, child))
    save(tmp_path / "result.json", {"runtime_sha256": identity, "source_run": str(root),
        "compiled_edge": edge, "original_context": context["id"],
        "condition_tasks": [saved.get(key) for key in (queued, parent, child)]})
