"""Track long operations on a finished run without changing the scan status."""

from __future__ import annotations

import json
import os
import time
import uuid
from pathlib import Path

from fbv3.agent.process import identity, owner_state


def start(store, kind: str, *, seconds: int = 0, subject: str = "", task: dict | None = None,
          options: dict | None = None) -> dict:
    value = {"id": uuid.uuid4().hex, "kind": kind, "subject": subject, "status": "running",
             "started_at": time.time(), "time_limit_seconds": seconds, "owner": identity(os.getpid())}
    if options is not None:
        value["options"] = options
    if task is not None:
        from fbv3.common.files import atomic_text
        from fbv3.common.provenance import runtime_info
        value["provenance"] = "results/operations/" + value["id"] + ".json"
        atomic_text(Path(store.run_dir) / value["provenance"], json.dumps({
            "format": "fbv3-operation-provenance-v1", "operation": value,
            "task": task, "tool": runtime_info()}, indent=2) + "\n")
    with store._lock:
        store._db.execute("BEGIN IMMEDIATE")
        try:
            store._db.execute("INSERT OR REPLACE INTO run_metadata(key,value) VALUES ('active_operation',?)", (json.dumps(value),))
            store._db.execute("INSERT OR REPLACE INTO run_metadata(key,value) VALUES ('finalization_state','pending')")
            store._db.execute("COMMIT")
        except BaseException:
            store._db.execute("ROLLBACK")
            raise
    store.emit("operation_started", operation_id=value["id"], kind=kind, subject=subject or None)
    from fbv3.report.progress import Publisher
    store._progress_publisher = Publisher(store.run_dir).start()
    return value


def current(store) -> dict:
    rows = store._rows("SELECT value FROM run_metadata WHERE key='active_operation'")
    try:
        value = json.loads(rows[0]["value"]) if rows else {}
        if not isinstance(value, dict) or not value.get("id"):
            return {}
    except (ValueError, TypeError):
        return {}
    state = owner_state(value.get("owner") or {})
    from fbv3.common.locks import lock_held
    held = lock_held(Path(store.run_dir) / ".fbv3-edit.lock") if state == "foreign" else None
    return {**value, "owner_state": state, "running": state == "owned" or held is True,
            "activity_evidence": "owner_identity" if state == "owned" else "run_lock" if held else "unverified",
            "elapsed_seconds": round(max(0, time.time() - value.get("started_at", time.time())), 1)}


def progress(store, operation: dict, value: dict) -> bool:
    """Update only the matching operation's measured progress."""
    with store._lock:
        rows = store._rows("SELECT value FROM run_metadata WHERE key='active_operation'")
        try:
            active = json.loads(rows[0]["value"]) if rows else {}
        except (ValueError, TypeError):
            return False
        if active.get("id") != operation.get("id"):
            return False
        active["progress"] = value
        store._x("UPDATE run_metadata SET value=? WHERE key='active_operation'", (json.dumps(active),))
    return True


def finish(store, operation: dict, status: str) -> None:
    rows = store._rows("SELECT value FROM run_metadata WHERE key='active_operation'")
    try:
        active = json.loads(rows[0]["value"]) if rows else {}
    except (ValueError, TypeError):
        return
    if active.get("id") != operation.get("id"):
        return
    value = {**active, "status": status, "ended_at": time.time()}
    if active.get("provenance") == "results/operations/" + operation["id"] + ".json":
        from fbv3.common.files import atomic_text
        path = Path(store.run_dir) / active["provenance"]
        try:
            provenance = json.loads(path.read_text(encoding="utf-8"))
            atomic_text(path, json.dumps({**provenance, "operation": value}, indent=2) + "\n")
        except (OSError, ValueError, TypeError) as exc:
            # Missing quality provenance must fail qualification, not prevent
            # report cleanup or leave an operation permanently active.
            store.emit("operation_provenance_failed", operation_id=operation["id"], error=str(exc))
    with store._lock:
        store._db.execute("BEGIN IMMEDIATE")
        try:
            store._db.execute("INSERT OR REPLACE INTO run_metadata(key,value) VALUES ('last_operation',?)", (json.dumps(value),))
            store._db.execute("DELETE FROM run_metadata WHERE key='active_operation'")
            store._db.execute("COMMIT")
        except BaseException:
            store._db.execute("ROLLBACK")
            raise
    store.emit("operation_finished", operation_id=operation["id"], kind=active.get("kind"), status=status)
    publisher = getattr(store, "_progress_publisher", None)
    if publisher is not None:
        publisher.close()
        store._progress_publisher = None
