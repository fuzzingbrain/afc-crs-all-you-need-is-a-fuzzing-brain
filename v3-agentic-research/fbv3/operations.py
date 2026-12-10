"""Track long operations on a finished run without changing the scan status."""

from __future__ import annotations

import json
import os
import time
import uuid
from pathlib import Path

from fbv3.runtime.process import identity, owner_state


def start(store, kind: str, *, seconds: int = 0, subject: str = "") -> dict:
    value = {"id": uuid.uuid4().hex, "kind": kind, "subject": subject, "status": "running",
             "started_at": time.time(), "budget_seconds": seconds, "owner": identity(os.getpid())}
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
    from fbv3.progress import Publisher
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
    from fbv3.locks import lock_held
    held = lock_held(Path(store.run_dir) / ".fbv3-edit.lock") if state == "foreign" else None
    return {**value, "owner_state": state, "running": state == "owned" or held is True,
            "activity_evidence": "owner_identity" if state == "owned" else "run_lock" if held else "unverified",
            "elapsed_seconds": round(max(0, time.time() - value.get("started_at", time.time())), 1)}


def finish(store, operation: dict, status: str) -> None:
    rows = store._rows("SELECT value FROM run_metadata WHERE key='active_operation'")
    try:
        active = json.loads(rows[0]["value"]) if rows else {}
    except (ValueError, TypeError):
        return
    if active.get("id") != operation.get("id"):
        return
    value = {**active, "status": status, "ended_at": time.time()}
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
