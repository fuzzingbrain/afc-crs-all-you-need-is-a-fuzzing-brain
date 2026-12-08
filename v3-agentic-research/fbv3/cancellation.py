"""Gracefully cancel only the verified process owning a selected live run."""

from __future__ import annotations

import json
import math
import time
from pathlib import Path

from fbv3.config import ConfigError
from fbv3.runtime.process import terminate_owner
from fbv3.store import Store


def cancel(run_dir: Path, *, wait_s: float = 30) -> dict:
    root = run_dir.resolve()
    if not math.isfinite(wait_s) or not 0 <= wait_s <= 600:
        raise ConfigError("--wait must be between 0 and 600 seconds")
    if not (root / "fbv3.sqlite").is_file():
        raise ConfigError(f"no run found in {root}")
    store = Store(root)
    try:
        rows = store._rows("SELECT * FROM runs ORDER BY started_at DESC LIMIT 1")
        if not rows:
            raise ConfigError(f"no run found in {root}")
        run = rows[0]
        result = {"run_id": run["id"], "directory": str(root), "requested": False, "status": run["status"]}
        from fbv3.operations import current as current_operation
        operation = current_operation(store) if run["status"] != "running" else {}
        if run["status"] != "running" and not operation:
            result["reason"] = "The run has already finished."
            return result
        owner = store._rows("SELECT value FROM run_metadata WHERE key='orchestrator_process'")
        try:
            saved = operation.get("owner") if operation else json.loads(owner[0]["value"]) if owner else {}
        except (ValueError, TypeError):
            saved = {}
        state = terminate_owner(saved)
        if state != "requested":
            raise ConfigError("cannot verify the live operation owner in this environment (" + state +
                              "); cancel it in its original toolbox, or use `recover` after it has exited")
        store.emit("cancel_requested", run_id=run["id"])
        result.update(requested=True, reason="Graceful cancellation requested.")
        if operation:
            result.update(operation_id=operation["id"], operation=operation["kind"])
        deadline = time.monotonic() + wait_s
        while time.monotonic() < deadline:
            row = store._rows("SELECT status FROM runs WHERE id=?", (run["id"],))[0]
            result["status"] = row["status"]
            finalizing = store._rows("SELECT value FROM run_metadata WHERE key='finalization_state'")
            still_active = current_operation(store) if operation else {}
            if (row["status"] != "running" and (not operation or still_active.get("id") != operation["id"])
                    and finalizing and finalizing[0]["value"] == "complete"):
                result["reason"] = "The operation stopped and saved its reports." if operation else "The run stopped and saved its reports."
                if operation:
                    result["operation_status"] = "stopped"
                break
            time.sleep(min(0.1, max(0, deadline - time.monotonic())))
        return result
    finally:
        store.close()


def command(args) -> int:
    result = cancel(Path(args.run_dir), wait_s=args.wait)
    print(json.dumps(result, indent=2) if args.json else
          f"{result['run_id'][:12]}: {result['reason']} ({result['status']})\n{result['directory']}")
    return 0


def add_command(sub) -> None:
    parser = sub.add_parser("cancel", help="gracefully stop the verified owner of a scan or saved-run operation")
    parser.add_argument("run_dir")
    parser.add_argument("--wait", type=float, default=30, metavar="SECONDS", help="wait for saved reports (default 30; 0 returns immediately)")
    parser.add_argument("--json", action="store_true")
    parser.set_defaults(func=command)
