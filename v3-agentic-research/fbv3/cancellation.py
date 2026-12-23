"""Gracefully cancel only the verified process owning a selected live run."""

from __future__ import annotations

import json
import time
from pathlib import Path

from fbv3.common.config import ConfigError
from fbv3.agent.process import terminate_owner
from fbv3.common.store import Store
from fbv3.common.time_limit import argument

WAIT_SECONDS = 30  # for the cancelled run to write its reports


def cancel(run_dir: Path, *, wait_s: float = WAIT_SECONDS) -> dict:
    root = run_dir.resolve()
    if not (root / "fbv3.sqlite").is_file():
        raise ConfigError(f"no run found in {root}")
    store = Store(root)
    try:
        rows = store._rows("SELECT * FROM runs ORDER BY started_at DESC LIMIT 1")
        if not rows:
            raise ConfigError(f"no run found in {root}")
        run = rows[0]
        result = {"run_id": run["id"], "directory": str(root), "requested": False, "status": run["status"]}
        from fbv3.common.operations import current as current_operation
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
                              "); cancel it where it was started. If it has exited already, resume, triage and export finish it by themselves")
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
    parser.add_argument("--wait", type=argument, default=WAIT_SECONDS, metavar="TIME", help="how long to wait for the saved reports (default 30s)")
    parser.add_argument("--json", action="store_true")
    parser.set_defaults(func=command)
