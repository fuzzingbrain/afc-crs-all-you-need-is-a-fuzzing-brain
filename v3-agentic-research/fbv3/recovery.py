"""Recover a saved run after its owning orchestrator has exited."""

from __future__ import annotations

import json
import logging
import time
from pathlib import Path

from fbv3 import report
from fbv3.config import ConfigError, Task
from fbv3.locks import run_lock
from fbv3.runtime.process import stop_owned
from fbv3.sandbox import docker
from fbv3.store import Store


def recover(run_dir: Path, *, force: bool = False) -> dict:
    root = run_dir.resolve()
    with run_lock(root, "recover"):
        store = Store(root)
        try:
            rows = store._rows("SELECT * FROM runs ORDER BY started_at DESC LIMIT 1")
            if not rows:
                raise ConfigError(f"no run found in {root}")
            run = rows[0]
            store.run_id = run["id"]
            if run["status"] != "running":
                return {"recovered": False, "run_id": run["id"], "status": run["status"], "directory": str(root),
                        "reason": "The run has already finished."}
            marker = store._rows("SELECT value FROM run_metadata WHERE key='scan_lock_version'")
            if not marker or marker[0]["value"] != "1":
                if not force:
                    raise ConfigError("this older run has no scan ownership lock; confirm its orchestrator has stopped and retry with --force")
            active = store._rows("SELECT s.id,p.data FROM sessions s LEFT JOIN session_processes p ON p.session_id=s.id WHERE s.status='running'")
            processes = []
            for item in active:
                try:
                    identity = json.loads(item["data"] or "{}")
                except ValueError:
                    identity = {}
                state = stop_owned(identity, stop=False)
                if state in ("foreign", "unverified") and not force:
                    raise ConfigError(f"session {item['id']} process ownership cannot be checked here; recover in the original toolbox, or confirm it has stopped and use --force")
                processes.append({"session_id": item["id"], "state": state, "identity": identity})
            daemon = docker.run(["docker", "version", "--format", "{{.Server.Version}}"], timeout=30)
            if daemon.returncode:
                raise ConfigError("recovery needs the run's Docker engine: " + daemon.stderr.decode(errors="replace")[-400:])
            for item in processes:
                if item["state"] == "owned":
                    item["state"] = stop_owned(item["identity"])
                    if item["state"] not in ("stopped", "gone"):
                        raise ConfigError(f"could not stop owned session {item['session_id']}; retry recovery in its original environment")
            removed = docker.kill_run_containers(run["id"])
            remaining = docker.run(["docker", "ps", "-aq", "--filter", f"label={docker.RUN_LABEL}={run['id']}"], timeout=60)
            if remaining.returncode or remaining.stdout.strip():
                raise ConfigError("could not remove all containers belonging to this run; restore its Docker engine and retry")
            store._x("UPDATE sessions SET status='interrupted',duration_s=MAX(0,?-created_at),error=? WHERE status='running'",
                     (time.time(), "orchestrator exited before recording the session result"))
            store.end_run("incomplete", "recovered after interrupted orchestrator")
            try:
                from fbv3.triage import package_pending
                package_pending(Task.from_dict(json.loads(run["task"])), store, root, root / "shared/src")
            except Exception as exc:  # noqa: BLE001 -- always retain the recovered run summary
                logging.getLogger(__name__).warning("pending crash packaging failed: %s", exc)
            summary = report.summarize(store, elapsed_s=max(0, time.time() - run["started_at"]))
            summary.update(packaged=report.package(store, root), run_dir=str(root), recovery={"removed_containers": removed,
                "processes": [{"session_id": item["session_id"], "state": item["state"]} for item in processes]})
            summary["report"] = str(report.write_markdown(store, summary, root))
            report.write_result(summary, root)
            return {"recovered": True, "run_id": run["id"], "status": "incomplete", "directory": str(root),
                    "reason": summary["end_reason"], **summary["recovery"]}
        finally:
            store.close()


def command(args) -> int:
    result = recover(Path(args.run_dir), force=args.force)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"{result['run_id'][:12]}: {result['reason']}\n{result['directory']}")
        if result["recovered"]:
            print(f"Removed {result['removed_containers']} container(s). Continue with `fbv3 resume {result['directory']} --budget 20`.")
    return 0
