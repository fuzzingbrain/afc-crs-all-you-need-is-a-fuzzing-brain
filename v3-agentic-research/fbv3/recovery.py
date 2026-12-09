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


def _finished_report_needs_repair(store, root: Path) -> bool:
    from fbv3.finding_updates import pending
    if pending(root):
        return True
    if store._rows("SELECT value FROM run_metadata WHERE key='active_operation'"):
        return True
    state = store._rows("SELECT value FROM run_metadata WHERE key='finalization_state'")
    if state and state[0]["value"] == "pending":
        return True
    if not all((root / name).is_file() for name in ("result.json", "report.md", "report.html", "results.sarif")):
        return True
    try:
        return not isinstance(json.loads((root / "result.json").read_text()), dict)
    except (OSError, ValueError):
        return True


def _cleanup_interrupted(store, run_id: str, *, force: bool) -> dict:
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
    removed = docker.kill_run_containers(run_id)
    remaining = docker.run(["docker", "ps", "-aq", "--filter", f"label={docker.RUN_LABEL}={run_id}"], timeout=60)
    if remaining.returncode or remaining.stdout.strip():
        raise ConfigError("could not remove all containers belonging to this run; restore its Docker engine and retry")
    store._x("UPDATE sessions SET status='interrupted',duration_s=MAX(0,?-created_at),error=? WHERE status='running'",
             (time.time(), "orchestrator exited before recording the session result"))
    return {"removed_containers": removed, "processes": [{"session_id": item["session_id"], "state": item["state"]} for item in processes]}


def _repair_finished(store, root: Path, run: dict, *, force: bool = False) -> dict:
    """The scan already cleaned up; regenerate its saved reports without agents."""
    old = report.load(root)
    from fbv3.operations import current as current_operation, finish as finish_operation
    operation = current_operation(store)
    cleanup = _cleanup_interrupted(store, run["id"], force=force) if operation else {"removed_containers": 0, "processes": []}
    if operation:
        finish_operation(store, operation, "interrupted")
    from fbv3.finding_updates import recover as recover_updates, refresh_metadata
    recovered_findings = recover_updates(store, root)
    refresh_metadata(store, root, rewrite_reports=True)
    context_rows = store._rows("SELECT value FROM run_metadata WHERE key='finalization_context'")
    try:
        context = json.loads(context_rows[0]["value"]) if context_rows else {}
    except (ValueError, TypeError):
        context = {}
    groups = context.get("logic_groups") or old.get("logic_groups") or []
    if not groups:
        for path in sorted((root / "lg").glob("*/report.json")):
            try:
                value = json.loads(path.read_text())
                if isinstance(value, dict):
                    value.setdefault("lg", path.parent.name)
                    groups.append(value)
            except (OSError, ValueError):
                pass
    store._x("INSERT OR REPLACE INTO run_metadata (key,value) VALUES ('finalization_state','pending')")
    if (root / "shared/src").is_dir() and not (root / "results/source.json").exists():
        from fbv3.provenance import record_source
        record_source(root, root / "shared/src", requested_revision=json.loads(run["task"]).get("revision", ""), recovered=True)
    try:
        from fbv3.triage import package_pending
        package_pending(Task.from_dict(json.loads(run["task"])), store, root, root / "shared/src", logic_groups=groups)
    except Exception as exc:
        logging.getLogger(__name__).warning("pending crash packaging failed: %s", exc)
    summary = report.summarize(store, stages=context.get("stages") or old.get("stages") or [],
        logic_groups=groups, elapsed_s=max(0, (run["ended_at"] or time.time()) - run["started_at"]))
    summary.update(error=run.get("error") or "", packaged=report.package(store, root), run_dir=str(root))
    summary["report"] = str(report.write_markdown(store, summary, root))
    report.write_result(summary, root)
    store._x("INSERT OR REPLACE INTO run_metadata (key,value) VALUES ('finalization_state','complete')")
    return {"recovered": True, "report_repaired": True, "run_id": run["id"], "status": run["status"],
            "directory": str(root), **cleanup, "findings": recovered_findings,
            "reason": "Regenerated the finished run's saved reports."}


def recover(run_dir: Path, *, force: bool = False, refresh_reports: bool = False) -> dict:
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
                if refresh_reports or _finished_report_needs_repair(store, root):
                    return _repair_finished(store, root, run, force=force)
                return {"recovered": False, "run_id": run["id"], "status": run["status"], "directory": str(root),
                        "reason": "The run has already finished."}
            marker = store._rows("SELECT value FROM run_metadata WHERE key='scan_lock_version'")
            if not marker or marker[0]["value"] != "1":
                if not force:
                    raise ConfigError("this older run has no scan ownership lock; confirm its orchestrator has stopped and retry with --force")
            cleanup = _cleanup_interrupted(store, run["id"], force=force)
            store._x("INSERT OR REPLACE INTO run_metadata (key,value) VALUES ('finalization_state','pending')")
            store.end_run("incomplete", "recovered after interrupted orchestrator")
            from fbv3.finding_updates import recover as recover_updates, refresh_metadata
            recovered_findings = recover_updates(store, root)
            refresh_metadata(store, root)
            try:
                from fbv3.triage import package_pending
                package_pending(Task.from_dict(json.loads(run["task"])), store, root, root / "shared/src")
            except Exception as exc:  # noqa: BLE001 -- always retain the recovered run summary
                logging.getLogger(__name__).warning("pending crash packaging failed: %s", exc)
            summary = report.summarize(store, elapsed_s=max(0, time.time() - run["started_at"]))
            summary.update(packaged=report.package(store, root), run_dir=str(root), recovery={**cleanup, "findings": recovered_findings})
            summary["report"] = str(report.write_markdown(store, summary, root))
            report.write_result(summary, root)
            store._x("INSERT OR REPLACE INTO run_metadata (key,value) VALUES ('finalization_state','complete')")
            return {"recovered": True, "run_id": run["id"], "status": "incomplete", "directory": str(root),
                    "reason": summary["end_reason"], **summary["recovery"]}
        finally:
            store.close()


def command(args) -> int:
    from fbv3.display import absolute_path, cli_command
    result = recover(Path(args.run_dir), force=args.force, refresh_reports=args.refresh_reports)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"{result['run_id'][:12]}: {result['reason']}\n{absolute_path(result['directory'])}")
        if result["recovered"] and not result.get("report_repaired"):
            print(f"Removed {result['removed_containers']} container(s). Continue with `" +
                  cli_command("resume", absolute_path(result['directory']), "--budget", 20) + "`.")
    return 0
