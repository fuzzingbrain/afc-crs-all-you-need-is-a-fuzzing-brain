"""``fbv3 triage``: finish the triage of a saved run without rebuilding harnesses or fuzzing again."""

from __future__ import annotations

import json
import signal
import threading
import time
from contextlib import ExitStack
from pathlib import Path

from fbv3.report import report
from fbv3.common import settings
from fbv3.common.config import ConfigError, Task
from fbv3.common.time_limit import argument


def command(args) -> int:
    from fbv3.triage.collect_crashes import collect, uncollected
    from fbv3.common.locks import run_lock
    from fbv3.common.recovery import recover
    root = Path(args.run_dir)
    recover(root)
    if uncollected(root):
        _, seconds = _saved(root, args)
        result = collect(root, time_limit_s=max(1, seconds // 2) if seconds else 10 ** 6)
        print(f"replayed {result['replayed']} of {result['attempted']} saved crash input(s); {result['new_findings']} new finding(s)")
        if result["cancelled"]:
            return 1
    with run_lock(root, "triage"), ExitStack() as resources:
        return _triage(args, resources)


def _saved(run_dir: Path, args) -> tuple[dict, int]:
    """The saved task with the model and time picked now."""
    from fbv3.common.store import Store
    if not (run_dir / "fbv3.sqlite").is_file():
        raise ConfigError(f"no run found in {run_dir}")
    store = Store(run_dir)
    try:
        rows = store._rows("SELECT task,status FROM runs ORDER BY started_at DESC LIMIT 1")
    finally:
        store.close()
    if not rows or rows[0]["status"] == "running":
        raise ConfigError("triage requires a finished run")
    data = json.loads(rows[0]["task"])
    settings.choose_model(data, vars(args))
    if args.time_limit is not None:
        data["limits"]["time_limit_seconds"] = args.time_limit
    return data, data["limits"]["time_limit_seconds"]


def _triage(args, resources) -> int:
    from fbv3.triage.finding_updates import refresh_report
    from fbv3.common.operations import finish as finish_operation, start as start_operation
    from fbv3.discovery.policy import VERIFICATION_VERSION
    from fbv3.common.resources import environment
    from fbv3.run import preflight
    from fbv3.agent.pool import AgentPool
    from fbv3.common.sandbox import docker
    from fbv3.common.store import Store
    from fbv3.triage.triage import (
        TriageStage,
        crashed_versions,
        current_verification,
        finding_id,
        finding_priority,
        finding_queue,
        reconcile_duplicates,
    )

    run_dir = Path(args.run_dir).resolve()
    data, limit = _saved(run_dir, args)
    deadline = args.invoked_at + limit if limit else None
    old = report.load(run_dir)
    store = Store(run_dir)
    pool = None
    timer = None
    handlers = {}
    operation, operation_status = None, "failed"
    try:
        store.run_id = store._rows("SELECT id FROM runs ORDER BY started_at DESC LIMIT 1")[0]["id"]
        task = Task.from_dict(data)
        resources.enter_context(environment(task.resource_profile))
        source = run_dir / "shared/src"
        if not source.is_dir():
            raise ConfigError(f"saved source tree is missing: {source}")
        task.output, task.source_dir = str(run_dir), str(source)
        task.repository_submodules = {}
        task.directed.corpus_dirs = ()
        crashed = crashed_versions(store)
        for harness in crashed:
            if not (harness.runtime_out / harness.binary).is_file():
                raise ConfigError(f"saved build is missing for harness {harness.name} version {harness.used.number}")
        task.prebuilt = []  # their builds are in the run, like those of every other harness
        pre = preflight(task, build_image=False, deadline=deadline, triage_only=True)
        print("preflight:\n" + pre.text())
        if not pre.ok:
            return 2
        pool = AgentPool(task.agents, store)
        pool.on_refusal = lambda: docker.kill_run_containers(store.run_id)
        if deadline is not None:
            pool.deadline = deadline
            def expired():
                pool.stopped.set()
                store.emit("triage_time_limit_reached", seconds=limit)
                docker.kill_run_containers(store.run_id)
            timer = threading.Timer(max(0, deadline - time.monotonic()), expired)
            timer.daemon = True
            timer.start()
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                handlers[sig] = signal.signal(sig, lambda signum, frame: pool.stopped.set())
            except ValueError:
                pass  # embedded use outside the main thread
        operation = start_operation(store, "triage", seconds=limit, subject=args.finding or "", task=task.to_dict())
        skip = (set() if args.all else {r["id"] for r in store.triages()
                                       if r.get("verification_version") == VERIFICATION_VERSION
                                       and (r["status"] in ("harness_issue", "out_of_scope", "harness_only", "unstable") or
                                            (r["status"] in ("confirmed", "duplicate") and current_verification(r)))})
        if args.finding:
            known = {r["id"] for r in store.triages()}
            if args.finding not in known:
                raise ConfigError(f"unknown finding {args.finding}")
            skip.update(known - {args.finding})
            skip.discard(args.finding)
        previous = {record["id"]: record for record in store.triages()}
        queued = [(harness, finding_queue(store, harness, skip_ids=skip, only_id=args.finding or "")) for harness in crashed]
        queued = [(harness, queue) for harness, queue in queued if queue]
        queued.sort(key=lambda item: min(finding_priority(previous.get(
            finding_id(item[0], crashes[0]["signature_short"]), {}), crashes) for crashes in item[1]))
        interrupted = False
        for group_no, (harness, _) in enumerate(queued):
            if pool.over:
                interrupted = True
                break
            now = time.monotonic()
            group_deadline = now + max(0.0, deadline - now) / (len(queued) - group_no) if deadline is not None else None
            stage = TriageStage(task, store, pool, run_id=store.run_id, run_dir=run_dir,
                                source=source, deadline=group_deadline)
            stage.run(harness, skip_ids=skip, only_id=args.finding or "")
            interrupted = interrupted or stage.interrupted
        reconcile_duplicates(store, run_dir)
        stages = list(dict.fromkeys([*old.get("stages", []), "triage"]))
        summary = report.summarize(store, stages=stages, harness_runs=old.get("harness_runs", []),
                                   elapsed_s=float(old.get("elapsed_minutes", 0)) * 60)
        summary.update(error=old.get("error", ""), packaged=report.package(store, run_dir), run_dir=str(run_dir))
        completed_status = "cancelled" if pool.stopped.is_set() else "incomplete" if interrupted else "completed"
        summary["operation"] = {"kind": "triage", "status": completed_status, "running": False}
        summary["report"] = str(report.write_markdown(store, summary, run_dir))
        report.write_result(summary, run_dir)
        store._x("INSERT OR REPLACE INTO run_metadata (key,value) VALUES ('finalization_state','complete')")
        operation_status = completed_status
        print(report.render(summary))
        return 1 if pool.stopped.is_set() or interrupted else 0
    finally:
        if timer is not None:
            timer.cancel()
            timer.join()
        if pool is not None:
            pool.stopped.set()
            docker.kill_run_containers(store.run_id)
        if operation is not None:
            finish_operation(store, operation, operation_status)
        if pool is not None and pool.refusal:
            refresh_report(store, run_dir)
        store.close()
        for sig, previous in handlers.items():
            signal.signal(sig, previous)


def add_command(sub) -> None:
    from fbv3.cli import add_model_args
    parser = sub.add_parser("triage", help="finish the triage of a saved run and write its reports again")
    parser.add_argument("run_dir")
    parser.add_argument("--time-limit", type=argument, metavar="TIME", help="most time for the whole triage (default: the limit of the scan)")
    parser.add_argument("--all", action="store_true", help="also triage resolved findings again; previous bundles are archived")
    parser.add_argument("--finding", help="only this finding ID")
    add_model_args(parser)
    parser.set_defaults(func=command)
