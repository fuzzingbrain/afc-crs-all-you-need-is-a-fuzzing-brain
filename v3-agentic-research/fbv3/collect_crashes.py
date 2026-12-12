"""Replay raw inputs left by an interrupted hunt without launching agents."""

from __future__ import annotations

import hashlib
import json
import logging
import signal
import threading
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path

from fbv3 import crash_inputs, report
from fbv3.budget import BudgetExpired, remaining_timeout
from fbv3.config import ConfigError, Task
from fbv3.fuzz.fuzzer import CRASH_PREFIXES, CrashMonitor, is_afl_target
from fbv3.locks import run_lock
from fbv3.store import Store

logger = logging.getLogger(__name__)


def _check_input(artifact: Path, record: dict) -> None:
    if artifact.is_symlink():
        raise ConfigError(f"saved raw crash input changed: {artifact.name}")
    with artifact.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    if digest != artifact.stem or digest != record.get("sha256"):
        raise ConfigError(f"saved raw crash input changed: {artifact.name}")


class _ReplayStop:
    def __init__(self, stopped):
        self.stopped = stopped
        self.abort = threading.Event()

    def is_set(self):
        return self.abort.is_set() or self.stopped.is_set()

    def set(self):
        self.stopped.set()


def _replays(pending, *, monitor, workers, deadline, stopped):
    """Bound outstanding containers; yield their results in input order."""
    from fbv3.fuzz.fuzzer import reproduce
    cancellation = _ReplayStop(stopped)

    def run(item):
        artifact, record = item
        try:
            remaining_timeout(1, deadline, cancellation)
            _check_input(artifact, record)
            timeout = remaining_timeout(120, deadline, cancellation)
        except BudgetExpired:
            return None
        return reproduce(image=monitor.image, build_out=monitor.build_out, binary=monitor.binary,
                         artifact=artifact, afl=monitor.afl, run_id=monitor.run_id,
                         timeout_s=timeout, stopped=cancellation)

    if workers == 1:
        for item in pending:
            result = run(item)
            if result is None:
                break
            yield (*item, result)
        return

    source = iter(pending)
    jobs = deque()
    pool = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="fbv3-replay")
    def submit():
        if cancellation.is_set() or time.monotonic() >= deadline:
            return
        item = next(source, None)
        if item is not None:
            jobs.append((item, pool.submit(run, item)))
    try:
        for _ in range(workers):
            submit()
        while jobs:
            item, future = jobs.popleft()
            result = future.result()
            if result is not None:
                yield (*item, result)
            submit()
    finally:
        cancellation.abort.set()
        pool.shutdown(wait=True, cancel_futures=True)


def collect(run_dir: Path, *, budget: float = 20, retry_all: bool = False, workers: int = 1) -> dict:
    if type(workers) is not int or not 1 <= workers <= 8:
        raise ConfigError("collect-crashes workers must be between 1 and 8")
    from contextlib import ExitStack
    with ExitStack() as resources:
        return _collect(run_dir, budget=budget, retry_all=retry_all, workers=workers, resources=resources)


def _collect(run_dir: Path, *, budget: float, retry_all: bool, workers: int, resources) -> dict:
    from fbv3.cli import _budget_seconds
    from fbv3.policy_cli import refresh_report
    from fbv3.triage import bundle_fingerprint, package_pending, preserve_environment, resolve_image

    deadline = time.monotonic() + _budget_seconds(budget)
    root = run_dir.resolve()
    if not (root / "fbv3.sqlite").is_file():
        raise ConfigError(f"no run found in {root}")
    with run_lock(root, "collect-crashes"):
        store = Store(root)
        stopped = threading.Event()
        handlers, operation = {}, None
        operation_status = "failed"
        try:
            rows = store._rows("SELECT * FROM runs ORDER BY started_at DESC LIMIT 1")
            if not rows or rows[0]["status"] == "running":
                raise ConfigError("collect-crashes requires a finished or recovered run")
            store.run_id = rows[0]["id"]
            task = Task.from_dict(json.loads(rows[0]["task"]))
            from fbv3.resources import environment
            resources.enter_context(environment(task.resource_profile))
            old = report.load(root)
            for sig in (signal.SIGINT, signal.SIGTERM):
                try:
                    handlers[sig] = signal.signal(sig, lambda signum, frame: stopped.set())
                except ValueError:
                    pass
            from fbv3.operations import start as start_operation
            operation = start_operation(store, "collect-crashes", seconds=_budget_seconds(budget), task=task.to_dict(),
                                        options={"workers": workers, "retry_all": retry_all})
            if task.language in ("java", "jvm"):
                from fbv3.jvm.collect import collect as collect_jvm
                result, operation_status = collect_jvm(root, store, task, old, deadline=deadline,
                    stopped=stopped, workers=workers, retry_all=retry_all, operation=operation)
                return result
            metadata = {h["target"]: h for h in store.harnesses()}
            metadata.update({p.name: {"binary": p.binary} for p in task.prebuilt})
            metadata.update({g["lg"]: {**metadata.get(g["lg"], {}), **g} for g in old.get("logic_groups", [])})
            for path in (root / "results/raw-crashes").glob("*/runtime.json"):
                metadata[path.parent.name] = {**metadata.get(path.parent.name, {}), **crash_inputs.read(path)}
            attempted = replayed = 0
            exhausted = False
            for name, info in sorted(metadata.items()):
                directory = (root / "lg" / name).resolve()
                raw = (root / "results/raw-crashes" / name).resolve()
                binary = info.get("binary") or ""
                if not directory.is_relative_to(root / "lg") or not raw.is_relative_to(root / "results/raw-crashes"):
                    raise ConfigError(f"invalid saved logic group: {name}")
                if not binary or Path(binary).name != binary:
                    continue
                manifest = crash_inputs.read(raw / "runtime.json")
                runtime = raw / "runtime" if manifest else directory / "out/address"
                if not (runtime / binary).is_file():
                    continue
                # Import the last files that arrived after the monitor stopped.
                candidates = [(p.parent.parent.name, p)
                              for saved in sorted((directory / "fuzz").glob("*/crashes")) if not saved.is_symlink()
                              for p in sorted(saved.iterdir()) if p.name.startswith(CRASH_PREFIXES)]
                candidates += [("recovered_agent", p) for p in sorted((directory / "sessions").glob("*/out/crashing/*.bin"))]
                try:
                    with store.working("crash_import", f"Preserve {name} saved crash inputs", target=name):
                        for source, artifact in candidates:
                            remaining_timeout(1, deadline, stopped)
                            if artifact.is_file() and not artifact.is_symlink() and artifact.resolve().is_relative_to(directory):
                                crash_inputs.preserve(raw, artifact, source=source, lg=name, binary=binary)
                        import_started = time.monotonic()
                        def import_progress(value):
                            from fbv3.operations import progress
                            value = {**value, "target":name, "elapsed_seconds":round(time.monotonic()-import_started, 2)}
                            progress(store, operation, value)
                            store.emit("crash_collection_progress", **value)
                            logger.info("%s: imported %d/%d deferred crash inputs (%d remaining)",
                                        name, value["imported"], value["total"], value["remaining"])
                        crash_inputs.import_deferred(raw, lg=name, binary=binary, deadline=deadline,
                                                     stopped=stopped, on_progress=import_progress)
                except BudgetExpired:
                    exhausted = exhausted or time.monotonic() >= deadline
                    continue
                except ValueError as exc:
                    raise ConfigError(str(exc)) from exc
                pending = [(p, crash_inputs.read(p.with_suffix(".json"))) for p in sorted(raw.glob("*.bin"))]
                pending = [(p, rec) for p, rec in pending if retry_all or rec.get("state") != "replayed"]
                if not pending:
                    continue
                if not manifest:
                    environment = crash_inputs.read(root / "results/environment/manifest.json")
                    reference = (environment.get("runner") or {}).get("reference") or task.runner_image or task.builder_image or task.integrate.base_image
                    manifest = crash_inputs.preserve_runtime(raw, build_out=runtime, binary=binary, image=reference)
                    runtime = raw / "runtime"
                try:
                    remaining_timeout(1, deadline, stopped)
                except BudgetExpired:
                    exhausted = exhausted or time.monotonic() >= deadline
                    continue
                try:
                    if manifest and bundle_fingerprint(runtime, deadline=deadline) != manifest.get("runtime_sha256"):
                        raise ConfigError(f"saved raw-crash runtime changed for {name}")
                    original_runtime = directory / "out/address"
                    if manifest and (original_runtime / binary).is_file() and bundle_fingerprint(original_runtime, deadline=deadline) != manifest.get("runtime_sha256"):
                        raise ConfigError(f"saved logic-group runtime changed for {name}")
                    environment = crash_inputs.read(root / "results/environment/manifest.json")
                    saved_image = manifest.get("runner") or environment.get("runner") or {}
                    image = resolve_image(saved_image, task.runner_image or task.builder_image or task.integrate.base_image,
                                          deadline=deadline)["reference"]
                except BudgetExpired:
                    exhausted = exhausted or time.monotonic() >= deadline
                    continue
                monitor = CrashMonitor(lg=name, store=store, image=image, build_out=runtime, binary=binary,
                    harness_names=[binary], save_dir=directory / "crashes", run_id=store.run_id,
                    afl=is_afl_target(runtime, binary), deadline=deadline, stopped=stopped, raw_dir=raw)
                monitor.save_dir.mkdir(parents=True, exist_ok=True)
                effective_workers = min(workers, len(pending))
                group_attempted = group_replayed = 0
                group_started = last_progress = time.monotonic()
                def publish_progress():
                    from fbv3.operations import progress
                    value = {"phase":"replay", "target":name, "total":len(pending), "attempted":group_attempted,
                        "replayed":group_replayed, "remaining":len(pending)-group_replayed, "workers":effective_workers,
                        "elapsed_seconds":round(time.monotonic()-group_started, 2)}
                    progress(store, operation, value)
                    store.emit("crash_collection_progress", **value)
                    logger.info("%s: replayed %d/%d saved inputs (%d attempt(s), %d remaining)",
                                name, group_replayed, len(pending), group_attempted, value["remaining"])
                publish_progress()
                with closing(_replays(pending, monitor=monitor, workers=effective_workers,
                                      deadline=deadline, stopped=stopped)) as results:
                    for artifact, record, (output, exit_code) in results:
                        _check_input(artifact, record)
                        origin = next(iter(record.get("origins") or []), {})
                        before = monitor.completed_replays
                        monitor.handle(origin.get("source") or "recovered", artifact, vh_id=origin.get("vh_id"),
                                       output=output, exit_code=exit_code)
                        attempted += 1
                        group_attempted += 1
                        completed = monitor.completed_replays - before
                        replayed += completed
                        group_replayed += completed
                        if time.monotonic() - last_progress >= 5:
                            publish_progress()
                            last_progress = time.monotonic()
                exhausted = exhausted or time.monotonic() >= deadline
                publish_progress()
            if any((root / "results/raw-crashes").glob("*/runtime.json")) or any((root / "results/raw-crashes").glob("*/*.bin")):
                preserve_environment(task, root, root / "shared/src")
            packaged = package_pending(task, store, root, root / "shared/src", logic_groups=old.get("logic_groups", []))
            remaining = sum(crash_inputs.read(path).get("state") != "replayed"
                            for path in (root / "results/raw-crashes").glob("*/*.json") if path.name != "runtime.json")
            remaining += sum(crash_inputs.deferred_count(path) for path in (root / "results/raw-crashes").glob("*")
                             if path.is_dir() and not path.is_symlink())
            deferred = attempted - replayed
            completed_status = ("cancelled" if stopped.is_set() else "budget_exhausted" if exhausted
                                else "incomplete" if remaining or deferred else "completed")
            refresh_report(store, root, packaged=report.package(store, root),
                operation={"kind":"collect-crashes", "status":completed_status, "running":False})
            operation_status = completed_status
            result = {"run_id": store.run_id, "attempted": attempted, "replayed": replayed, "pending": remaining,
                      "deferred": deferred, "workers": workers,
                      "new_findings": packaged, "budget_exhausted": exhausted,
                      "cancelled": stopped.is_set(), "directory": str(root)}
            store.emit("crash_collection", **result)
            return result
        finally:
            if operation is not None:
                from fbv3.operations import finish as finish_operation
                finish_operation(store, operation, operation_status)
            store.close()
            for sig, previous in handlers.items():
                signal.signal(sig, previous)


def command(args) -> int:
    result = collect(Path(args.run_dir), budget=args.budget, retry_all=args.all, workers=args.workers)
    print(json.dumps(result, indent=2) if args.json else
          f"Attempted {result['attempted']} input(s); replayed {result['replayed']}; {result['pending']} pending; "
          f"{result['new_findings']} new finding(s).\n{result['directory']}")
    return 1 if result["budget_exhausted"] or result["cancelled"] or result["pending"] or result["deferred"] else 0


def add_command(sub) -> None:
    parser = sub.add_parser("collect-crashes", help="replay preserved raw crash inputs without an agent login")
    parser.add_argument("run_dir")
    parser.add_argument("--budget", type=float, default=20, metavar="MINUTES")
    parser.add_argument("--all", action="store_true", help="also replay inputs already collected")
    parser.add_argument("--workers", type=int, default=1, choices=range(1, 9), metavar="N",
                        help="replay up to N inputs concurrently (1-8; default: 1)")
    parser.add_argument("--json", action="store_true")
    parser.set_defaults(func=command)
