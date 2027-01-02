"""Replay raw inputs left by an interrupted hunt without launching agents."""

from __future__ import annotations

import hashlib
import json
import logging
import signal
import threading
import time
from contextlib import ExitStack
from pathlib import Path

from fbv3.common import crash_inputs
from fbv3.report import report
from fbv3.common.time_limit import TimeLimitReached, remaining_timeout
from fbv3.common.config import ConfigError, Task
from fbv3.common.constants import REPLAY_SECONDS
from fbv3.core.fuzz.fuzzer import CRASH_PREFIXES, CrashMonitor, is_afl_target
from fbv3.common.locks import run_lock
from fbv3.common.store import Store

logger = logging.getLogger(__name__)


def _check_input(artifact: Path, record: dict) -> None:
    if artifact.is_symlink():
        raise ConfigError(f"saved raw crash input changed: {artifact.name}")
    with artifact.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    if digest != artifact.stem or digest != record.get("sha256"):
        raise ConfigError(f"saved raw crash input changed: {artifact.name}")


def _replays(pending, *, monitor, deadline, stopped):
    """Replay each input while there is time; an input without a result stays pending."""
    from fbv3.core.fuzz.fuzzer import reproduce
    for artifact, record in pending:
        try:
            remaining_timeout(1, deadline, stopped)
            _check_input(artifact, record)
            timeout = remaining_timeout(REPLAY_SECONDS, deadline, stopped)
        except TimeLimitReached:
            return
        yield artifact, record, reproduce(image=monitor.image, build_out=monitor.build_out, binary=monitor.binary,
                                          artifact=artifact, afl=monitor.afl, run_id=monitor.run_id,
                                          timeout_s=timeout, stopped=stopped)


def uncollected(run_dir: Path) -> bool:
    """Whether crash inputs of this run were saved but never replayed."""
    raw = Path(run_dir).resolve() / "results/raw-crashes"
    return (any(crash_inputs.read(path).get("state") != "replayed" for path in raw.glob("*/*.json") if path.name != "runtime.json")
            or any(crash_inputs.deferred_count(path) for path in raw.glob("*") if path.is_dir() and not path.is_symlink()))


def collect(run_dir: Path, *, time_limit_s: int) -> dict:
    with ExitStack() as resources:
        return _collect(run_dir, time_limit_s=time_limit_s, resources=resources)


def _collect(run_dir: Path, *, time_limit_s: int, resources) -> dict:
    from fbv3.triage.finding_updates import refresh_report
    from fbv3.triage.triage import bundle_fingerprint, package_pending, preserve_environment, resolve_image, sha256

    deadline = time.monotonic() + time_limit_s
    root = run_dir.resolve()
    if not (root / "fbv3.sqlite").is_file():
        raise ConfigError(f"no run found in {root}")
    with run_lock(root, "triage"):
        store = Store(root)
        stopped = threading.Event()
        handlers, operation = {}, None
        operation_status = "failed"
        try:
            rows = store._rows("SELECT * FROM runs ORDER BY started_at DESC LIMIT 1")
            if not rows or rows[0]["status"] == "running":
                raise ConfigError("triage requires a finished run")
            store.run_id = rows[0]["id"]
            task = Task.from_dict(json.loads(rows[0]["task"]))
            from fbv3.common.resources import environment
            resources.enter_context(environment(task.resource_profile))
            for sig in (signal.SIGINT, signal.SIGTERM):
                try:
                    handlers[sig] = signal.signal(sig, lambda signum, frame: stopped.set())
                except ValueError:
                    pass
            from fbv3.common.operations import start as start_operation
            operation = start_operation(store, "replay", seconds=time_limit_s, task=task.to_dict())
            attempted = replayed = 0
            exhausted = False
            versions = [h.at(v.number) for h in store.harnesses() for v in h.versions if h.sanitizer in v.builds]
            for harness in versions:
                name, binary = harness.name, harness.binary
                directory = (root / "harnesses" / name).resolve()
                raw = crash_inputs.version_dir(root, harness).resolve()
                if not directory.is_relative_to(root / "harnesses") or not raw.is_relative_to(root / "results/raw-crashes"):
                    raise ConfigError(f"invalid saved harness: {name}")
                manifest = crash_inputs.read(raw / "runtime.json")
                runtime = raw / "runtime" if manifest else harness.runtime_out
                if not (runtime / binary).is_file():
                    continue
                # Import the last files that arrived after the monitor stopped.
                candidates = [(p.parent.parent.name, p)
                              for saved in sorted((directory / "fuzz").glob("*/crashes")) if not saved.is_symlink()
                              for p in sorted(saved.iterdir()) if p.name.startswith(CRASH_PREFIXES)]
                candidates += [("recovered_agent", p) for p in sorted((directory / "sessions").glob("*/out/crashing/*.bin"))]
                if harness.status != "accepted" or harness.used is not harness.final:
                    candidates = []  # the directed stage only runs the final version
                try:
                    with store.working("crash_import", f"Preserve {name} saved crash inputs", target=name):
                        for source, artifact in candidates:
                            remaining_timeout(1, deadline, stopped)
                            if artifact.is_file() and not artifact.is_symlink() and artifact.resolve().is_relative_to(directory):
                                crash_inputs.preserve(raw, artifact, source=source, harness=name, binary=binary)
                        import_started = time.monotonic()
                        def import_progress(value):
                            from fbv3.common.operations import progress
                            value = {**value, "target":name, "elapsed_seconds":round(time.monotonic()-import_started, 2)}
                            progress(store, operation, value)
                            store.emit("crash_collection_progress", **value)
                            logger.info("%s: imported %d/%d deferred crash inputs (%d remaining)",
                                        name, value["imported"], value["total"], value["remaining"])
                        crash_inputs.import_deferred(raw, harness=name, binary=binary, deadline=deadline,
                                                     stopped=stopped, on_progress=import_progress)
                except TimeLimitReached:
                    exhausted = exhausted or time.monotonic() >= deadline
                    continue
                except ValueError as exc:
                    raise ConfigError(str(exc)) from exc
                pending = [(p, crash_inputs.read(p.with_suffix(".json"))) for p in sorted(raw.glob("*.bin"))]
                pending = [(p, rec) for p, rec in pending if rec.get("state") != "replayed"]
                if not pending:
                    continue
                if not manifest:
                    manifest = crash_inputs.preserve_runtime(raw, build_out=runtime, binary=binary, image=harness.used.image)
                    runtime = raw / "runtime"
                try:
                    remaining_timeout(1, deadline, stopped)
                except TimeLimitReached:
                    exhausted = exhausted or time.monotonic() >= deadline
                    continue
                try:
                    saved_files: dict[str, str] = {}
                    if manifest and bundle_fingerprint(runtime, deadline=deadline, file_digests=saved_files) != manifest.get("runtime_sha256"):
                        raise ConfigError(f"saved raw-crash runtime changed for {name}")
                    original_runtime = harness.runtime_out
                    # The build of a version that was not accepted also holds files the saved runtime leaves out.
                    if (original_runtime / binary).is_file() and any(
                            not (original_runtime / file).is_file() or sha256(original_runtime / file, deadline=deadline) != digest
                            for file, digest in saved_files.items()):
                        raise ConfigError(f"saved harness runtime changed for {name}")
                    image = resolve_image(manifest["runner"], harness.used.image,
                                          deadline=deadline)["reference"]
                except TimeLimitReached:
                    exhausted = exhausted or time.monotonic() >= deadline
                    continue
                monitor = CrashMonitor(harness=name, version=harness.used.number, store=store, image=image, build_out=runtime, binary=binary,
                    harness_names=harness.own_names(), save_dir=directory / "crashes", run_id=store.run_id,
                    afl=is_afl_target(runtime, binary), deadline=deadline, stopped=stopped, raw_dir=raw)
                monitor.save_dir.mkdir(parents=True, exist_ok=True)
                group_attempted = group_replayed = 0
                group_started = last_progress = time.monotonic()
                def publish_progress():
                    from fbv3.common.operations import progress
                    value = {"phase":"replay", "target":name, "total":len(pending), "attempted":group_attempted,
                        "replayed":group_replayed, "remaining":len(pending)-group_replayed,
                        "elapsed_seconds":round(time.monotonic()-group_started, 2)}
                    progress(store, operation, value)
                    store.emit("crash_collection_progress", **value)
                    logger.info("%s: replayed %d/%d saved inputs (%d attempt(s), %d remaining)",
                                name, group_replayed, len(pending), group_attempted, value["remaining"])
                publish_progress()
                for artifact, record, (output, exit_code) in _replays(pending, monitor=monitor, deadline=deadline, stopped=stopped):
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
            packaged = package_pending(task, store, root, root / "shared/src")
            remaining = sum(crash_inputs.read(path).get("state") != "replayed"
                            for path in (root / "results/raw-crashes").glob("*/*.json") if path.name != "runtime.json")
            remaining += sum(crash_inputs.deferred_count(path) for path in (root / "results/raw-crashes").glob("*")
                             if path.is_dir() and not path.is_symlink())
            deferred = attempted - replayed
            completed_status = ("cancelled" if stopped.is_set() else "time_limit_reached" if exhausted
                                else "incomplete" if remaining or deferred else "completed")
            refresh_report(store, root, packaged=report.package(store, root),
                operation={"kind":"replay", "status":completed_status, "running":False})
            operation_status = completed_status
            result = {"run_id": store.run_id, "attempted": attempted, "replayed": replayed, "pending": remaining,
                      "deferred": deferred,
                      "new_findings": packaged, "time_limit_reached": exhausted,
                      "cancelled": stopped.is_set(), "directory": str(root)}
            store.emit("crash_collection", **result)
            return result
        finally:
            if operation is not None:
                from fbv3.common.operations import finish as finish_operation
                finish_operation(store, operation, operation_status)
            store.close()
            for sig, previous in handlers.items():
                signal.signal(sig, previous)

