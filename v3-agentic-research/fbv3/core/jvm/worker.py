"""Bounded, continuous corpus measurement and context mutation for Jazzer."""
from __future__ import annotations

import logging
import hashlib
import os
import stat
import threading
import time
from collections import deque
from pathlib import Path

from fbv3.common import constants
from fbv3.core.context import INFRASTRUCTURE_RETRIES, INFRASTRUCTURE_RETRY_SECONDS
from fbv3.core.fuzz.corpus_selection import file_stamp
from fbv3.core.jvm.evidence import MAX_INPUT, read_input
from fbv3.core.jvm.guidance import hit, run_mutation
from fbv3.core.jvm.mutation_policy import gained, measurement_failed, recoverable_measurement, states
from fbv3.core.jvm.probe import execute

log = logging.getLogger(__name__)
MAX_SAMPLE_CANDIDATES = 16384


def mutation_pair(ledger):
    """Prefer measured parents, allowing one checked recovery of missing coverage."""
    records = ledger.records("trials")
    trials = {(t["mutator_id"], t["parent_sha256"]) for t in records}
    seeds = ledger.records("seeds", limit=128)
    recent = {s["sha256"] for s in seeds}
    mutators = ledger.records("mutators")
    if any(measurement_failed(row) and not row.get("measurement_recovery") for row in records):
        known = ledger.seed_hashes()
        by_id = {mutator["id"]: mutator for mutator in mutators}
        for row in records:
            if row.get("mutator_id") in by_id and recoverable_measurement(row, known):
                return by_id[row["mutator_id"]], row["parent_sha256"]
    scheduling = states(mutators, records)
    mutators = [m for m in mutators if scheduling[m["id"]]["status"] != "paused"]
    mutators.sort(key=lambda m: scheduling[m["id"]]["trials"])
    for mutator in mutators:
        context = ledger.get("contexts", mutator["context_id"])
        candidates = seeds if context["seed_sha256"] in recent else [ledger.get("seeds", context["seed_sha256"]), *seeds]
        # Reapplying a script to its own no-progress output can create an
        # unlimited chain of increasingly large inputs. Try other measured
        # corpus parents; preserve the unsuccessful output as evidence.
        stagnant = {t["output_sha256"] for t in records if t["mutator_id"] == mutator["id"]
                    and t.get("status") == "measured" and t.get("output_sha256") and not gained(t)}
        goal = context.get("branch_goal", {}).get("edge_id")
        candidates = [s for s in candidates if s["sha256"] not in stagnant
                      and (not goal or goal not in s["coverage"].get("bytecode_branches", {}).get("covered_ids", []))]
        parents = sorted(reversed(candidates), key=lambda s: (
            s["sha256"] != context["seed_sha256"], not hit(s["coverage"], context["location"])))
        for seed in parents:
            if (mutator["id"], seed["sha256"]) not in trials:
                return mutator, seed["sha256"]
    return None


class RuntimeGuidance:
    def __init__(self, ledger, workspace, deadline, stopped):
        self.ledger, self.ws = ledger, workspace
        self.deadline, self.stopped = deadline, stopped
        self.stop = threading.Event()
        self.thread = None
        self.started = time.monotonic()
        self.seconds = 0.0
        self.tick_deadline = deadline
        self.seen = {}
        self.sample_candidates = {}
        self.sample_scan = None
        self.sample_newest = True
        self.measurement_retries = {}
        self.errors = 0
        self.error = ""
        from fbv3.core.conditions import ConditionQueue
        self.conditions = (ConditionQueue(ledger.path, ledger.identity).initialize()
                           if ledger is not None and getattr(ledger, "path", None) else None)

    def left(self):
        if self.stop.is_set() or self.stopped.is_set():
            return 0
        return max(0, min(self.deadline, self.tick_deadline) - time.monotonic())

    def command(self, argv, timeout):
        proc = self.ws.exec(argv, timeout=timeout, workdir="/ws", env={"PYTHONHASHSEED": "0"})
        return {"exit_code": proc.returncode, "stdout": proc.stdout.decode(errors="replace"),
                "stderr": proc.stderr.decode(errors="replace")}

    def sample(self):
        """Resume a bounded scan and alternate newer and older unmeasured inputs."""
        corpus = Path(self.ledger.ctx["jvm"]["campaign"]) / "corpus"
        if self.left() < 15:
            return
        known = self.ledger.seed_hashes()
        if len(self.seen) > 2 * MAX_SAMPLE_CANDIDATES:
            self.seen.clear()
        candidates = self.sample_candidates
        entries = self.sample_scan
        if entries is None:
            entries = self.sample_scan = os.scandir(corpus)
        scanned = 0
        try:
            while len(candidates) < MAX_SAMPLE_CANDIDATES:
                # Keep the same directory cursor across slices so neither a
                # slow filesystem nor a large corpus hides its later entries.
                if scanned and scanned % 32 == 0 and self.left() < 15:
                    break
                try:
                    entry = next(entries)
                except StopIteration:
                    entries.close()
                    self.sample_scan = None
                    break
                scanned += 1
                try:
                    info = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                if not stat.S_ISREG(info.st_mode):
                    continue
                stamp = tuple(file_stamp(info))
                retry = self.measurement_retries.get(entry.name)
                if retry and retry[0] == stamp and (retry[1] >= INFRASTRUCTURE_RETRIES or retry[2] > time.monotonic()):
                    continue
                if info.st_size <= MAX_INPUT and self.seen.get(entry.name) != stamp:
                    candidates[entry.name] = (info.st_mtime_ns, entry.name, stamp)
        except BaseException:
            entries.close()
            self.sample_scan = None
            raise
        pending = deque(sorted(candidates.values()))
        sampled = 0
        while pending and self.left() >= 15 and sampled < constants.CONTEXT_SEED_BATCH:
            _, name, stamp = pending.pop() if self.sample_newest else pending.popleft()
            self.sample_newest = not self.sample_newest
            candidates.pop(name, None)
            path = corpus / name
            try:
                sha = hashlib.sha256(read_input(path)).hexdigest()
                if sha not in known:
                    sampled += 1
                    witness = execute(self.ledger.ctx, path, max(1, int(self.left())))
                    self.ledger.measured(witness)
                    known.add(witness["input_sha256"])
            except FileNotFoundError:
                # Jazzer may replace a corpus file during the directory scan.
                continue
            except (OSError, ValueError, RuntimeError) as exc:
                previous = self.measurement_retries.get(name)
                count = previous[1] + 1 if previous and previous[0] == stamp else 1
                self.measurement_retries[name] = (stamp, count,
                    time.monotonic() + INFRASTRUCTURE_RETRY_SECONDS * count)
                self.errors += 1
                self.error = str(exc)
                log.warning("JVM context seed measurement attempt %d: %s", count, exc)
            else:
                self.seen[name] = stamp
                self.measurement_retries.pop(name, None)

    def tick(self):
        # Obtain parents before the first model measurement, then give existing
        # scripts priority so slow coverage replay cannot starve mutations.
        if not self.ledger.seed_hashes():
            self.sample()
        for _ in range(constants.CONTEXT_MUTATOR_BATCH):
            if self.left() < 15 or not (pair := mutation_pair(self.ledger)):
                break
            run_mutation(self.ledger.ctx, self.ledger, *pair, self.command, max(1, int(self.left())))
        if self.conditions:
            from fbv3.core.conditions import reconcile
            reconcile(self.ledger, jvm=True)
        if self.left() >= 15:
            self.sample()

    def work(self):
        while self.left() >= 15:
            started = time.monotonic()
            self.tick_deadline = min(self.deadline, started + constants.CONTEXT_SLICE_S)
            try:
                self.error = ""
                self.tick()
            except Exception as exc:
                self.errors += 1
                self.error = str(exc)
                log.warning("JVM context guidance: %s", exc)
            self.seconds += time.monotonic() - started
            self.tick_deadline = self.deadline
            pause = max(constants.CONTEXT_INTERVAL_S,
                self.seconds / constants.CONTEXT_WALL_SHARE - (time.monotonic() - self.started))
            if self.stop.wait(min(pause, self.left())):
                break

    def start(self):
        self.thread = threading.Thread(target=self.work, daemon=True, name="jvm-context")
        self.thread.start()

    def finish(self):
        self.stop.set()
        if self.thread is not None:
            self.thread.join()
        if self.sample_scan is not None:
            self.sample_scan.close()
            self.sample_scan = None
        if self.conditions:
            from fbv3.core.conditions import reconcile
            reconcile(self.ledger, jvm=True)
        return {**self.ledger.summary(), **({"condition_queue": self.conditions.summary()} if self.conditions else {}),
                "worker_seconds": round(self.seconds, 2),
                "worker_wall_share": constants.CONTEXT_WALL_SHARE,
                "worker_stopped": self.thread is None or not self.thread.is_alive(),
                "measurement_errors": self.errors, "error": self.error}
