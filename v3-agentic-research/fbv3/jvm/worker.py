"""Bounded, continuous corpus measurement and context mutation for Jazzer."""
from __future__ import annotations

import logging
import hashlib
import os
import threading
import time
from pathlib import Path

from fbv3.jvm.evidence import MAX_INPUT, read_input
from fbv3.jvm.guidance import hit, run_mutation
from fbv3.jvm.mutation_policy import gained, states
from fbv3.jvm.probe import execute

log = logging.getLogger(__name__)
MAX_SAMPLE_CANDIDATES = 16384


def mutation_pair(ledger):
    """Prefer measured parents that reach the cited context; never repeat a pair."""
    records = ledger.records("trials")
    trials = {(t["mutator_id"], t["parent_sha256"]) for t in records}
    seeds = ledger.records("seeds", limit=128)
    recent = {s["sha256"] for s in seeds}
    mutators = ledger.records("mutators")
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
                    and t.get("output_sha256") and not gained(t)}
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
    def __init__(self, ledger, workspace, config, deadline, stopped):
        self.ledger, self.ws, self.cfg = ledger, workspace, config
        self.deadline, self.stopped = deadline, stopped
        self.stop = threading.Event()
        self.thread = None
        self.started = time.monotonic()
        self.seconds = 0.0
        self.tick_deadline = deadline
        self.seen = set()
        self.errors = 0
        self.error = ""
        from fbv3.directed.conditions import ConditionQueue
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
        corpus = Path(self.ledger.ctx["jvm"]["campaign"]) / "corpus"
        known = self.ledger.seed_hashes()
        if len(self.seen) > 2 * MAX_SAMPLE_CANDIDATES:
            self.seen.clear()
        candidates = []
        with os.scandir(corpus) as entries:
            for index, entry in enumerate(entries):
                if index >= MAX_SAMPLE_CANDIDATES:
                    break
                try:
                    if not entry.is_file(follow_symlinks=False):
                        continue
                    stat = entry.stat(follow_symlinks=False)
                except FileNotFoundError:
                    continue
                identity = (entry.name, stat.st_size, stat.st_mtime_ns)
                if stat.st_size <= MAX_INPUT and identity not in self.seen:
                    candidates.append((stat.st_mtime_ns, entry.name, identity))
        sampled = 0
        for _, name, identity in sorted(candidates, reverse=True):
            if self.left() < 15 or sampled >= self.cfg.context_seed_batch:
                break
            path = corpus / name
            try:
                sha = hashlib.sha256(read_input(path)).hexdigest()
                if sha not in known:
                    witness = execute(self.ledger.ctx, path, max(1, int(self.left())))
                    self.ledger.measured(witness)
                    known.add(witness["input_sha256"])
                    sampled += 1
                self.seen.add(identity)
            except FileNotFoundError:
                # Jazzer may replace a corpus file during the directory scan.
                continue

    def tick(self):
        # Obtain parents before the first model measurement, then give existing
        # scripts priority so slow coverage replay cannot starve mutations.
        if not self.ledger.seed_hashes():
            self.sample()
        for _ in range(self.cfg.context_mutator_batch):
            if self.left() < 15 or not (pair := mutation_pair(self.ledger)):
                break
            run_mutation(self.ledger.ctx, self.ledger, *pair, self.command, max(1, int(self.left())))
        if self.conditions:
            from fbv3.directed.conditions import reconcile
            reconcile(self.ledger, jvm=True)
        if self.left() >= 15:
            self.sample()

    def work(self):
        while self.left() >= 15:
            started = time.monotonic()
            self.tick_deadline = min(self.deadline, started + self.cfg.context_slice_s)
            try:
                self.tick()
                self.error = ""
            except Exception as exc:
                self.errors += 1
                self.error = str(exc)
                log.warning("JVM context guidance: %s", exc)
            self.seconds += time.monotonic() - started
            self.tick_deadline = self.deadline
            pause = max(self.cfg.context_interval_s,
                self.seconds / self.cfg.context_wall_share - (time.monotonic() - self.started))
            if self.stop.wait(min(pause, self.left())):
                break

    def start(self):
        self.thread = threading.Thread(target=self.work, daemon=True, name="jvm-context")
        self.thread.start()

    def finish(self):
        self.stop.set()
        if self.thread is not None:
            self.thread.join()
        if self.conditions:
            from fbv3.directed.conditions import reconcile
            reconcile(self.ledger, jvm=True)
        return {**self.ledger.summary(), **({"condition_queue": self.conditions.summary()} if self.conditions else {}),
                "worker_seconds": round(self.seconds, 2),
                "worker_wall_share": self.cfg.context_wall_share,
                "worker_stopped": self.thread is None or not self.thread.is_alive(),
                "measurement_errors": self.errors, "error": self.error}
