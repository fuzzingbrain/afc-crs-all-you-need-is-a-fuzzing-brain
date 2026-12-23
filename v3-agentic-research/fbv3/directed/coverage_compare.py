"""Measure concurrent coverage changes separately from isolated seed replays."""
from __future__ import annotations

import hashlib
import json
import logging
import os
import tempfile
import time
from pathlib import Path

from fbv3.files import atomic_text
from fbv3.fuzz import coverage

logger = logging.getLogger(__name__)


def reached(state):
    # Use the same identity as the frontier scheduler. Two static functions
    # with the same spelling in different translation units are distinct.
    return {(row[0], row[1]) for row in state if row[2]}


def branch_hits(rows):
    return frozenset((r.name, r.file, *loc) for r in rows for loc in r.covered_branch_locations)


def branch_names(keys):
    return [dict(name=name, file=file, line=line, column=column, end_line=end, end_column=last,
                 side="false" if direction else "true")
            for name, file, line, column, end, last, direction in sorted(keys)]


def names(keys):
    return [{"name": name, "file": file} for name, file in sorted(keys)]


def growth(before, after, total):
    delta = after - before
    return {"before": before, "after": after, "total": total, "delta": delta,
            "relative_pct": round(100 * delta / before, 2) if before else None,
            "percentage_points": round(100 * delta / total, 2) if total else None}


def change(before, after):
    union = coverage.exploration_union(before, after)
    old, new = reached(before), reached(union)
    result = {"functions": growth(len(old), len(new), len(union)), "newly_covered": names(new - old)}
    for label, index in (("regions", 3), ("branches", 4)):
        result[label] = {"before": sum(r[index] for r in before), "after": sum(r[index] for r in union)}
        result[label]["delta"] = result[label]["after"] - result[label]["before"]
    return result


class Breakthroughs:
    """Lightweight history per harness. A time window alone does not establish causation."""

    def __init__(self, ws, harness, store):
        self.ws, self.harness, self.store = ws, harness, store
        self.records = []
        self.inputs = {}
        self.branches = frozenset()
        self.before_branches = None
        self.measured_at = None
        self.before_time = None

    def observe(self, rows):
        self.branches |= branch_hits(rows)
        self.measured_at = time.time()

    def begin(self):
        self.before_branches = self.branches
        self.before_time = self.measured_at

    def seeds(self, session, role, seeds):
        for seed in seeds:
            filename = seed.get("corpus")
            if filename and Path(filename).name == filename and seed.get("sha1"):
                self.inputs[filename] = (session, role, seed["sha1"])

    def submitted(self, session, started, count, kind="frontier"):
        rec = dict(number=len(self.records) + 1, session=session, kind=kind, started_at=started,
                   submitted_at=time.time(), seed_count=count, status="pending")
        rec["before_measured_at"] = self.before_time
        self.records.append(rec)
        self.save()
        self.store.emit("breaker_submitted", harness=self.harness, **rec)
        return rec

    def measured(self, session, before, after, gained):
        rec = next((x for x in reversed(self.records) if x["session"] == session and x["status"] == "pending"), None)
        if rec is None:
            return
        rec.update(change(before, after), measured_at=time.time(), gained=gained, status="measured")
        if self.before_branches is not None:
            rec["new_branches"] = branch_names(self.branches - self.before_branches)
            if rec["new_branches"]:
                rec["gained"] = True
            self.before_branches = None
        self.store.emit("breaker_measurement", harness=self.harness, **rec)
        self.save()

    def save(self):
        try:
            atomic_text(self.ws.path("coverage/breakthroughs.json"), json.dumps(self.records, indent=2) + "\n")
        except OSError as exc:
            logger.warning("%s: cannot persist breaker history: %s", self.harness, exc)

    def compare(self, binary, project, left, baseline=None):
        results = {}
        try:
            if not self.inputs and not baseline:
                return results
            with tempfile.TemporaryDirectory(dir=self.ws.path("coverage"), prefix="compare-") as temp:
                self._compare(Path(temp), binary, project, left, baseline, results)
        except (OSError, ValueError, RuntimeError) as exc:
            # An optional replay must not discard a successful final measurement.
            logger.warning("%s: coverage comparison unavailable: %s", self.harness, exc)
            results["error"] = str(exc)
        finally:
            if self.records:
                self.save()
        return results

    def _compare(self, root, binary, project, left, baseline, results):
        global_corpus = self.ws.path("fuzz/global/corpus")
        other, direct = root / "other", root / "direct"
        other.mkdir()
        direct.mkdir()
        sessions = {}
        for path in global_corpus.iterdir():
            if left() <= 1:
                raise RuntimeError("coverage comparison budget exhausted")
            if path.is_symlink() or not path.is_file():
                continue
            identity = self.inputs.get(path.name)
            if identity and hashlib.sha1(path.read_bytes()).hexdigest() == identity[2]:
                session, role, digest = identity
                dest = direct / digest
                if not dest.exists():
                    os.link(path, dest)
                if role == "breaker":
                    sessions.setdefault(session, set()).add(digest)
            else:
                os.link(path, other / path.name)

        def replay(path, parts, *, retry=True):
            seconds = int(left() / parts)
            if seconds < 2:
                raise RuntimeError("insufficient time for independent replay")
            rows, meta, error = coverage.isolated_replay(self.ws, coverage_binary=binary,
                corpus_dir=self.ws.to_container(path), timeout_s=seconds)
            if error:
                raise RuntimeError(error[-400:])
            individual = meta.get("individual_replay") or {}
            if (not meta.get("replay_complete") or meta.get("selected") != meta.get("available")
                    or individual.get("timeouts") or individual.get("nonzero_exits")):
                message = f"incomplete replay of {path.parent.name}/{path.name} ({meta.get('replayed')}/{meta.get('available')})"
                if (retry and meta.get("selected") == meta.get("available")
                        and not individual.get("nonzero_exits") and not individual.get("timeouts")
                        and left() >= 5 * parts):
                    self.store.emit("comparison_retry", harness=self.harness, reason=message,
                                    batch=meta.get("batch_replay"))
                    return replay(path, parts, retry=False)
                raise RuntimeError(message)
            rows = project(rows)
            if not rows:
                raise RuntimeError("no project coverage")
            stats = {metric: (sum(getattr(row, metric + "_covered") for row in rows),
                              sum(getattr(row, metric + "_total") for row in rows))
                     for metric in ("branches", "regions")}
            return coverage.exploration_state(rows), meta["available"], stats, branch_hits(rows)

        try:
            if baseline:
                ordinary, n, old, base_hits = replay(baseline, 4 if self.inputs else 2)
                directed, m, new, directed_hits = replay(global_corpus, 3 if self.inputs else 1)
                comparison_result = comparison(ordinary, directed, n, m)
                for metric, (count, total) in old.items():
                    if total and total == new[metric][1]:
                        comparison_result[metric] = growth(count, new[metric][0], total)
                comparison_result["extra_branch_sides"] = len(directed_hits - base_hits)
                comparison_result["missing_branch_sides"] = len(base_hits - directed_hits)
                results["baseline"] = comparison_result
        except (RuntimeError, ValueError, OSError) as exc:
            results["error"] = "baseline: " + str(exc)
        if not sessions and not any(direct.iterdir()):
            if self.inputs:
                results["error"] = "no matching direct agent inputs retained"
            return
        agent = None
        m = 0
        try:
            rest, n, _, other_hits = replay(other, 2)
            agent, m, stats, seed_hits = replay(direct, 1)
            results["seed_replay"] = comparison(rest, coverage.exploration_union(rest, agent), n, n + m)
            results["seed_replay"]["direct_inputs"] = m
            if stats["branches"][1]:
                results["seed_replay"]["branches"] = growth(
                    len(other_hits), len(other_hits | seed_hits), stats["branches"][1])
        except (RuntimeError, ValueError, OSError) as exc:
            results["error"] = (results.get("error", "") + " seed comparison: " + str(exc)).strip()
        for rec in self.records:
            found = {(x["name"], x["file"]) for x in rec.get("newly_covered", ())}
            sources = sessions.get(rec["session"])
            branches = rec.get("new_branches", [])
            if not (found or branches) or not sources:
                continue
            try:
                if len(sources) == m:
                    hit, hits = agent, seed_hits
                else:
                    directory = root / str(rec["number"])
                    directory.mkdir()
                    for digest in sources:
                        os.link(direct / digest, directory / digest)
                    hit, _, _, hits = replay(directory, 1)
            except (RuntimeError, ValueError, OSError) as exc:
                rec["replay_error"] = str(exc)
                continue
            rec["reproduced"] = names(found & reached(hit))
            rec["reproduced_branches"] = [b for b in branches if (
                b["name"], b["file"], b["line"], b["column"], b["end_line"], b["end_column"],
                int(b["side"] == "false")) in hits]
            self.store.emit("breaker_replay", harness=self.harness, session=rec["session"], reproduced=rec["reproduced"],
                            reproduced_branches=rec["reproduced_branches"])


def comparison(first, second, n, m):
    if {(r[0], r[1]) for r in first} != {(r[0], r[1]) for r in second}:
        raise ValueError("coverage maps differ between replays")
    before, after = reached(first), reached(second)
    return {**growth(len(before), len(after), len(first)), "inputs_before": n, "inputs_after": m,
            "newly_covered": names(after - before), "lost": names(before - after)}


def run_control(spec, source, run_id, left, stop):
    """Run only the normal fuzzer, with bounded resources and no live corpus exchange."""
    import shutil
    from fbv3.fuzz.fuzzer import Fuzzer

    if left() < 30:
        return {"error": "insufficient time for two fuzzing windows"}
    try:
        spec.corpus.mkdir(parents=True, exist_ok=True)
        if any(spec.corpus.iterdir()):
            return {"error": "baseline corpus already exists"}
        for path in source.iterdir():
            if left() < 30:
                return {"error": "insufficient time to copy initial corpus"}
            if not path.is_symlink() and path.is_file():
                shutil.copyfile(path, spec.corpus / path.name)
        seconds = int((left() - 4) / 2)
        fuzzer = Fuzzer(spec, run_id=run_id)
        started = time.monotonic()
        try:
            fuzzer.start()
            while time.monotonic() - started < seconds:
                if not fuzzer.running() or stop.is_set():
                    return {"error": "baseline interrupted or fuzzer exited early"}
                stop.wait(min(0.25, max(0.0, seconds - (time.monotonic() - started))))
            if not fuzzer.initialized() or not fuzzer.running():
                return {"error": "baseline fuzzer did not stay active"}
            return {"completed": True, "seconds": seconds, "elapsed_s": round(time.monotonic() - started, 2)}
        finally:
            fuzzer.stop()
    except OSError as exc:
        return {"error": str(exc)}
