"""Runtime cooperation between measured corpus, agent mutators and fuzzers."""

from __future__ import annotations

import json
import logging
import os
import random
import re
import shutil
import stat
import threading
import time
import uuid
from collections import deque
from pathlib import Path

from fbv3.directed.context import (ContextStore, MAX_INPUT, INFRASTRUCTURE_RETRIES,
                                  INFRASTRUCTURE_RETRY_SECONDS, canonical, digest, file_digest, read_input)
from fbv3.files import atomic_text
from fbv3.fuzz import seed_coverage, signature
from fbv3.fuzz.fuzzer import ASAN_OPTIONS, UBSAN_OPTIONS, NOT_A_BUG_CLASSES, CONTEXT_EVENT
from fbv3.fuzz.replay_status import failure_reason

logger = logging.getLogger(__name__)
MAX_SAMPLE_CANDIDATES = 16384


def _corpus_bytes(path: Path) -> bytes:
    """Bound the opened file even if an engine replaces it after enumeration."""
    return read_input(path)


def weighted_locations(contexts):
    """Repeated descriptions of a measured location do not increase its weight."""
    selected = {}
    for context in contexts:
        locations = [(context["location"], {"sink":8, "key_condition":4, "path":1}[context["kind"]])]
        locations.extend((location, 1) for location in context.get("call_path", []))
        for location, weight in locations:
            key = (seed_coverage.source_name(location["file"]), int(location["line"]))
            selected[key] = max(weight, selected.get(key, 0))
    return [({"file":name, "line":line}, weight) for (name, line), weight in sorted(selected.items())]


class RuntimeGuidance:
    def __init__(self, run):
        self.run, self.ws = run, run.ws
        source = {}
        try:
            source = json.loads((Path(run.store.run_dir) / "results/source.json").read_text())
        except (OSError, ValueError):
            pass
        if not source.get("source_content_sha256"):
            from fbv3.provenance import source_fingerprint
            source["source_content_sha256"] = source_fingerprint(run.src_dir, deadline=run._deadline)
        legacy = {"format": "fbv3-context-v1", "source": source.get("source_content_sha256"),
            "source_commit": source.get("source_commit", ""), "binary": run.lg.binary,
            "sanitizer": run.lg.sanitizer, "sanitizer_sha256": file_digest(self.ws.path("out/address") / run.lg.binary),
            "coverage_sha256": file_digest(self.ws.path("out/coverage") / run.lg.binary),
            "harness_sha256": digest(canonical(run._harness_src).encode())}
        builds = run._runtime_identity["builds"]
        self.manifest = {**legacy, "format":"fbv3-context-v2",
            "sanitizer_runtime_sha256":builds["address"]["runtime_sha256"],
            "coverage_runtime_sha256":builds["coverage"]["runtime_sha256"]}
        self.store = ContextStore(self.ws.root, digest(canonical(self.manifest).encode()))
        if run.task.parent_run_dir:
            previous = Path(run.task.parent_run_dir) / "lg" / run.lg.name
            restored = self.store.restore_from(previous, deadline=run._deadline, stopped=run.stop_flag)
            if not restored:
                restored = self.store.restore_from(previous, previous_identity=digest(canonical(legacy).encode()),
                    manifest=self.manifest, deadline=run._deadline, stopped=run.stop_flag)
            if restored:
                run.store.emit("context_restored", lg=run.lg.name, identity=self.store.identity)
        self.store.initialize(self.manifest)
        from fbv3.directed.conditions import ConditionQueue
        self.conditions = ConditionQueue(self.store.path, self.store.identity).initialize()
        from fbv3.fuzz.isolated_coverage import IsolatedCoverage
        self.measurement_ws = IsolatedCoverage.from_workspace(self.ws,
            memory_mb=run.task.limits.ws_memory_mb, cpus=run.task.limits.ws_cpus,
            pids=run.task.limits.ws_pids)
        from fbv3.build.context_engine import available, afl_available
        self.native_available = available(self.ws.path("out/address") / run.lg.binary)
        self.afl_available = afl_available(self.ws.path("out/address"))
        from fbv3.fuzz.fuzzer import is_afl_target
        self.afl_target = is_afl_target(self.ws.path("out/address"), run.lg.binary)
        if self.afl_target:
            from fbv3.build.afl_context import prepare
            try:
                native_afl = prepare(self.store.root, run.task.builder_image or run.task.integrate.base_image,
                    run_id=run.run_id, timeout_s=max(1, min(60, int(run._left()))))
                self.afl_available |= native_afl
                run.store.emit("context_afl_adapter", lg=run.lg.name, native=native_afl,
                               available=self.afl_available)
            except (OSError, RuntimeError, ValueError) as exc:
                logger.warning("%s: AFL context adapter: %s", run.lg.name, exc)
        self.stop = threading.Event()
        self.thread = None
        self._seen: dict[str, tuple] = {}
        self._measurement_retries: dict[str, tuple] = {}
        self._measurement_errors = 0
        self._sample_newest = True
        self._sample_scan = None
        self._sample_candidates = {}
        self._random = random.Random(0)
        self._seconds = 0.0
        self._error = ""
        self._started = time.monotonic()
        self._tick_deadline = float("inf")

    def start(self):
        self.thread = threading.Thread(target=self._work, daemon=True, name="context-" + self.run.lg.name)
        self.thread.start()

    def stop_work(self):
        self.stop.set()
        if self.thread:
            self.thread.join()
        scan = getattr(self, "_sample_scan", None)
        if scan is not None:
            scan.close()
            self._sample_scan = None

    def finish(self):
        self.stop_work()
        if getattr(self, "conditions", None):
            from fbv3.directed.conditions import reconcile
            reconcile(self.store)
        logs = [f.log.read_text(errors="replace") for f in self.run._fuzzers if f.log.is_file()]
        selected = set()
        for fuzzer in self.run._fuzzers:
            for name in (CONTEXT_EVENT, ".fbv3-context-native"):
                event = fuzzer.spec.crashes / name
                if not event.is_file():
                    continue
                with event.open() as stream:
                    for line in stream:
                        sha = line.strip()
                        if re.fullmatch(r"[0-9a-f]{64}", sha) and self.store.input_path(sha).is_file():
                            selected.add(sha)
        mode = ("afl_active" if self.afl_target and (selected or any("FBV3_CONTEXT_AFL active" in log for log in logs)) else
                "native_active" if selected or any("FBV3_CONTEXT_NATIVE active" in log for log in logs) else
                "native_available" if self.native_available else "afl_available" if self.afl_available else "corpus_worker")
        destination = Path(self.run.store.run_dir) / "results/context" / self.run.lg.name
        try:
            evidence = {**self.store.publish(destination, selected),
                        "evidence": destination.relative_to(self.run.store.run_dir).as_posix()}
        except Exception as exc:
            self._error = "context evidence publication failed: " + str(exc)
            logger.error("%s: %s", self.run.lg.name, self._error)
            evidence = {**self.store.summary(), "evidence_error": self._error}
        return {**evidence, **({"condition_queue": self.conditions.summary()} if getattr(self, "conditions", None) else {}),
                "worker_seconds": round(self._seconds, 2), "error": self._error,
                "worker_wall_share": self.run.cfg.context_wall_share,
                "measurement_errors": self._measurement_errors,
                "measurement_retry_exhausted": sum(item[1] >= INFRASTRUCTURE_RETRIES
                                                    for item in self._measurement_retries.values()),
                "worker_stopped": self.thread is None or not self.thread.is_alive(),
                "engine_scheduling": mode, "engine_selected_seeds": sorted(selected)}

    def _publish_schedule(self):
        contexts = self.store.contexts()
        ranked = []
        seeds = {seed["hash"]:seed for seed in self.store.seeds(limit=4000, lines_only=True)} if contexts else {}
        # A useful context may cite an input older than the recent corpus window.
        for context in contexts:
            if (sha := context.get("seed_sha256")) and sha not in seeds:
                if (seed := self.store.seed(sha)) is not None:
                    seeds[sha] = seed
        locations = weighted_locations(contexts)
        for seed in seeds.values():
            weight = 1 + sum(w for loc, w in locations if seed_coverage.location_hit(seed["evidence"], loc))
            if weight > 1:
                ranked.append((min(weight, 65536), seed["hash"]))
        selected = sorted(ranked, reverse=True)[:128]
        if self.afl_available:
            from fbv3.build.afl_context import selection_hash
            rows = []
            for weight, sha in selected:
                data = _corpus_bytes(self.store.input_path(sha))
                if digest(data) != sha:
                    raise ValueError("context scheduling input no longer matches its recorded identity")
                rows.append(f"{weight} {selection_hash(data):x} {len(data)}\n")
            atomic_text(self.store.root / "energy.tsv", "".join(rows))
        atomic_text(self.store.root / "seeds.tsv", "".join(f"{weight} {sha}\n" for weight, sha in selected))

    def _left(self):
        return 0 if self.stop.is_set() else min(self.run._left(), self._tick_deadline - time.monotonic())

    def measure(self, data):
        from fbv3.budget import remaining_timeout
        from fbv3.fuzz.runtime_identity import verify
        sha = self.store.stage_input(data)
        prior = self.store.seed(sha)
        if prior:
            return {**prior, "new_features": 0}
        binary = "/ws/out/coverage/" + self.run.lg.binary
        deadline = time.monotonic() + max(0,min(40,self._left()))
        arguments = {"binary_sha256":self.manifest["coverage_sha256"],
            "runtime_sha256":self.manifest.get("coverage_runtime_sha256", ""),
            "deadline":deadline, "label":"coverage"}
        runtime = verify(self.ws.to_host(binary).parent,self.run.lg.binary,**arguments)
        result, error = seed_coverage.measure(getattr(self, "measurement_ws", self.ws), binary=binary,
            input_path=self.ws.to_container(self.store.input_path(sha)), expected_input_sha256=sha,
            timeout_s=remaining_timeout(40,deadline))
        if error:
            raise ValueError(error)
        verify(self.ws.to_host(binary).parent,self.run.lg.binary,**arguments)
        result["evidence"]["runtime"] = runtime
        _, added = self.store.add_seed_with_delta(data, result)
        return {**self.store.seed(sha), "new_features": added}

    def _sample(self):
        corpus = self.ws.path("fuzz/global/corpus")
        candidates = getattr(self, "_sample_candidates", None)
        if candidates is None:
            candidates = self._sample_candidates = {}
        entries = getattr(self, "_sample_scan", None)
        if entries is None:
            entries = self._sample_scan = os.scandir(corpus)
        scanned = 0
        try:
            while True:
                # A large live corpus must not turn the replay lane into an
                # unbounded in-memory directory index. Resume this iterator
                # after measurements have made room in the pending window.
                if len(candidates) >= MAX_SAMPLE_CANDIDATES:
                    break
                # Resume this same iterator next slice so a slow mounted
                # filesystem cannot exhaust the whole stage, and later
                # directory entries still advance instead of starving.
                if scanned and scanned % 32 == 0 and self._left() < 10:
                    break
                try:
                    entry = next(entries)
                except StopIteration:
                    entries.close()
                    self._sample_scan = None
                    break
                scanned += 1
                try:
                    info = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                if not stat.S_ISREG(info.st_mode):
                    continue
                stamp = (info.st_size, info.st_mtime_ns, info.st_ctime_ns)
                retry = self._measurement_retries.get(entry.name)
                if retry and retry[0] == stamp and (retry[1] >= INFRASTRUCTURE_RETRIES or retry[2] > time.monotonic()):
                    continue
                if info.st_size <= MAX_INPUT and self._seen.get(entry.name) != stamp:
                    candidates[entry.name] = (info.st_mtime_ns, entry.name, stamp)
        except BaseException:
            entries.close()
            self._sample_scan = None
            raise
        pending = deque(sorted(candidates.values()))
        for _ in range(min(len(pending), self.run.cfg.context_seed_batch)):
            if self._left() < 5:
                break
            newest = getattr(self, "_sample_newest", True)
            _, name, stamp = pending.pop() if newest else pending.popleft()
            candidates.pop(name, None)
            self._sample_newest = not newest
            try:
                self.measure(_corpus_bytes(corpus / name))
            except (OSError, ValueError, RuntimeError) as exc:
                previous = self._measurement_retries.get(name)
                count = previous[1] + 1 if previous and previous[0] == stamp else 1
                self._measurement_retries[name] = (stamp, count,
                    time.monotonic() + INFRASTRUCTURE_RETRY_SECONDS * count)
                self._measurement_errors += 1
                logger.warning("%s: context seed measurement attempt %d: %s", self.run.lg.name, count, exc)
            else:
                self._seen[name] = stamp
                self._measurement_retries.pop(name, None)

    def _select(self, mutator, context, seeds):
        attempted = self.store.attempted_parents(mutator["id"])
        if (witness := context.get("seed_sha256")) and witness not in attempted:
            original = next((seed for seed in seeds if seed["hash"] == witness), None) or self.store.seed(witness)
            if original is not None:
                return original
        available = [s for s in seeds if s["hash"] not in attempted]
        if not available:
            return None
        locations = weighted_locations([context])
        scored = [(seed, 1 + sum(weight for loc, weight in locations
                                if seed_coverage.location_hit(seed["evidence"], loc))) for seed in available]
        interesting = [(seed, score) for seed, score in scored if score > 1]
        choice = self._random.random()
        if choice < 0.25 or not interesting:
            return self._random.choice(available)
        if choice < 0.5:
            return self._random.choice(interesting)[0]
        return self._random.choices([s for s, _ in interesting], [w for _, w in interesting])[0]

    def _execute(self, mutator, context, parent):
        from fbv3.tools.container.mutator_runner import validate_code
        mutator = self.store.mutator(mutator["id"])
        result = {"context_id": mutator["context_id"], "vh_id": context.get("vh_id", "")}
        try:
            validate_code(mutator["body"]["code"])
        except (ValueError, SyntaxError) as exc:
            return {**result, "error": str(exc), "error_kind": "mutator"}
        script = self.store.mutator_script(mutator["id"])
        work = self.ws.path("coverage") / ("mutation-" + uuid.uuid4().hex)
        work.mkdir()
        output = work / "output.bin"
        phase = "mutator_runner"
        try:
            evidence_deadline = time.monotonic() + max(0,self._left())
            parent_path = self.store.verified_input(parent["hash"], deadline=evidence_deadline)
            proc = self.ws.exec(["python3", "-S", "-P", "/opt/fbv3/mutator_runner.py", self.ws.to_container(script),
                self.ws.to_container(parent_path), self.ws.to_container(output)],
                timeout=max(1, min(12, int(self._left()))),
                env={"PYTHONHASHSEED": "0", "PYTHONPATH": "", "PYTHONHOME": ""})
            self.store.verified_input(parent["hash"], deadline=evidence_deadline)
            self.store.mutator_script(mutator["id"])
            try:
                report = json.loads(proc.stdout.decode().strip().splitlines()[-1])
                if not isinstance(report, dict):
                    raise ValueError("runner result must be an object")
            except (ValueError, IndexError):
                return {**result, "error": "mutator did not return a valid runner result",
                        "error_kind": "infrastructure", "phase": phase, "exit_code": proc.returncode}
            result["runner"] = report
            if proc.returncode or report.get("ok") is not True:
                return {**result, "error": report.get("error", "mutator failed"), "error_kind": "mutator"}
            try:
                data = read_input(output)
                if type(report.get("size")) is not int or report["size"] != len(data):
                    raise ValueError("mutator output size differs from its runner result")
            except (OSError, ValueError) as exc:
                return {**result, "error": str(exc), "error_kind": "mutator"}
            child = self.store.stage_input(data)
            result["child_sha256"] = child
            if child == parent["hash"]:
                return {**result, "unchanged": True}
            phase = "sanitizer_replay"
            target = "/ws/out/address/" + self.run.lg.binary
            from fbv3.budget import remaining_timeout
            from fbv3.fuzz.runtime_identity import verify
            deadline = time.monotonic() + max(0,self._left())
            arguments = {"binary_sha256":self.manifest["sanitizer_sha256"],
                "runtime_sha256":self.manifest.get("sanitizer_runtime_sha256", ""),
                "deadline":deadline, "label":"sanitizer"}
            runtime = verify(self.ws.to_host(target).parent,self.run.lg.binary,**arguments)
            input_path = self.ws.to_container(self.store.verified_input(child, deadline=deadline))
            argv = [target, input_path] if self.afl_target else [target, "-runs=1", input_path]
            proc = self.ws.exec(argv,
                timeout=remaining_timeout(self.run.cfg.per_input_timeout_s+5,deadline),
                env={"ASAN_OPTIONS": ASAN_OPTIONS, "UBSAN_OPTIONS": UBSAN_OPTIONS})
            verify(self.ws.to_host(target).parent,self.run.lg.binary,**arguments)
            self.store.verified_input(child, deadline=deadline)
            result["sanitizer_runtime"] = runtime
            text = (proc.stdout + proc.stderr).decode(errors="replace")
            fault = signature.extract_class(text, proc.returncode)
            result.update(exit_code=proc.returncode, crash_class=fault)
            if self.manifest.get("sanitizer_runtime_sha256"):
                from fbv3.fuzz.target_witness import retain_mutation
                result["execution_witness"] = retain_mutation(self.store.root / "execution-witnesses",
                    input_path=self.store.input_path(child), manifest=self.manifest, runtime=runtime,
                    output=text, exit_code=proc.returncode, crash_class=fault,
                    crashed=bool(fault and fault not in NOT_A_BUG_CLASSES),
                    run_id=getattr(self.run,"run_id",""), mutator_id=mutator["id"])
            if fault and fault not in NOT_A_BUG_CLASSES:
                phase = "independent_replay"
                if self.run._monitor is None:
                    raise ValueError("independent crash monitor is unavailable")
                crash = self.run._monitor.handle("context_mutator", self.store.input_path(child),
                    vh_id=context.get("vh_id") or None, replay_deadline=time.monotonic() + self._left())
                result["crashed"] = crash is not None
                if crash:
                    result["crash"] = crash
                else:
                    raise ValueError("independent replay did not confirm the generated fault")
            elif incomplete := failure_reason(text, proc.returncode):
                raise ValueError(incomplete)
            if not proc.returncode:
                phase = "coverage_measurement"
                if self._left() < 5:
                    raise ValueError("context slice ended before coverage measurement")
                measured = self.measure(data)
                result["new_features"] = measured["new_features"]
                result["target_line_newly_reached"] = (seed_coverage.location_hit(measured["evidence"], context["location"])
                    and not seed_coverage.location_hit(parent["evidence"], context["location"]))
                if "branch_goal" in context:
                    before = self.store.branch_observation(parent["hash"], context["location"], context["branch_goal"])
                    after = self.store.branch_observation(child, context["location"], context["branch_goal"])
                    result["target_branch"] = {"goal":after["goal"], "parent_count":before["count"], "child_count":after["count"]}
                    result["target_branch_newly_taken"] = after["taken"] and not before["taken"]
            if (result.get("new_features") or result.get("target_line_newly_reached")
                    or result.get("target_branch_newly_taken") or result.get("crashed")):
                destination = self.run._poc_corpus() if result.get("crashed") else self.ws.path("fuzz/global/corpus")
                destination.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(self.store.input_path(child), destination / ("context-" + child))
                self.run.store.emit("context_gain", lg=self.run.lg.name, mutator=mutator["id"], parent=parent["hash"], **result)
            return result
        except (OSError, ValueError, RuntimeError) as exc:
            return {**result, "error": str(exc), "error_kind": "infrastructure", "phase": phase}
        finally:
            shutil.rmtree(work, ignore_errors=True)

    def tick(self):
        mutators = self.store.mutator_candidates()
        seeds = self.store.seeds(limit=4000, lines_only=True) if mutators else []
        if mutators and not seeds:
            self._sample()
            seeds = self.store.seeds(limit=4000, lines_only=True)
        executed = 0
        for mutator in mutators:
            if self._left() < 15:
                break
            context = self.store.context(mutator["context_id"])
            parent = self._select(mutator, context, seeds)
            if parent is None:
                continue
            try:
                result = self._execute(mutator, context, parent)
            except (OSError, ValueError, RuntimeError) as exc:
                result = {"context_id": mutator["context_id"], "vh_id": context.get("vh_id", ""),
                          "error": str(exc), "error_kind": "infrastructure", "phase": "setup"}
            self.store.record_attempt(mutator["id"], parent["hash"], result)
            executed += 1
            if executed >= self.run.cfg.context_mutator_batch:
                break
        if getattr(self, "conditions", None):
            from fbv3.directed.conditions import reconcile
            reconcile(self.store)
        if self._left() >= 10:
            self._sample()
        self._publish_schedule()

    def _work(self):
        while not self.stop.is_set() and self.run._left() >= 15:
            started = time.monotonic()
            self._tick_deadline = started + self.run.cfg.context_slice_s
            try:
                self.tick()
                self._error = ""
            except Exception as exc:
                self._error = str(exc)
                logger.warning("%s: context guidance: %s", self.run.lg.name, exc)
            self._seconds += time.monotonic() - started
            self._tick_deadline = float("inf")
            # Keep the extra replay lane within its configured long-term share.
            pause = max(self.run.cfg.context_interval_s,
                        self._seconds / self.run.cfg.context_wall_share - (time.monotonic() - self._started))
            if self.stop.wait(min(pause, max(0, self._left()))):
                break
