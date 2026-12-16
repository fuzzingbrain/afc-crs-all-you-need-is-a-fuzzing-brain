"""Directed seed generation for one logic group (one harness): FBv2, light and agentic.

    seed agent -> global fuzzer
    mapper -> finder (per function) -> verifier -+-> PoC agent -> global corpus
                                                 +-> fp-seed agent -> global corpus
    breaker (frontier) -> global corpus
    coverage refresh -> newly covered functions -> finder

* The seed agent and the mapper run at the same time (libFuzzer reloads its
  corpus live, so seeds arriving later still land): serially they would push
  the first finder back by both their durations.
* One global fuzzer consumes seeds and completed, non-crashing PoC attempts.
  A crash monitor independently reproduces and de-duplicates failures.
* The function queue is the mapper's ranked list, then A: the functions the
  coverage build shows executed, refreshed every ``coverage_interval_s`` as the
  breaker and the fuzzer open up new ground.
* Bug-lane priority: verify and PoC before new finders, fp seeds last. One
  breaker lane keeps growing A. Concurrency is the per-role slots of each LG;
  nothing caps the sessions of the run as a whole.
* VH lifecycle is FBv2's: pending_verify -> verifying -> rejected | pending_poc
  -> generating_poc -> poc_generated | poc_failed. An explicitly linked verifier
  crash can go directly to poc_generated after independent replay.
* A PoC agent's "crashed" counts only once the orchestrator has reproduced the
  crash itself, in the runner image, through the same crash monitor as the
  global fuzzer. An agent cannot promote its own VH.
"""

from __future__ import annotations

import json
import heapq
import logging
import os
import queue
import re
import shutil
import threading
import time
import zipfile
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from fbv3 import exploration, prompts
from fbv3.config import Task
from fbv3.budget import ProviderRefusal
from fbv3.fuzz import coverage, symbols
from fbv3.fuzz.fuzzer import CrashMonitor, Fuzzer, FuzzerSpec, is_afl_target
from fbv3.harness.smoke import parse_stats
from fbv3.runtime.pool import AgentPool
from fbv3.sandbox.workspace import Workspace, copy_runtime_bundle

logger = logging.getLogger(__name__)

PRIO_VERIFY, PRIO_POC, PRIO_NEW_FINDER, PRIO_FINDER, PRIO_FP = 0, 0, 1, 2, 3


def _corpus_count(path: Path) -> int:
    """Count current regular inputs without a separate stat for every path."""
    count = 0
    try:
        with os.scandir(path) as entries:
            for entry in entries:
                try:
                    count += entry.is_file(follow_symlinks=False)
                except OSError:
                    continue
    except (FileNotFoundError, NotADirectoryError):
        return 0
    return count


class _WorkQueue(queue.PriorityQueue):
    def has_priority_before(self, priority: int) -> bool:
        with self.mutex:
            return bool(self.queue and self.queue[0][0] < priority)

    def remove_latest(self, predicate):
        """Atomically remove the last matching pending item, never active work."""
        with self.mutex:
            candidates = [(item[:2], index) for index, item in enumerate(self.queue) if predicate(item)]
            if not candidates:
                return None
            _, index = max(candidates)
            item = self.queue.pop(index)
            heapq.heapify(self.queue)
            self.unfinished_tasks -= 1
            if not self.unfinished_tasks:
                self.all_tasks_done.notify_all()
            self.not_full.notify()
            return item

# The largest share of a directed stage one agent session may take. Four tenths
# leaves room for the chain that follows it: a mapper, then a finder, then the
# verifier that closes the hypothesis it raised.
SESSION_SHARE = 0.4
SAMPLE_S = 15.0
PROGRESS_S = 60.0
# A role's bar is how much time it needs to be worth starting. Guessed from a
# configured timeout it is not a measurement: on libyaml every finder finished
# in 9 to 29 seconds and a flat 150s bar shut the hunt down at 450s of a 600s
# stage -- 127s of the user's budget spent idle to avoid wasting twenty seconds
# of tokens. Once a role has actually run here, its own cost sets its bar.
BAR_FLOOR = 40.0       # below this a session cannot reach its first submit
BAR_SAFETY = 1.5       # start one when the time left covers its measured cost
BAR_SAMPLES = 2        # one session is an anecdote


@dataclass
class LogicGroup:
    """One harness to work on: what the harness stage produced, or a prebuilt."""

    name: str  # slug; the store's `lg`
    binary: str
    asan_out: Path
    coverage_out: Path | None = None
    harness_sources: list[Path] = field(default_factory=list)
    corpus_dirs: list[Path] = field(default_factory=list)
    description: str = ""
    entries: tuple[str, ...] = ()
    sanitizer: str = "address"
    seed_corpus_zip: Path | None = None
    dict_file: str = ""  # container path under /out
    build_recipe: Path | None = None
    harness_root: Path | None = None

    def harness_layout(self) -> dict[str, Path]:
        from fbv3.harness.sources import source_layout
        return source_layout(self.harness_sources, self.harness_root)

    def names(self) -> list[str]:
        """Names that belong to the harness itself, not the library (for signatures)."""
        return list(dict.fromkeys([self.binary, *[p.stem for p in self.harness_sources]]))


def _jsonl(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def _json(path: Path) -> dict:
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return {}


def link_tree(src: Path, dst: Path) -> None:
    """``dst`` as a hard-linked copy of ``src`` (same filesystem), else a real copy.

    The project source is read-only for the agents and can be several GB, so
    each logic group's workspace links it instead of copying it.
    """
    if dst.is_dir() and any(dst.iterdir()):
        return
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.rmtree(dst, ignore_errors=True)
    import os
    def link_or_copy(source, destination):
        try:
            os.link(source, destination)
        except OSError:
            shutil.copy2(source, destination)
        return destination
    shutil.copytree(src, dst, symlinks=True, ignore_dangling_symlinks=True,
                    copy_function=link_or_copy)


class DirectedRun:
    """The directed stage for one logic group. ``run()`` returns its summary."""

    def __init__(self, task: Task, lg: LogicGroup, store, pool: AgentPool, *, run_id: str,
                 lg_root: Path, ws_image: str, runner_image: str, src_dir: Path,
                 llvm_dir: Path | None = None, deadline: float | None = None,
                 stop: threading.Event | None = None,
                 reserve_successor: Callable[[], bool] | None = None):
        self.task, self.lg, self.store, self.pool = task, lg, store, pool
        self.cfg = task.directed
        self.run_id, self.runner_image = run_id, runner_image
        self.src_dir, self.llvm_dir = src_dir, llvm_dir
        from fbv3.policy import generation_context
        self.policy_context = generation_context(task, src_dir)
        from fbv3.program_analysis import context
        self.policy_context += context(Path(store.run_dir))
        source = _json(Path(store.run_dir) / "results/source.json")
        identity = {key: source[key] for key, pattern in (
            ("source_commit", r"(?:[0-9a-f]{40}|[0-9a-f]{64})"), ("source_content_sha256", r"[0-9a-f]{64}"))
            if isinstance(source.get(key), str) and re.fullmatch(pattern, source[key])}
        self._source_identity = identity
        if identity:
            if type(source.get("source_dirty")) is bool:
                identity["source_dirty"] = source["source_dirty"]
            self.policy_context += "\n\n## Frozen source identity\n" + json.dumps(identity, sort_keys=True) + "\n"
        self.ws = Workspace(root=lg_root.resolve(), run_id=run_id)
        self.ws_image = ws_image
        self.stop_flag = stop or threading.Event()
        self._crash_limit = threading.Event()
        self.function_index = self.ws.path("functions/index.json")
        self.index_source, self.index_error = "coverage", ""
        now = time.monotonic()
        self._deadline = now + self.cfg.duration_seconds
        ceilings = [value for value in (deadline, getattr(pool, "deadline", None)) if value is not None]
        self._hard_deadline = min(ceilings) if ceilings else None
        self.ws.deadline = self._hard_deadline
        self._stage_budget = float(self.cfg.duration_seconds)
        if self._hard_deadline is not None:
            self._deadline = min(self._deadline, self._hard_deadline)
            self._stage_budget = min(self._stage_budget, max(0.0, self._hard_deadline - now))
        self._global_fuzzer: Fuzzer | None = None
        self._fuzzer_failed = threading.Event()
        self._fuzzer_errors: list[dict] = []
        self._monitor: CrashMonitor | None = None
        self._afl = False
        self._control = {}
        self._directed_started_at = None
        self._fn_rows: list[coverage.FunctionRow] = []
        self._function_rows_identity = None
        self._ambiguous_functions: set[str] = set()
        self._coverage_state: tuple = ()
        self._coverage_best: tuple = ()
        self._coverage_measurement: dict = {}
        self._coverage_lock = threading.Lock()
        from fbv3.directed.coverage_compare import Breakthroughs
        self.breakthroughs = Breakthroughs(self.ws, self.lg.name, self.store)
        self._breaker_no_progress = 0
        self._last_push_at = float("-inf")
        self._breaker_runs = 0
        self._pending_coverage_push: tuple[str, tuple, float] | None = None
        self._last_coverage_gain = now
        self._last_breaker_analysed = 0
        self._reserve_successor = reserve_successor
        self._handoff: dict = {}
        self._seed_thread = None
        self._flat_sample: float | None = None
        self._baseline_reason = ""
        self._exploration_started = False
        self._exploration_complete = False
        self._queued_fns: set[str] = set()
        self._seen_reachable: set[tuple[str, str]] = set()
        self._analysed_fns: set[str] = set()
        continued = _json(Path(store.run_dir) / "results/continuation.json")
        self._previously_analysed_fns = set((continued.get("completed_functions") or {}).get(lg.name, []))
        self._bugq = _WorkQueue()
        self._seq = 0
        self._lock = threading.Lock()
        self._stop_threads = threading.Event()
        self._t0 = time.monotonic()
        self._harness_src: dict[str, str] = {}
        self._runtime_identity: dict = {}
        self._build_evidence: dict = {}
        self._harness_coverage_files: set[str] = set()
        self._last_progress = float("-inf")
        self._cost: dict[str, list[float]] = {}
        self._grace_used = False
        self._context_guidance = None
        self._context_bootstrapped = False
        self._context_repairs: set[str] = set()
        self._context_repair_cache: tuple[float, dict | None] = (float("-inf"), None)

    # -- time and bookkeeping ----------------------------------------------------------

    def _left(self) -> float:
        if self.stop_flag.is_set() or self._crash_limit.is_set() or self._fuzzer_failed.is_set():
            return 0.0
        return self._deadline - time.monotonic()

    def extend_deadline(self, end: float) -> bool:
        """Give this LG the time no other LG is waiting for.

        Moves the ceiling and the working deadline by the same amount, so the
        reserve for the final coverage export stays in place. A baseline
        comparison keeps its fixed split.
        """
        with self._lock:
            if (self._hard_deadline is None or end <= self._hard_deadline
                    or self.cfg.compare_baseline or self.stop_flag.is_set()):
                return False
            delta = end - self._hard_deadline
            self._hard_deadline = end
            self.ws.deadline = end
            self._deadline += delta
            self._stage_budget += delta
            if self._monitor is not None:
                self._monitor.deadline = self._deadline
        self.store.emit("lg_deadline_extended", lg=self.lg.name, seconds=round(delta, 1))
        logger.info("%s: no LG is waiting for a slot; extending its time by %.0fs", self.lg.name, delta)
        return True

    def _agent_window(self):
        return self._control.get("seconds", self._stage_budget)

    def _budget(self, role: str) -> float:
        """How long one session of this role may run in a stage this long.

        A role's configured timeout is written for a full-length stage. In a
        short one it is a promise the stage cannot keep: the mapper's 1200s puts
        its bar at 400s, so a 600s stage spends everything on the map and starts
        no finder at all -- the user asked for ten minutes and got ten minutes
        of plain fuzzing. No single session may take more than this share of the
        stage, which is also what stopped the seed agent from eating half of it.
        """
        configured = float(self.task.agents.roles[role].timeout_s)
        allowance = self._agent_window() * SESSION_SHARE
        if self.task.agents.roles[role].backend == "local":
            # CPU inference can spend a minute just reading the first prompt.
            # Give a short local hunt one useful analysis instead of repeatedly
            # cutting off two unfinished sessions. Longer hunts retain the
            # ordinary share, and every session still obeys the stage deadline.
            allowance = max(allowance, min(300.0, self._agent_window() * 0.8))
        return min(configured, max(BAR_FLOOR, allowance))

    def _bar(self, role: str) -> float:
        """How much time a session of this role needs to be worth starting.

        The configured bar is a guess, and before the role has run it is the
        only thing available. After that this run's own measurements replace
        it: the 75th percentile of what sessions of this role actually took
        here, with a margin. Measurement can only lower the bar, never raise
        it, so a role that really is slow keeps its protection.
        """
        guess = max(BAR_FLOOR, min(150.0, self._agent_window() / 3.0), self._budget(role) / 3.0)
        with self._lock:
            seen = sorted(self._cost.get(role, ()))
        if len(seen) < BAR_SAMPLES:
            return guess
        p75 = seen[min(len(seen) - 1, int(len(seen) * 0.75))]
        return min(guess, max(BAR_FLOOR, p75 * BAR_SAFETY))

    def _observe(self, role: str, res) -> None:
        """Record what a session of this role cost, for ``_bar``.

        Only a session that ran to its own end measures the role: one the stage
        cut off measures the stage.
        """
        if res.status != "completed" or not res.duration_s:
            return
        with self._lock:
            self._cost.setdefault(role, []).append(float(res.duration_s))

    def _dispatch_bar(self) -> float:
        """The work loop keeps dispatching while *some* role can still start."""
        normal = min(self._bar(r) for r in ("finder", "verifier", "poc", "fp_seed"))
        if self._condition_pending() and not self._bugq.has_priority_before(PRIO_NEW_FINDER):
            return min(normal, BAR_FLOOR + self._context_replay_reserve())
        if ((self._context_first_pass_pending() or self.cfg.breaker_finder_interval and self._context_repair_pending())
                and (self._analysed_fns or self._previously_analysed_fns)
                and not self._bugq.has_priority_before(PRIO_NEW_FINDER)):
            return min(normal, BAR_FLOOR + self._context_replay_reserve())
        return normal

    def _context_first_pass_pending(self) -> bool:
        return bool(self.cfg.breaker and self._context_guidance and not self._context_bootstrapped)

    def _condition_pending(self) -> bool:
        queue = getattr(self._context_guidance, "conditions", None)
        return bool(self.cfg.breaker and queue and queue.pending())

    def _context_repair_pending(self) -> dict | None:
        store = getattr(self._context_guidance, "store", None)
        select = getattr(store, "repair_candidates", None)
        if not self.cfg.breaker or select is None:
            return None
        now = time.monotonic()
        with self._lock:
            checked, cached = self._context_repair_cache
            if now - checked < min(15, max(1, self.cfg.context_interval_s)):
                return cached
            excluded = set(self._context_repairs)
        candidates = select(excluded=excluded, limit=1)
        with self._lock:
            candidate = next((row for row in candidates if row["mutator_id"] not in self._context_repairs), None)
            self._context_repair_cache = (now, candidate)
            return candidate

    def _context_replay_reserve(self) -> float:
        # Give the background worker time to notice and replay a late script.
        return min(45.0, max(15.0, self.cfg.context_interval_s + 15.0))

    def _enough_time(self, role: str) -> bool:
        """Is there enough left for a session of this role to be worth starting?

        The pool clamps a session's timeout to the time remaining, so starting
        one too late does not overrun the stage -- it gets killed mid-work. Two
        live runs lost a breaker at 394s and an fp-seed at 161s that way, each
        having submitted nothing, because both roles submit at the end of their
        reasoning. A third of the role's own budget is the bar.
        """
        return self._left() >= self._bar(role)

    def _enqueue(self, priority: int, fn, *args) -> None:
        with self._lock:
            self._seq += 1
            self._bugq.put((priority, self._seq, fn, args))

    def _ctx(self, **extra) -> dict:
        return {
            "container": self.ws.container, "ws_root": str(self.ws.root), "run_id": self.run_id,
            "source_identity": self._source_identity,
            "build_evidence": self._build_evidence,
            "target_bin": "/ws/out/address/" + self.lg.binary,
            "coverage_bin": "/ws/out/coverage/" + self.lg.binary,
            "union_corpus": "/ws/fuzz/global/corpus",
            "function_index": str(self.function_index),
            "function_index_source": self.index_source, "coverage_interval_s": self.cfg.coverage_interval_s,
            "harness_files": sorted(set(self._harness_src) | self._harness_coverage_files),
            "harness_names": self.lg.names(), "project": self.task.project,
            "seed_corpus": str(self.ws.path("fuzz/global/corpus")),
            "probe_memory_mb": self.task.limits.ws_memory_mb, "probe_cpus": self.task.limits.ws_cpus,
            "probe_pids": self.task.limits.ws_pids,
            **({"context_identity": self._context_guidance.store.identity,
                "context_coverage_image": getattr(getattr(self._context_guidance, "measurement_ws", None), "image", "")}
               if self._context_guidance else {}),
            **extra,
        }

    def _session(self, role: str, *, system: str, task: str, subject: str = "", session_budget: float | None = None, **ctx_extra):
        budget = min(self._budget(role), session_budget) if session_budget is not None else self._budget(role)
        minimum = min(self._bar(role), max(BAR_FLOOR, budget / 3)) if session_budget is not None else self._bar(role)
        tools = prompts.ROLE_TOOLS[role]
        if self._context_guidance and role in ("seed", "breaker", "verifier", "poc", "fp_seed"):
            tools += prompts.CONTEXT_TOOLS
            system += prompts.CONTEXT_GUIDANCE
        res = self.pool.run(role, scope="directed", system=system, task=task + self.policy_context,
                            tools=tools, ctx=self._ctx(**ctx_extra),
                            session_root=self.ws.path("sessions"),
                            subject=f"{self.lg.name}/{subject}" if subject else self.lg.name,
                            deadline=self._deadline, min_runtime=minimum,
                            budget_s=budget, cancel_event=self._crash_limit)
        self._observe(role, res)
        return res

    def _prompt(self, role: str, **kw) -> tuple[str, str]:
        return prompts.directed(role, harness_src=self._harness_src, target=self.lg.binary, **kw)

    def _targets_str(self) -> str:
        return ", ".join(self.lg.entries) or self.lg.binary

    def _harvest_crashes(self, result, vh_id: str | None = None) -> list[dict]:
        """Reproduce whatever a session crashed on while it worked.

        Any role can stumble on a crash -- a verifier running a candidate
        input, a breaker probing a frontier target. The orchestrator
        reproduces it itself, so it is recorded with the same signature and
        dedup as the fuzzer's own finds instead of being thrown away with the
        session's scratch space.
        """
        if self._monitor is None or not result.session_id:
            return []
        found = []
        for blob in sorted((result.out_dir / "crashing").glob("*.bin"))[:12]:
            if self._crash_limit.is_set():
                break
            if blob.is_symlink() or not blob.resolve().is_relative_to(self.ws.root):
                continue
            rec = self._monitor.handle(f"{result.role}_agent", blob, vh_id=vh_id)
            if rec is not None:
                found.append(rec)
        return found

    def _record_seeds(self, result, role: str) -> int:
        seeds = _jsonl(result.out_dir / "seeds.jsonl") if result.session_id else []
        self.store.add_seeds(self.lg.name, result.session_id, role, seeds)
        if seeds:
            self.breakthroughs.seeds(result.session_id, role, seeds)
            self._refresh_fuzzer_inputs()
        return len(seeds)

    # -- setup ----------------------------------------------------------------------------

    def _prepare(self) -> None:
        self.ws.layout()
        if self.lg.build_recipe is not None and self.lg.build_recipe.is_file():
            shutil.copy2(self.lg.build_recipe, self.ws.path("build.sh"))
        from fbv3.harness.sources import copy_sources
        layout = copy_sources(self.lg.harness_sources, self.ws.path("harness"), self.lg.harness_root)
        self._harness_src = {name: src.read_text(errors="replace") for name, src in layout.items() if src.is_file()}
        copy_runtime_bundle(self.lg.asan_out, self.ws.path("out/address"), self.lg.binary)
        if self.lg.coverage_out is not None:
            try:
                copy_runtime_bundle(self.lg.coverage_out, self.ws.path("out/coverage"), self.lg.binary)
            except FileNotFoundError:
                logger.warning("%s: the coverage build has no %s", self.lg.name, self.lg.binary)
        from fbv3.fuzz.runtime_identity import record as record_runtime
        self._runtime_identity = record_runtime(self.ws.root, self.lg.binary, deadline=self._deadline)
        from fbv3.build import evidence as build_evidence
        for kind, runtime in self._runtime_identity["builds"].items():
            saved = build_evidence.publish(self.ws.path("out/" + kind),self.lg.binary,
                Path(self.store.run_dir) / "results/builds" / self.lg.name / kind,
                binary_sha=runtime["binary_sha256"],deadline=self._deadline)
            if saved is None:
                continue
            directory = build_evidence.directory(self.ws.path("out/" + kind)) / runtime["binary_sha256"]
            self._build_evidence[kind] = {key:saved[key] for key in
                ("binary_sha256", "builder_image_reference", "sanitizer", "engine", "language")}
            self._build_evidence[kind].update(
                manifest=self.ws.to_container(directory / "manifest.json"),
                build_log=self.ws.to_container(directory / "build.log"),
                recipe=self.ws.to_container(directory / "build.sh") if "build.sh" in saved["files"] else "",
                report_evidence=Path(saved["directory"]).relative_to(self.store.run_dir).as_posix())
        from fbv3.files import atomic_text
        build_info = {"format":"fbv3-session-build-evidence-v1", "builds":self._build_evidence,
            "provided_recipe":"/ws/build.sh" if self.ws.path("build.sh").is_file() else "",
            "note":"Only the listed build records are bound to the executable. An absent record leaves compiler flags unknown."}
        atomic_text(self.ws.path("state/build-evidence.json"),json.dumps(build_info,indent=2)+"\n")
        self.policy_context += "\n\n## Saved build configuration\n" + json.dumps(build_info,sort_keys=True) + "\n"
        if self.llvm_dir is not None and self.llvm_dir.is_dir():
            dest = self.ws.path("out/llvm")
            dest.mkdir(parents=True, exist_ok=True)
            for tool in self.llvm_dir.iterdir():
                if tool.is_file() and not (dest / tool.name).exists():
                    shutil.copy2(tool, dest / tool.name)
        link_tree(self.src_dir, self.ws.path("src"))
        with self.store.working("corpus", f"Import {self.lg.name} seed corpus", target=self.lg.name):
            self._seed_corpus()
        self.ws.start(self.ws_image, memory_mb=self.task.limits.ws_memory_mb,
                      cpus=self.task.limits.ws_cpus, pids=self.task.limits.ws_pids)
        if self.cfg.context_guidance and self.cfg.mode == "directed":
            if not self._has_coverage():
                raise ValueError("runtime context guidance requires the matching coverage build")
            from fbv3.directed.guidance import RuntimeGuidance
            self._context_guidance = RuntimeGuidance(self)

    def _seed_corpus(self) -> None:
        """The corpus starts from the project's own seed corpus when it ships one.

        The workspace copy is the one to read: in a build's /out the sidecar is
        often a symlink to an absolute /out/... path, which resolves only
        inside the container, and copy_runtime_bundle has already followed it.
        """
        corpus = self.ws.path("fuzz/global/corpus")
        corpus.mkdir(parents=True, exist_ok=True)
        from fbv3.fuzz.corpus import import_directories
        from fbv3.fuzz.corpus_history import ImportHistory
        history = ImportHistory(self.ws.root, self.lg.binary)
        for directory in [*map(Path, self.task.directed.corpus_dirs), *self.lg.corpus_dirs]:
            added = import_directories([directory], corpus, observed=history.observe,
                                       deadline=self._deadline, stopped=self.stop_flag)
            self.store.emit("seed_corpus", lg=self.lg.name, inputs=added, source=str(directory))
            logger.info("%s: %d input(s) from %s", self.lg.name, added, directory)
        restored = history.publish()
        if restored:
            self.store.emit("corpus_schedule_continued", lg=self.lg.name, inputs=restored)
            logger.info("%s: retained replay order for %d imported input(s)", self.lg.name, restored)
        name = f"{self.lg.binary}_seed_corpus.zip"
        candidates = [p for p in (self.lg.seed_corpus_zip, self.ws.path("out/address") / name,
                                  self.lg.asan_out / name) if p is not None]
        zip_path = next((p for p in candidates if p.is_file()), None)
        if zip_path is None:
            unresolved = [p for p in candidates if p.is_symlink()]
            if unresolved:
                logger.warning("%s: the seed corpus %s could not be read (a symlink to %s, which only "
                               "resolves in the container)", self.lg.name, unresolved[0],
                               unresolved[0].readlink())
            return
        try:
            added = 0
            with zipfile.ZipFile(zip_path) as zf:
                for i, info in enumerate(zf.infolist()):
                    if info.is_dir() or added >= 2000:
                        continue
                    (corpus / f"projseed-{i:05d}").write_bytes(zf.read(info))
                    added += 1
            logger.info("%s: %d input(s) from the project's seed corpus", self.lg.name, added)
            self.store.emit("seed_corpus", lg=self.lg.name, inputs=added, source=str(zip_path))
        except (zipfile.BadZipFile, OSError) as exc:
            logger.warning("%s: seed corpus %s unreadable: %s", self.lg.name, zip_path, exc)

    def _has_coverage(self) -> bool:
        return (self.ws.path("out/coverage") / self.lg.binary).is_file()

    def _collect_coverage(self, timeout_s: int = 600) -> tuple[list[coverage.FunctionRow], str]:
        if not self._has_coverage():
            return [], "no coverage build"
        remaining = int(self._left())
        if remaining <= 0:
            return [], "stage deadline exhausted"
        until = time.monotonic() + min(timeout_s, remaining)
        if not self._coverage_lock.acquire(timeout=min(timeout_s, remaining)):
            return [], "another coverage measurement used the available time"
        try:
            remaining = min(self._left(), until - time.monotonic())
            if remaining <= 0:
                return [], "stage deadline exhausted while waiting for coverage"
            with self.store.working("coverage", f"Measure {self.lg.name} function coverage", target=self.lg.name):
                rows, error = coverage.collect_functions(
                    self.ws, coverage_binary="/ws/out/coverage/" + self.lg.binary,
                    corpus_dir="/ws/fuzz/global/corpus", timeout_s=max(1, int(remaining)))
            if not error:
                self._coverage_measurement = _json(self.ws.path("coverage/measurement.json"))
            return self._project_functions(rows), error
        finally:
            self._coverage_lock.release()

    def _project_functions(self, rows):
        self._harness_coverage_files.update(coverage.resolve_harness_files(rows, self._harness_src))
        return [row for row in rows if not coverage.is_harness_function(
            row.name, row.file, self._harness_coverage_files)]

    def _accept_coverage(self, rows: list[coverage.FunctionRow]) -> bool:
        state = coverage.exploration_state(rows)
        with self._lock:
            gained = coverage.exploration_gained(self._coverage_best, state)
            if gained:
                self._breaker_no_progress = 0
                self._last_coverage_gain = time.monotonic()
            self.breakthroughs.observe(rows)
            self._coverage_state, self._fn_rows = state, rows
            self._coverage_best = coverage.exploration_union(self._coverage_best, state)
            self._index_function_keys()
        return gained

    @staticmethod
    def _function_file(file: str) -> str:
        return file.replace("\\", "/").removeprefix("/src/").removeprefix("./")

    def _index_function_keys(self) -> None:
        if self._function_rows_identity is self._fn_rows:
            return
        locations: dict[str, str] = {}
        ambiguous = set()
        for row in self._fn_rows:
            file = self._function_file(row.file)
            if locations.setdefault(row.name, file) != file:
                ambiguous.add(row.name)
        self._ambiguous_functions = ambiguous
        # Older runs recorded only a function name. That does not establish
        # which of two file-local definitions was reviewed.
        self._previously_analysed_fns.difference_update(self._ambiguous_functions)
        self._function_rows_identity = self._fn_rows

    def _function_key(self, name: str, file: str = "") -> str:
        self._index_function_keys()
        if name in self._ambiguous_functions:
            return name + "@" + self._function_file(file) if file else ""
        return name

    def _build_function_index(self) -> dict:
        allowance = max(1, min(120, int(max(0, self._left()) * 0.25)))
        logger.info("%s: collecting initial function coverage (up to %ds)", self.lg.name, allowance)
        rows, err = self._collect_coverage(timeout_s=min(self.task.agents.roles["mapper"].timeout_s, allowance))
        if err:
            # No coverage build (a prebuilt target, or the coverage build failed):
            # fall back to the ASan binary's symbols. Linked, not executed, so
            # there is no A set and the mapper's list drives the queue.
            logger.warning("%s: coverage index unavailable (%s); using the binary's symbols",
                           self.lg.name, err)
            rows, sym_err = (symbols.linked_functions(self.ws, binary="/ws/out/address/" + self.lg.binary,
                timeout_s=max(1, min(60, int(self._left() * 0.25)))) if self._left() > 0 else
                ([], "stage deadline exhausted"))
            if sym_err:
                logger.warning("%s: symbol index also unavailable: %s", self.lg.name, sym_err)
            self.store.emit("function_index", lg=self.lg.name, source="symbols", functions=len(rows),
                            coverage_error=err, symbol_error=sym_err or None)
            self.index_source = "symbols" if rows else "none"
            self.index_error = sym_err or err
        rows = self._project_functions(rows)
        self._accept_coverage(rows)
        logger.info("%s: indexed %d functions from %s", self.lg.name, len(rows), self.index_source)
        coverage.write_index(rows, self.function_index)
        return coverage.snapshot(rows, self.ws.path("coverage/snapshot_initial.json"))

    # -- fuzzers ----------------------------------------------------------------------------

    def _spec(self, name: str, fork: int) -> FuzzerSpec:
        return FuzzerSpec(
            name=f"{self.lg.name}-{name}", image=self.runner_image, build_out=self.ws.path("out/address"),
            binary=self.lg.binary, corpus=self.ws.path(f"fuzz/{name}/corpus"),
            crashes=self.ws.path(f"fuzz/{name}/crashes"), fork=fork, rss_limit_mb=self.cfg.rss_limit_mb,
            per_input_timeout_s=self.cfg.per_input_timeout_s,
            max_len=self.cfg.libfuzzer_max_len,
            engine="afl" if self._afl else "libfuzzer", sanitizer=self.lg.sanitizer,
            memory_mb=self.cfg.fuzzer_memory_mb, cpus=self.cfg.fuzzer_cpus, dict_file=self.lg.dict_file,
            context_dir=self._context_guidance.store.root if self._context_guidance and
                (self._context_guidance.afl_available if self._afl else self._context_guidance.native_available) else None)

    def _detect_engine(self) -> bool:
        self._afl = is_afl_target(self.ws.path("out/address"), self.lg.binary)
        return self._afl

    def _run_control(self) -> None:
        """Use a private copy of the original inputs before any agent or fuzzer writes to them."""
        from fbv3.directed.coverage_compare import run_control
        spec = self._spec("baseline", self.cfg.global_fork)
        spec.context_dir = None
        with self.store.working("baseline", f"Measure plain fuzzing for {self.lg.name}", target=self.lg.name):
            self._control = run_control(spec, self.ws.path("fuzz/global/corpus"), self.run_id,
                                        self._left, self.stop_flag)
        self.store.emit("coverage_control", lg=self.lg.name, **self._control)

    def _start_global_fuzzer(self) -> None:
        if self._afl:
            logger.info("%s: %s is an AFL build; driving it with /out/afl-fuzz", self.lg.name, self.lg.binary)
        self._monitor = CrashMonitor(
            lg=self.lg.name, store=self.store, image=self.runner_image,
            build_out=self.ws.path("out/address"), binary=self.lg.binary, harness_names=self.lg.names(),
            save_dir=self.ws.path("crashes"), run_id=self.run_id, afl=self._afl, on_new=self._on_crash,
            deadline=self._deadline, stopped=self.stop_flag,
            raw_dir=self.ws.root.parent.parent / "results/raw-crashes" / self.lg.name)
        glob = Fuzzer(self._spec("global", self.cfg.global_fork), run_id=self.run_id,
                      on_exit=self._on_fuzzer_exit)
        glob.start()
        self._global_fuzzer = glob
        self._monitor.watch("global", glob.spec.crashes)
        self._monitor.start()

    def _wait_for_fuzzing(self) -> bool:
        while self._global_fuzzer and self._left() > 0:
            if self._global_fuzzer.initialized():
                return True
            self.stop_flag.wait(min(0.1, max(0.0, self._left())))
        return self._crash_limit.is_set()

    def _on_fuzzer_exit(self, failure: dict) -> None:
        if self.stop_flag.is_set() or self._crash_limit.is_set():
            return
        with self._lock:
            self._fuzzer_errors.append(failure)
            self._fuzzer_failed.set()
        logger.error("%s: %s (exit %s); log: %s", self.lg.name, failure["reason"],
                     failure["exit_code"], failure["log"])
        self.store.emit("fuzzer_failed", lg=self.lg.name, **failure)

    def _on_crash(self, rec: dict) -> None:
        if self.cfg.stop_on_crashes and self._monitor and \
                self._monitor.new_crashes >= self.cfg.stop_on_crashes:
            with self._lock:
                if self._crash_limit.is_set():
                    return
                self._crash_limit.set()
            logger.info("%s: %d distinct crashes found; stopping the stage", self.lg.name,
                        self._monitor.new_crashes)
            self._monitor.request_stop(drain=False)
            if fuzzer := self._global_fuzzer:
                try:
                    fuzzer.stop()
                except Exception as exc:  # noqa: BLE001 -- final cleanup will retry
                    logger.warning("%s: stopping fuzzer after crash limit: %s", self.lg.name, exc)

    def _refresh_fuzzer_inputs(self) -> None:
        if self._left() < 10:
            return
        if fuzzer := self._global_fuzzer:
            try:
                changed = fuzzer.refresh_inputs(deadline=self._deadline, stopped=self.stop_flag)
            except Exception as exc:  # noqa: BLE001 -- an unavailable engine makes the run incomplete
                self._on_fuzzer_exit({"name": fuzzer.spec.name, "exit_code": -1,
                    "reason": "could not refresh the fuzzer input limit: " + str(exc), "log": str(fuzzer.log)})
                return
            if changed:
                logger.info("%s: restarted %s with a %d-byte input limit for a new %d-byte seed",
                            self.lg.name, fuzzer.spec.name, changed["input_limit"], changed["largest_input"])
                self.store.emit("fuzzer_input_limit", lg=self.lg.name, name=fuzzer.spec.name, **changed)

    def _sampler(self) -> None:
        """Sample cheap engine counters without waiting for LLVM corpus replay."""
        self._grace_used = False
        while not self._stop_threads.wait(SAMPLE_S):
            try:
                self._refresh_fuzzer_inputs()
                self._sample_once()
            except Exception as exc:  # noqa: BLE001
                logger.debug("%s: coverage sample failed: %s", self.lg.name, exc)
            try:
                self._progress()
            except Exception as exc:  # noqa: BLE001
                logger.debug("%s: progress line failed: %s", self.lg.name, exc)

    def _progress(self) -> None:
        """Where the stage is, once a minute.

        A thirteen-minute run printed six lines, four of them in its first
        minute. Everything it did was in the database and nothing was on the
        screen, which is how a working stage looks identical to a stalled one.
        """
        self._save_progress()
        if time.monotonic() - self._last_progress < PROGRESS_S:
            return
        self._last_progress = time.monotonic()
        vhs = self.store.vhs(self.lg.name)
        open_vhs = sum(1 for v in vhs if v["status"] in ("pending_verify", "verifying",
                                                         "pending_poc", "generating_poc"))
        left = self._left()
        from fbv3.display import time_progress
        logger.info("%s: time %s | %d/%d functions, %d VH (%d open), %d PoC, %d crash, %dm%02ds left%s",
                    self.lg.name, time_progress(left, self._stage_budget), len(self._analysed_fns), len(self._queued_fns), len(vhs), open_vhs,
                    sum(1 for v in vhs if v["poc_status"] == "crashed"),
                    self._monitor.new_crashes if self._monitor else 0,
                    int(max(0.0, left)) // 60, int(max(0.0, left)) % 60,
                    f" ({len(self._previously_analysed_fns)} prior analyses reused)" if self._previously_analysed_fns else "")

    def _save_progress(self, *, final: dict | None = None) -> None:
        rows = self._fn_rows
        measured = {"functions_total": len(rows),
                    "functions_covered": sum(row.execution_count > 0 for row in rows),
                    "branches_total": sum(row.branches_total for row in rows),
                    "branches_covered": sum(row.branches_covered for row in rows),
                    "expanded_functions_measured": sum(row.expansions_measured for row in rows),
                    "expanded_branches_total": sum(row.expanded_branches_total for row in rows),
                    "expanded_branches_covered": sum(row.expanded_branches_covered for row in rows)}
        value = {"lg": self.lg.name, "functions_analysed": len(self._analysed_fns),
                 "runtime_identity": self._runtime_identity,
                 "build_evidence": self._build_evidence,
                 "functions_reused": len(self._previously_analysed_fns), "functions_queued": len(self._queued_fns),
                 "exploration": self._exploration_progress(),
                 "coverage_initial": measured,
                 "coverage_current": measured, **(final or {})}
        if self._context_guidance:
            value["context_guidance"] = {**self._context_guidance.store.summary(), **value.get("context_guidance", {})}
        self.store._x("INSERT OR REPLACE INTO run_metadata(key,value) VALUES (?,?)",
                      ("progress:lg:" + self.lg.name, json.dumps(value)))

    def _exploration_progress(self) -> dict:
        repair = self._context_repair_pending()
        with self._lock:
            state = ("completed" if self._exploration_complete else
                     "preparing" if not self._exploration_started else
                     "baseline" if self._baseline_reason or self.cfg.mode != "directed" else
                     "disabled" if not self.cfg.breaker else
                     "no_coverage" if self.index_source != "coverage" else
                     "measuring" if self._pending_coverage_push is not None else
                     "paused" if self.cfg.breaker_stagnant_rounds and
                         self._breaker_no_progress >= self.cfg.breaker_stagnant_rounds and repair is None else "ready")
            return {"mode": self.cfg.mode, "coverage_agent": state,
                    "baseline_reason": self._baseline_reason, "coverage_pushes": self._breaker_runs,
                    "stagnant_rounds": self._breaker_no_progress,
                    **({"context_repairs_attempted":len(self._context_repairs),
                        "context_repair_pending":repair["mutator_id"] if repair else ""} if self._context_guidance else {}),
                    "seconds_since_coverage_gain": round(max(0, time.monotonic() - self._last_coverage_gain), 1),
                    "corpus_replay": self._coverage_measurement}

    def _sample_once(self) -> None:
        log, corpus = self.ws.path("fuzz/global/fuzzer.log"), self.ws.path("fuzz/global/corpus")
        rec: dict = {}
        try:
            if log.is_file():
                with log.open("rb") as stream:
                    stream.seek(0, 2)
                    stream.seek(max(0, stream.tell() - 65536))
                    tail = "\n".join(stream.read().decode("utf-8", "replace").splitlines()[-200:])
                rec.update({k: v for k, v in parse_stats(tail, int(SAMPLE_S)).items()
                            if k in ("edges", "features", "exec_s")})
            rec["corpus"] = _corpus_count(corpus)
        except OSError:
            pass
        if self.index_source == "coverage" and self._fn_rows:
            rec["functions_covered"] = sum(row.execution_count > 0 for row in self._fn_rows)
        self.store.add_coverage(self.lg.name, round(time.monotonic() - self._t0, 1), **rec)

    # -- phase A: seeds, then the map --------------------------------------------------------

    def _coverage_plan(self) -> list[dict] | None:
        """Reuse measured execution when setup would repeat saved work."""
        mode = self.cfg.planning_mode
        if self.cfg.mode != "directed" or mode == "model" or not self._fn_rows:
            return None
        corpus = self.ws.path("fuzz/global/corpus")
        have_inputs = corpus.is_dir() and any(path.is_file() for path in corpus.iterdir())
        continuation = bool(self._previously_analysed_fns)
        short_window = self._agent_window() <= 600
        if mode == "auto" and not ((short_window or continuation)
                                    and have_inputs and any(row.execution_count > 0 for row in self._fn_rows)):
            return None
        entries = set(self.lg.entries)
        rows = sorted(self._fn_rows, key=lambda row: (not bool(coverage.function_aliases(row.name) & entries),
                                                       *coverage.exploration_order(row)))
        planned = [{"name": row.name, "file": row.file, "start_line": row.start_line, "end_line": row.end_line,
                    "reason": "selected entry or independently executed function",
                    "coverage": coverage.exploration_evidence(row)}
                   for row in rows if row.execution_count > 0 or coverage.function_aliases(row.name) & entries]
        if not planned:
            return None
        self.store.emit("directed_planning", lg=self.lg.name, source="coverage", functions=len(planned),
                        reason="explicit configuration" if mode == "coverage" else
                               "verified continuation" if continuation else "short single-agent window")
        logger.info("%s: using the existing corpus and coverage plan; %d function(s), no seed/mapper setup",
                    self.lg.name, len(planned))
        return planned[:self.cfg.phase1_max_functions]

    def _seed_in_background(self) -> None:
        """Run the seed agent off the main thread, swallowing nothing silently."""
        try:
            self._seed_agent()
        except Exception as exc:  # noqa: BLE001
            logger.warning("%s: the seed agent failed: %s", self.lg.name, exc)

    def _seed_agent(self) -> None:
        system, task = self._prompt("seed", lg=self.lg.name, targets=self._targets_str(),
                                    description=self.lg.description or "(no description given)")
        res = self._session("seed", system=system, task=task, subject="seed")
        self._record_seeds(res, "seed")
        self._harvest_crashes(res)

    def _mapper(self) -> list[dict]:
        system, task = self._prompt("mapper", lg=self.lg.name, targets=self._targets_str(),
                                    description=self.lg.description or "(no description given)",
                                    max_functions=self.cfg.phase1_max_functions)
        if self._previously_analysed_fns:
            task += "\nPreviously completed finder analyses on this compatible saved runtime; prioritize other functions:\n" + ", ".join(sorted(self._previously_analysed_fns))
        res = self._session("mapper", system=system, task=task, subject="mapper")
        return _jsonl(res.out_dir / "functions.jsonl") if res.session_id else []

    def _queue_full(self) -> bool:
        # max_functions == 0 means no limit: only the budget ends the queue.
        return bool(self.cfg.max_functions) and len(self._queued_fns) >= self.cfg.max_functions

    def _fill_queue(self, mapped: list[dict]) -> None:
        """The model's ranked list first, then measured, unexplored function bodies."""
        for fn in mapped:
            if self._queue_full():
                break
            if coverage.is_harness_function(fn["name"], fn.get("file", ""),
                                            set(self._harness_src) | self._harness_coverage_files):
                continue
            if self._claim_function(fn["name"], fn.get("file", "")):
                self._enqueue(PRIO_FINDER, self._finder, fn)
        self._queue_covered()
        self._save_progress()

    def _claim_function(self, name: str, file: str = "", *, fresh: bool = False) -> bool:
        with self._lock:
            key = self._function_key(name, file)
            if not key or key in self._queued_fns or key in self._previously_analysed_fns:
                return False
            if self._queue_full():
                if not fresh:
                    return False
                removed = self._bugq.remove_latest(lambda item: item[0] == PRIO_FINDER and item[2] == self._finder)
                if removed is None:
                    return False
                old = removed[3][0]
                replaced = self._function_key(old["name"], old.get("file", ""))
                self._queued_fns.discard(replaced)
                self.store.emit("finder_replaced", lg=self.lg.name, deferred=replaced, newly_reached=key)
            self._queued_fns.add(key)
            return True

    def _queue_covered(self, reason: str = "covered by the fuzzer", *, fresh: bool = False) -> int:
        added = 0
        rows = sorted(self._fn_rows, key=coverage.exploration_order)
        with self._lock:
            previously_reached = set(self._seen_reachable)
            self._seen_reachable.update((row.name, self._function_file(row.file)) for row in rows if row.execution_count > 0)
        for row in rows:
            if coverage.is_harness_function(row.name, row.file,
                                            set(self._harness_src) | self._harness_coverage_files):
                continue
            if row.execution_count <= 0:
                continue
            if fresh and (row.name, self._function_file(row.file)) in previously_reached:
                continue
            if not fresh and self._queue_full():
                break
            if not self._claim_function(row.name, row.file, fresh=fresh):
                continue
            self._enqueue(PRIO_NEW_FINDER if fresh else PRIO_FINDER, self._finder,
                          {"name": row.name, "file": row.file, "start_line": row.start_line,
                           "end_line": row.end_line, "reason": reason,
                           "coverage": coverage.exploration_evidence(row)})
            added += 1
        if added:
            self._save_progress()
        return added

    def _coverage_refresh(self) -> None:
        """Re-export coverage and queue what the fuzzer has newly reached.

        This thread is phase 2 of the queue: if it dies, the run quietly stops
        growing its own work, so every round is guarded.
        """
        if not self._has_coverage():
            return
        while not self._stop_threads.wait(self.cfg.coverage_interval_s):
            if self._left() <= 0:
                return
            with self._lock:
                self._flat_sample = None
            try:
                measurement_started = time.monotonic()
                rows, err = self._collect_coverage()
            except Exception as exc:  # noqa: BLE001
                logger.warning("%s: coverage refresh failed: %s", self.lg.name, exc)
                continue
            if err:
                logger.info("%s: coverage refresh skipped: %s", self.lg.name, err)
                continue
            gained = self._accept_coverage(rows)
            coverage.write_index(rows, self.function_index)
            added = self._queue_covered("newly covered", fresh=True) if self.cfg.mode == "directed" else 0
            self._resolve_coverage_push(rows, measurement_started, added)
            replay = self._coverage_measurement
            individual = replay.get("individual_replay") or {}
            if (rows and not gained and not added and replay.get("replay_complete")
                    and replay.get("selected") == replay.get("available") and replay.get("selected")
                    and not individual.get("timeouts") and not individual.get("nonzero_exits")):
                with self._lock:
                    self._flat_sample = measurement_started
            self._save_progress()
            if added:
                logger.info("%s: %d newly covered functions queued", self.lg.name, added)
                self.store.emit("coverage_refresh", lg=self.lg.name, new_functions=added,
                                covered=sum(1 for r in rows if r.execution_count > 0))

    # -- the bug lane ---------------------------------------------------------------------

    def _finder(self, fn: dict) -> None:
        if not self._enough_time("finder"):
            return
        system, task = self._prompt(
            "finder", name=fn["name"], file=fn.get("file", ""), start=fn.get("start_line", 0),
            end=fn.get("end_line", 0), call_path=fn.get("call_path") or "(from coverage)",
            reason=fn.get("reason") or "(covered)")
        if fn.get("coverage"):
            from fbv3.fuzz.coverage_source import SourceExpressions
            measured = SourceExpressions(self.src_dir).annotate(fn["coverage"], fn.get("file", ""))
            task += "\nMeasured function-body coverage (missing branches are exploration hints, not proof of a bug):\n" + json.dumps(measured, sort_keys=True)
        with self._lock:
            function_key = self._function_key(fn["name"], fn.get("file", ""))
        res = self._session("finder", system=system, task=task, subject=function_key or fn["name"], function=fn)
        if res.status == "skipped":
            return
        raws = list(_jsonl(res.out_dir / "vhs.jsonl")) if res.session_id else []
        from fbv3.directed.assessment import read as read_assessment
        assessment = read_assessment(res.out_dir / "finder_assessment.json", function=fn["name"]) if res.session_id else {}
        complete = res.status == "completed" and assessment.get("status") == "complete"
        assessment_status = res.status if res.status != "completed" else assessment.get("status", "missing_assessment")
        if complete:
            with self._lock:
                self._analysed_fns.add(function_key or fn["name"])
            self._save_progress()
        else:
            self.store.emit("finder_incomplete", lg=self.lg.name, function=fn["name"],
                            session=res.session_id, status=assessment_status, hypotheses=len(raws),
                            remaining=assessment.get("remaining", ""))
        # 23 functions came back "no bug, and here is why" on libyaml and the
        # log said nothing at all for thirteen minutes. The verdict per
        # function is the stage's actual output, so it is the stage's log.
        scores = ", ".join(f"{float(r.get('finder_score', 0.5)):.2f}" for r in raws)
        logger.info("%s: finder %s -> %s  (%.0fs, %d turns, %d/%d functions)", self.lg.name, fn["name"],
                    (f"{len(raws)} hypothesis(es) at {scores}" if raws else "no bug")
                    if complete else f"incomplete ({assessment_status}); {len(raws)} partial hypothesis(es)",
                    res.duration_s, res.turns, len(self._analysed_fns), len(self._queued_fns))
        for raw in raws:
            score = float(raw.get("finder_score", 0.5))
            vh_id = self.store.create_vh(
                self.lg.name, function_name=raw.get("function_name") or fn["name"],
                function_file=raw.get("function_file") or fn.get("file", ""),
                description=raw.get("description", ""), finder_score=score,
                important_controlflow=raw.get("important_controlflow", ""),
                sink_code=raw.get("sink_code", ""), sink_line=raw.get("sink_line", 0),
                finder_session=res.session_id)
            if score < self.cfg.verify_threshold:
                self.store.move_vh(vh_id, "rejected", session=res.session_id,
                                   reason=f"finder score {score} below the verify threshold")
                continue
            self._enqueue(PRIO_VERIFY, self._verify, vh_id)

    def _verify(self, vh_id: str) -> None:
        if not self._enough_time("verifier"):
            return
        vh = self.store.get_vh(vh_id)
        if not self.store.move_vh(vh_id, "verifying", frm=("pending_verify",), reason="verifier started"):
            return
        system, task = self._prompt(
            "verifier", function_name=vh["function_name"], function_file=vh["function_file"],
            description=vh["description"], controlflow=vh["important_controlflow"] or "(none given)",
            finder_score=vh["finder_score"], sink_code=vh["sink_code"] or "(not given)",
            sink_line=vh["sink_line"])
        if any(vh.get(key) for key in ("evidence", "verification_notes", "poc_guidance")):
            task += ("\n\nPrevious work, retained only as unverified leads. Independently check it against the current "
                     "source, harness, and binary; do not inherit an earlier verdict:\n" +
                     json.dumps({key: vh.get(key) for key in ("evidence", "verification_notes", "poc_guidance")}, indent=2))
        res = self._session("verifier", system=system, task=task, subject=vh["function_name"], vh_id=vh_id)
        reproduced = self._harvest_crashes(res, vh_id)
        verdict = _json(res.out_dir / "verdict.json") if res.session_id else {}
        if not verdict:
            self.store.update_vh(vh_id, verifier_session=res.session_id)
            self.store.move_vh(vh_id, "pending_verify", session=res.session_id,
                               reason=f"the verifier submitted no verdict (session {res.status})")
            return
        score = float(verdict.get("score", 0.0))
        self.store.update_vh(
            vh_id, verifier_session=res.session_id, score=score, evidence=verdict.get("evidence", ""),
            verification_notes=verdict.get("verification_notes", ""),
            poc_guidance=verdict.get("poc_guidance", ""),
            description=verdict.get("description") or vh["description"],
            important_controlflow=verdict.get("important_controlflow") or vh["important_controlflow"])
        claimed = verdict.get("poc_signature")
        crash = next((item for item in reproduced if claimed and item["signature"] == claimed), None)
        if score >= self.cfg.poc_threshold and crash is not None:
            self.store.update_vh(vh_id, poc_status="crashed", poc_blob=crash["artifact"], crash_id=crash["crash_id"])
            self.store.move_vh(vh_id, "poc_generated", session=res.session_id,
                               reason=f"independently reproduced the verifier's claimed PoC {crash['signature']}: {crash['describe']}")
            logger.info("%s: verifier %s -> score %.2f, retained reproduced PoC %s  (%.0fs, %d turns)",
                        self.lg.name, vh["function_name"], score, crash["signature"], res.duration_s, res.turns)
            return
        logger.info("%s: verifier %s -> score %.2f, %s  (%.0fs, %d turns)", self.lg.name,
                    vh["function_name"], score,
                    "PoC next" if score >= self.cfg.poc_threshold else "rejected",
                    res.duration_s, res.turns)
        if score >= self.cfg.poc_threshold:
            self.store.move_vh(vh_id, "pending_poc", session=res.session_id, reason=f"verifier score {score}")
            self._enqueue(PRIO_POC, self._poc, vh_id, 0)
        else:
            self.store.move_vh(vh_id, "rejected", session=res.session_id,
                               reason=f"verifier score {score} below the PoC threshold")
            self._enqueue(PRIO_FP, self._fp_seed, vh_id)

    def _poc(self, vh_id: str, attempt: int) -> None:
        if not self._enough_time("poc"):
            self.store.move_vh(vh_id, "poc_failed", frm=("pending_poc", "generating_poc"),
                               reason="out of time before the PoC attempt")
            return
        vh = self.store.get_vh(vh_id)
        if attempt == 0:
            self.store.move_vh(vh_id, "generating_poc", frm=("pending_poc",), reason="PoC agent started")
        pocs_dir = self.ws.path(f"state/vh/{vh_id}/pocs")
        pocs_dir.mkdir(parents=True, exist_ok=True)
        previous = ""
        if attempt:
            previous = (f"\n## Earlier attempt\nAttempt {attempt} did not produce this VH's crash. Try a "
                        "different shape of input, and use reach_probe to see where it stops.\n")
        system, task = self._prompt(
            "poc", function_name=vh["function_name"], function_file=vh["function_file"],
            description=vh["description"], controlflow=vh["important_controlflow"] or "(none)",
            evidence=vh["evidence"] or "(none)", poc_guidance=vh["poc_guidance"] or "(none)",
            previous=previous)
        res = self._session("poc", system=system, task=task, subject=vh["function_name"], vh_id=vh_id,
                            pocs_dir=str(pocs_dir))
        self.store.update_vh(vh_id, poc_sessions=[*vh["poc_sessions"], res.session_id])
        crash = self._confirm_poc(vh_id, res, pocs_dir)
        self._record_seeds(res, "poc")
        if not crash:
            # Probe and seed tools can find unrelated crashes outside pocs_dir.
            # Preserve these without counting them as proof of this hypothesis.
            self._harvest_crashes(res)
        logger.info("%s: poc %s attempt %d -> %s  (%.0fs, %d turns)", self.lg.name, vh["function_name"],
                    attempt + 1,
                    f"reproduced {crash['describe']}" if crash else "no crash reproduced",
                    res.duration_s, res.turns)
        if crash is not None:
            self.store.update_vh(vh_id, poc_status="crashed", poc_blob=crash["artifact"],
                                 crash_id=crash["crash_id"])
            self.store.move_vh(vh_id, "poc_generated", session=res.session_id,
                               reason=f"reproduced {crash['signature']}: {crash['describe']}")
            return
        if attempt + 1 < self.cfg.max_poc_attempts and self._left() > 200 and not self.stop_flag.is_set():
            self._enqueue(PRIO_POC, self._poc, vh_id, attempt + 1)
        else:
            self.store.move_vh(vh_id, "poc_failed", frm=("generating_poc", "pending_poc"),
                               session=res.session_id, reason="PoC attempts exhausted")

    def _confirm_poc(self, vh_id: str, res, pocs_dir: Path) -> dict | None:
        """Reproduce the agent's candidates ourselves; the agent's claim alone is not a PoC.

        Every candidate is checked, not only the one it submitted, and the
        submitted blob first: a session that ran out of turns after crashing
        still produced a PoC.
        """
        if self._monitor is None or not res.session_id:
            return None
        claimed = _json(res.out_dir / "poc_result.json").get("blob", "")
        blobs: list[Path] = []
        for name in [claimed] + sorted(str(p) for p in pocs_dir.glob("*.bin")):
            if not name:
                continue
            p = Path(name)
            if not p.is_absolute():
                p = pocs_dir / p.name
            elif str(p).startswith("/ws/"):
                try:
                    p = self.ws.to_host(str(p))
                except ValueError:
                    continue
            if (not p.is_symlink() and p.resolve().is_relative_to(self.ws.root)
                    and p.is_file() and p not in blobs):
                blobs.append(p)
        for blob in blobs[:12]:
            rec = self._monitor.handle("poc_agent", blob, vh_id=vh_id)
            if rec is not None:
                return rec
        return None

    def _fp_seed(self, vh_id: str) -> None:
        if self.cfg.mode != "directed" or not self._enough_time("fp_seed"):
            return
        vh = self.store.get_vh(vh_id)
        system, task = self._prompt(
            "fp_seed", function_name=vh["function_name"], description=vh["description"],
            controlflow=vh["important_controlflow"] or "(none)",
            notes=vh["verification_notes"] or "(none)", evidence=vh["evidence"] or "(none)")
        res = self._session("fp_seed", system=system, task=task, subject=vh["function_name"], vh_id=vh_id)
        self.store.update_vh(vh_id, fp_seed_session=res.session_id)
        self._record_seeds(res, "fp_seed")

    def _breaker(self, session_budget: float | None = None) -> None:
        if self._left() < (BAR_FLOOR if session_budget is not None else self._bar("breaker")):
            return
        started = time.time()
        with self._lock:
            before = self._coverage_best
            self.breakthroughs.begin()
        if self._condition_pending():
            from fbv3.directed.conditions import task_prompt
            queue = self._context_guidance.conditions
            budget = session_budget if session_budget is not None else self._budget("breaker")
            item = queue.claim(min(budget, self._left()) + 30)
            if item:
                try:
                    system, _ = self._prompt("breaker", lg=self.lg.name, targets=self._targets_str(),
                                             description=self.lg.description or "(no description given)")
                    result = self._session("breaker", system=system,
                        task=task_prompt(queue, item, self._context_guidance.store.context(item["root_context_id"])),
                        subject="condition/" + item["id"][:12], session_budget=budget,
                        condition_task_id=item["id"], condition_kind=item["kind"],
                        condition_lease_token=item["lease_token"])
                    count = self._record_seeds(result, "breaker")
                    self.breakthroughs.submitted(result.session_id, started, count, kind="condition")
                    self._harvest_crashes(result)
                    queue.release(item["id"], item["lease_token"], "condition session ended without the required submission: " + result.status)
                    self.store.emit("condition_work", lg=self.lg.name, task=item["id"],
                                    session=result.session_id, state=queue.get(item["id"])["state"])
                except BaseException as exc:
                    queue.release(item["id"], item["lease_token"], str(exc))
                    raise
                self._breaker_runs += 1
                with self._lock:
                    self._pending_coverage_push = (result.session_id, before, time.monotonic())
                return
        system, task = self._prompt("breaker", lg=self.lg.name, targets=self._targets_str(),
                                    description=self.lg.description or "(no description given)")
        context_before = self._context_guidance.store.summary() if self._context_guidance else None
        repair = None
        if context_before is not None:
            task += prompts.CONTEXT_BREAKER_TASK
            repair = self._context_repair_pending()
            if repair is not None:
                with self._lock:
                    self._context_repairs.add(repair["mutator_id"])
                    self._context_repair_cache = (float("-inf"), None)
                task += ("\nFirst repair this saved mutator, which paused after repeated code failures. "
                         "Read its complete definition with guidance_status(mutator_id=...), inspect the measured "
                         "failure inputs and context, then submit a corrected replacement for the same context "
                         "with replaces_mutator_id set to the saved mutator ID. "
                         "The previous attempts remain evidence; a replacement needs its own worker replay. "
                         "If the condition cannot be repaired from the available evidence, record the blocker "
                         "with report_attempt and explain it.\n" + json.dumps(repair, ensure_ascii=False))
            previous = self._context_guidance.store.exploration_frontier(limit=3)
            if previous["attempts"]:
                task += ("\nRetained candidate blockers, ranked by measured input coverage. Recheck the live corpus; "
                         "these line facts do not prove execution order or the target condition:\n" +
                         json.dumps(previous, ensure_ascii=False))
        if session_budget is not None:
            task += f"\nThis coverage pass has at most {int(session_budget)} seconds. Choose one reachable frontier and submit useful seeds promptly."
        res = self._session("breaker", system=system, task=task, subject="breaker", session_budget=session_budget)
        count = self._record_seeds(res, "breaker")
        self.breakthroughs.submitted(res.session_id, started, count)
        self._harvest_crashes(res)
        if context_before is not None:
            after = self._context_guidance.store.summary()
            changes = {key + "_added": max(0, after.get(key, 0) - context_before.get(key, 0))
                       for key in ("contexts", "mutators", "exploration_attempts")}
            self.store.emit("context_generation", lg=self.lg.name, session=res.session_id,
                            status=res.status, **({"repair_mutator_id":repair["mutator_id"]} if repair else {}), **changes)
            logger.info("%s: context pass added %d context(s), %d mutator(s), %d exploration report(s)", self.lg.name,
                        changes["contexts_added"], changes["mutators_added"], changes["exploration_attempts_added"])
        if res.status != "completed" or not res.session_id:
            # A provider failure is not a measured inability to improve coverage.
            return
        self._breaker_runs += 1
        if session_budget is not None or self._left() < BAR_FLOOR:
            with self._lock:
                self._pending_coverage_push = (res.session_id, before, time.monotonic())
            self.store.emit("coverage_push_pending", lg=self.lg.name, session=res.session_id)
            return
        rows, error = self._collect_coverage(timeout_s=90)
        if error:
            with self._lock:
                self._pending_coverage_push = (res.session_id, before, time.monotonic())
            return
        self._accept_coverage(rows)
        coverage.write_index(rows, self.function_index)
        added = self._queue_covered("newly reached after a coverage push", fresh=True)
        self._record_coverage_push(res.session_id, before, rows, added)

    def _resolve_coverage_push(self, rows, measurement_started: float, added: int = 0) -> None:
        with self._lock:
            pending = self._pending_coverage_push
            if pending is None or measurement_started < pending[2]:
                return
        try:
            self._record_coverage_push(pending[0], pending[1], rows, added)
        finally:
            with self._lock:
                if self._pending_coverage_push is pending:
                    self._pending_coverage_push = None

    def _record_coverage_push(self, session_id: str, before: tuple, rows, added: int) -> None:
        after = coverage.exploration_state(rows)
        gained = coverage.exploration_gained(before, after)
        with self._lock:
            monitor = self.breakthroughs
            if monitor.before_branches is not None and monitor.branches - monitor.before_branches:
                gained = True
            if self._coverage_state == after:
                self._breaker_no_progress = 0 if gained else self._breaker_no_progress + 1
            stagnant = self._breaker_no_progress
            self._last_push_at = time.monotonic()
        self.breakthroughs.measured(session_id, before, after, gained)
        self.store.emit("coverage_push", lg=self.lg.name, session=session_id,
                        gained=gained, new_functions=added, stagnant_rounds=stagnant)
        if self.cfg.breaker_stagnant_rounds and stagnant == self.cfg.breaker_stagnant_rounds:
            logger.info("%s: %d coverage pushes opened no new code; the breaker keeps retrying with a growing pause",
                        self.lg.name, stagnant)

    # -- the scheduler -------------------------------------------------------------------

    def _try_handoff(self) -> bool:
        """Only retire a fully explored LG when its slot can be used immediately."""
        if (not self._reserve_successor or not self.cfg.breaker
                or self.cfg.mode != "directed" or self.index_source != "coverage"
                or self._seed_thread and self._seed_thread.is_alive()
                or self._condition_pending() or self._context_repair_pending()
                or self._left() <= 0 or not self._bugq.empty()):
            return False
        with self._lock:
            sample = self._flat_sample
            if sample is None:
                return False
            complete = self._analysed_fns | self._previously_analysed_fns
            # A full finder queue can hide a newly reached function, so every
            # reached function counts, not only the queued ones.
            analysed_all = (bool(complete) and self._queued_fns.issubset(complete) and all(
                self._function_key(name, file) in complete for name, file in self._seen_reachable))
            state = exploration.Plateau(
                breaker_no_progress=self._breaker_no_progress,
                flat_seconds=sample - self._last_coverage_gain,
                measurement_age_seconds=time.monotonic() - sample,
                measurement_complete=not self._coverage_lock.locked(),
                analysed_all=analysed_all,
                work_pending=self._pending_coverage_push is not None or any(
                    vh["status"] in ("pending_verify", "verifying", "pending_poc", "generating_poc")
                    for vh in self.store.vhs(self.lg.name)))
            if not exploration.plateaued(state, rounds=self.cfg.breaker_stagnant_rounds,
                                         stagnation_s=self.cfg.lg_stagnation_s,
                                         interval_s=self.cfg.coverage_interval_s):
                return False
            if not self._reserve_successor():
                return False
            self._handoff = {"reason": "coverage_plateau", "stagnant_rounds": self._breaker_no_progress,
                             "flat_seconds": round(state.flat_seconds, 1),
                             "completed_functions": len(complete)}
        self.store.emit("lg_plateau", lg=self.lg.name, **self._handoff)
        logger.info("%s: all reached functions analysed, coverage flat for %.0fs, handing off slot",
                    self.lg.name, self._handoff["flat_seconds"])
        return True

    def _frontier_ready(self) -> bool:
        repair = self._context_repair_pending()
        condition = self._condition_pending()
        with self._lock:
            if self._pending_coverage_push is not None:
                return False
            if repair is not None or condition:
                return True
            pause = exploration.breaker_pause(self._breaker_no_progress, self.cfg.breaker_stagnant_rounds,
                                              self.cfg.coverage_interval_s)
            return time.monotonic() - self._last_push_at >= pause

    def _periodic_frontier_ready(self) -> bool:
        """Give stalled coverage a bounded turn after useful code analysis."""
        interval = self.cfg.breaker_finder_interval
        allowance = self._frontier_allowance()
        with self._lock:
            analysed = len(self._analysed_fns) - self._last_breaker_analysed
            has_analysis = bool(self._analysed_fns or self._previously_analysed_fns)
            plateau = time.monotonic() - self._last_coverage_gain
        if (self._condition_pending() and allowance >= BAR_FLOOR
                and not self._bugq.has_priority_before(PRIO_NEW_FINDER)):
            return True
        if (self._context_first_pass_pending() and has_analysis
                and allowance >= BAR_FLOOR and not self._bugq.has_priority_before(PRIO_NEW_FINDER)):
            return True
        if (interval and self._context_repair_pending() and has_analysis
                and allowance >= BAR_FLOOR and self._left() >= allowance + self._context_replay_reserve()
                and not self._bugq.has_priority_before(PRIO_NEW_FINDER)):
            return True
        return bool(interval and allowance >= BAR_FLOOR and analysed >= interval
                    and plateau >= max(60, self.cfg.coverage_interval_s)
                    and not self._bugq.has_priority_before(PRIO_NEW_FINDER)
                    and self._left() >= allowance + self._bar("finder"))

    def _frontier_allowance(self) -> float:
        allowance = min(self.cfg.breaker_slice_s, self._budget("breaker"))
        if self._context_first_pass_pending() or self._context_repair_pending() or self._condition_pending():
            # The first context pass follows completed analysis. Repair passes
            # also need time for their replacement to reach the worker.
            # Reserving another complete finder starved the real short jsmn run.
            allowance = min(allowance, max(0.0, self._left() - self._context_replay_reserve()))
        return allowance

    @staticmethod
    def _run_slot(fn, args, release):
        try:
            return fn(*args)
        finally:
            release()

    @staticmethod
    def _session_capacity(slots: dict, breaker_slots: int) -> int:
        """The role slots are an LG's whole concurrency; nothing caps the run."""
        return max(1, sum(slots.values()) + breaker_slots)

    def _schedule(self) -> None:
        """One pool, two lanes. The bug lane drains the priority queue under a
        per-role cap, so verify and PoC never starve behind a crowd of finders
        (and the reverse). An idle bug lane permits a normal coverage pass.
        A long finder queue permits a shorter pass only after useful analysis
        and a measured plateau; verification and PoC retain priority."""
        slots = {"finder": max(1, self.cfg.finder_slots), "verifier": max(1, self.cfg.verifier_slots),
                 "poc": max(1, self.cfg.poc_slots), "fp_seed": max(1, self.cfg.fp_seed_slots)}
        sem = {r: threading.Semaphore(n) for r, n in slots.items()}
        role_of = {self._finder: "finder", self._verify: "verifier", self._poc: "poc",
                   self._fp_seed: "fp_seed"}
        breaker_slots = 1 if (self.cfg.breaker and self._has_coverage()) else 0
        if self.cfg.breaker and not breaker_slots:
            logger.info("%s: no coverage build, so the frontier lane is off "
                        "(coverage_frontier is the breaker's only way to see the frontier)", self.lg.name)
        breaker_sem = threading.Semaphore(max(breaker_slots, 1))
        capacity = self._session_capacity(slots, breaker_slots)
        pool = ThreadPoolExecutor(max_workers=capacity,
                                  thread_name_prefix=f"fbv3-{self.lg.name}")
        refresh = threading.Thread(target=self._coverage_refresh, daemon=True,
                                   name=f"cov-{self.lg.name}")
        refresh.start()
        rounds: int = 0
        inflight: set[Future] = set()
        breaker_futures: set[Future] = set()
        inflight_roles: dict[Future, str] = {}

        def done(fut: Future) -> None:
            if not fut.cancelled() and fut.exception() is not None:
                logger.warning("%s: task failed: %s", self.lg.name, fut.exception())

        try:
            while self._left() > self._dispatch_bar() or (
                    self._context_first_pass_pending()
                    and self._left() > BAR_FLOOR + self._context_replay_reserve()
                    and not self._bugq.has_priority_before(PRIO_NEW_FINDER)
                    and any(not f.done() and role == "finder" for f, role in inflight_roles.items())):
                bug_lane_idle = self._bugq.empty() and not any(
                    not f.done() and f not in breaker_futures for f in inflight)
                if bug_lane_idle and not any(not f.done() for f in inflight) and self._try_handoff():
                    break
                periodic = bool(breaker_slots and self._frontier_ready() and not bug_lane_idle
                    and not any(not f.done() and role in ("verifier", "poc") for f, role in inflight_roles.items())
                    and self._periodic_frontier_ready())
                if breaker_slots and self._frontier_ready() and (bug_lane_idle or periodic) and sum(not f.done() for f in inflight) < capacity and (
                        self.cfg.breaker_max_rounds == 0 or rounds < self.cfg.breaker_max_rounds):
                    if breaker_sem.acquire(blocking=False):
                        bounded = periodic or self._context_repair_pending() is not None or self._condition_pending()
                        allowance = self._frontier_allowance() if bounded else 0
                        if (bounded and allowance >= BAR_FLOOR) or (not bounded and self._enough_time("breaker")):
                            args = (allowance,) if bounded else ()
                            with self._lock:
                                self._last_breaker_analysed = len(self._analysed_fns)
                                self._context_bootstrapped = True
                            if periodic:
                                self.store.emit("coverage_interleave", lg=self.lg.name, budget_s=args[0],
                                                analysed=self._last_breaker_analysed)
                            fut = pool.submit(self._run_slot, self._breaker, args, breaker_sem.release)
                            fut.add_done_callback(done)
                            inflight.add(fut)
                            breaker_futures.add(fut)
                            rounds += 1
                        else:
                            breaker_sem.release()
                progressed, deferred = False, []
                while True:
                    if sum(not f.done() for f in inflight) >= capacity:
                        break
                    # A short task can finish (and enqueue its follow-up)
                    # before this dispatch loop checks capacity again. Return
                    # to the lane policy before starting another finder, so
                    # an eligible context repair/coverage pass is not skipped.
                    if (progressed and breaker_slots and self._frontier_ready()
                            and (self.cfg.breaker_max_rounds == 0 or rounds < self.cfg.breaker_max_rounds)
                            and not any(not f.done() and role in ("verifier", "poc")
                                        for f, role in inflight_roles.items())
                            and self._periodic_frontier_ready()):
                        break
                    try:
                        item = self._bugq.get_nowait()
                    except queue.Empty:
                        break
                    _, _, fn, args = item
                    role = role_of.get(fn, "finder")
                    if sem[role].acquire(blocking=False):
                        fut = pool.submit(self._run_slot, fn, args, sem[role].release)
                        fut.add_done_callback(done)
                        inflight.add(fut)
                        inflight_roles[fut] = role
                        progressed = True
                    else:
                        deferred.append(item)
                for item in deferred:
                    self._bugq.put(item)
                inflight = {f for f in inflight if not f.done()}
                breaker_futures &= inflight
                inflight_roles = {f: role for f, role in inflight_roles.items() if f in inflight}
                if not progressed:
                    time.sleep(2.0)
            self._drain(pool, sem, role_of, inflight)
        finally:
            self._stop_threads.set()
            pool.shutdown(wait=False, cancel_futures=True)

    # -- run ------------------------------------------------------------------------------

    def run(self) -> dict:
        summary = {"lg": self.lg.name, "binary": self.lg.binary, "mode": self.cfg.mode,
                   "entries": list(self.lg.entries), "description": self.lg.description,
                   "sanitizer": self.lg.sanitizer,
                   "root": str(self.ws.root), "function_index": {}}
        sampler = None
        seeder = None
        completion_deadline = self._deadline
        try:
            with self.store.working("workspace", f"Prepare {self.lg.name} fuzzing workspace", target=self.lg.name):
                self._prepare()
            coverage_started = time.monotonic()
            summary["coverage_initial"] = self._build_function_index()
            self._save_progress()
            if self._has_coverage():
                # Finalization first stops producer containers and retains
                # their pending crash inputs. Leave room for that work as
                # well as a larger corpus's LLVM export; otherwise a quick
                # initial export can leave only a second for the final one.
                # Both model sessions and fuzzing use the earlier deadline.
                reserve = min(120.0, (time.monotonic() - coverage_started) * 1.5 + 20.0,
                              max(0.0, self._left() / 3.0))
                if self.cfg.compare_baseline and self.cfg.mode == "directed":
                    reserve = min(120.0, max(0.0, self._left() / 3), reserve * 3)
                self._deadline -= reserve
                summary["coverage_finish_reserve_s"] = round(reserve, 1)
            summary["function_index"] = {"source": self.index_source,
                                         "functions": len(self._fn_rows),
                                         "error": self.index_error}
            if self.cfg.mode != "baseline" and self.index_source != "coverage":
                summary["stage_incomplete_reason"] = ("required coverage index is unavailable: "
                    + (self.index_error or "no measured function coverage")
                    + "; rebuild the coverage target or explicitly use baseline mode")
                logger.error("%s: %s", self.lg.name, summary["stage_incomplete_reason"])
                return summary
            if self._left() <= 0:
                summary["stage_incomplete_reason"] = "target time budget expired before fuzzing started"
                logger.warning("%s: %s", self.lg.name, summary["stage_incomplete_reason"])
                return summary
            if not self._fn_rows:
                logger.error("%s: there is no function index at all (%s) -- the finder queue will be "
                             "the mapper's list only and nothing can verify its names",
                             self.lg.name, self.index_error or "unknown")
            self._detect_engine()
            if self.cfg.compare_baseline and self.cfg.mode == "directed":
                self._run_control()
                if self._left() <= 0:
                    summary["stage_incomplete_reason"] = "no directed time left after baseline"
                    return summary
            coverage_plan = self._coverage_plan()
            seeding = self.cfg.mode in ("directed", "legacy") and coverage_plan is None
            # Both engines accept later inputs: libFuzzer reloads the corpus,
            # and AFL++ imports the numbered peer queue. Keep the engine busy
            # while model sessions prepare additional inputs or rank functions.
            self._directed_started_at = time.monotonic()
            self._last_coverage_gain = self._directed_started_at
            if self._control.get("completed"):
                self._deadline = min(self._deadline, self._directed_started_at + self._control["seconds"])
            self._start_global_fuzzer()
            if not self._wait_for_fuzzing():
                summary["stage_incomplete_reason"] = "target time budget expired before fuzzer initialization"
                logger.warning("%s: %s", self.lg.name, summary["stage_incomplete_reason"])
                return summary
            self._exploration_started = True
            if self._context_guidance:
                self._context_guidance.start()
            self._save_progress()
            sampler = threading.Thread(target=self._sampler, daemon=True, name=f"sample-{self.lg.name}")
            sampler.start()
            if self.cfg.mode != "directed" and self._has_coverage():
                threading.Thread(target=self._coverage_refresh, daemon=True,
                                 name=f"cov-{self.lg.name}").start()
            seeder = None
            if seeding and self.cfg.mode == "directed":
                # The seed agent and the mapper want the same minutes and need
                # nothing from each other: one writes inputs into a corpus the
                # fuzzer is already reloading, the other reads code to rank
                # functions. Run serially they push the bug lane back by both
                # their durations -- on a 33 min ImageMagick stage that was
                # 900s + 390s, and exactly one function was ever analysed.
                seeder = threading.Thread(target=self._seed_in_background, daemon=True,
                                          name=f"seed-{self.lg.name}")
                self._seed_thread = seeder
                seeder.start()
            elif seeding:
                self._seed_agent()
            if self.cfg.mode == "directed":
                for vh in self.store.vhs(self.lg.name):
                    if vh["status"] == "pending_verify":
                        self._enqueue(PRIO_VERIFY, self._verify, vh["id"])
                self._fill_queue(self._mapper() if coverage_plan is None else coverage_plan)
                summary["functions_queued_initially"] = len(self._queued_fns)
                self._schedule()
                if self._handoff:
                    summary["handoff"] = self._handoff
                    completion_deadline = min(completion_deadline, time.monotonic() + 120)
                    self._deadline = completion_deadline
                elif self._global_fuzzer and self._left() > 0:
                    self._baseline_reason = "remaining_time"
                    self._save_progress()
                    logger.info("%s: no further directed analysis fits; using the remaining %.0fs for baseline fuzzing",
                                self.lg.name, self._left())
                    while self._left() > 0:
                        self.stop_flag.wait(min(1.0, max(0.0, self._left())))
            else:
                while self._left() > 0:  # baseline / legacy: just let the fuzzer work
                    self._fuzzer_failed.wait(min(1.0, max(0.0, self._left())))
        except ProviderRefusal:
            self.stop_flag.set()
        finally:
            # The seed agent writes into the live corpus, so it has to be done
            # before _finish() stops the workspace it writes through.
            if seeder is not None:
                seeder.join(timeout=max(5.0, self._left() + 60.0))
                if seeder.is_alive():
                    logger.warning("%s: the seed agent is still running at the end of the stage; "
                                   "its remaining inputs are lost", self.lg.name)
            self._deadline = max(self._deadline, completion_deadline)
            summary.update(self._finish())
            self._exploration_complete = True
            summary["exploration"] = self._exploration_progress()
            self._save_progress(final=summary)
            if (self.cfg.mode != "baseline" and summary.get("coverage_final_error")
                    and not summary.get("stage_incomplete_reason")):
                summary["stage_incomplete_reason"] = "required final coverage is unavailable: " + summary["coverage_final_error"]
            from fbv3.files import atomic_text
            atomic_text(self.ws.root / "report.json", json.dumps(summary, indent=2) + "\n")
        return summary

    def _close_open_vhs(self) -> int:
        """No hypothesis may be left mid-step when the stage ends.

        A verifier that was cut off never produced a verdict, so its VH is
        pending again; a PoC agent that was cut off has no more attempts
        coming, so its VH failed. Either way the record says what happened
        instead of resting in a state nothing will ever leave.
        """
        closed = 0
        for vh in self.store.vhs(self.lg.name):
            if vh["status"] == "verifying":
                closed += self.store.move_vh(vh["id"], "pending_verify", frm=("verifying",),
                                             reason="the stage ended before the verifier reported")
            elif vh["status"] == "generating_poc":
                closed += self.store.move_vh(vh["id"], "poc_failed", frm=("generating_poc",),
                                             reason="the stage ended before the PoC attempt finished")
        return closed

    def _drain(self, pool, sem, role_of, inflight) -> None:
        """Finish what the stage already has, once the window for new work shuts.

        A task completing here hands over a hypothesis, and dropping that wastes
        the analysis that found it. No new finders start -- the point is to close
        what is known -- and a hypothesis in hand earns one explicit extension,
        because the budget bounds how much to explore, not whether to finish. A
        run ended with a VH unverified at 259s left against a 400s bar and then
        sat 450s waiting for other tasks anyway.
        """
        self._stop_threads.set()
        while True:
            for fut in list(inflight):
                try:
                    fut.result(timeout=max(1.0, self._left() + 300))
                except Exception as exc:  # noqa: BLE001
                    logger.warning("%s: task failed while draining: %s", self.lg.name, exc)
            inflight = {f for f in inflight if not f.done()}
            started, deferred, waiting = False, [], []
            while True:
                try:
                    item = self._bugq.get_nowait()
                except queue.Empty:
                    break
                _, _, fn, args = item
                role = role_of.get(fn, "finder")
                if role == "finder":
                    continue
                if not self._enough_time(role):
                    grace = float(self.cfg.grace_seconds)
                    if self._grace_used or grace <= 0:
                        # The duration the user asked for is a ceiling, not an
                        # opening bid: what does not fit is reported, not
                        # financed by overrunning it.
                        deferred.append(item)
                        continue
                    self._grace_used = True
                    extra = min(grace, self._bar(role) + 30)
                    self._deadline = time.monotonic() + extra
                    if self._hard_deadline is not None:
                        self._deadline = min(self._deadline, self._hard_deadline)
                        if not self._enough_time(role):
                            deferred.append(item)
                            continue
                    if self._monitor is not None:
                        self._monitor.deadline = self._deadline
                    logger.info("%s: extending the stage by %.0fs (directed.grace_seconds) to finish "
                                "the %s it already has", self.lg.name, extra, role)
                if not sem[role].acquire(blocking=False):
                    waiting.append(item)
                    continue
                fut = pool.submit(self._run_slot, fn, args, sem[role].release)
                inflight.add(fut)
                started = True
            for item in waiting:
                self._bugq.put(item)
            if deferred:
                logger.info("%s: %d queued task(s) left unfinished, out of time",
                            self.lg.name, len(deferred))
            if not started and not inflight:
                return

    def _finish(self) -> dict:
        if self._control and self._directed_started_at is not None:
            self._control["directed_seconds"] = round(time.monotonic() - self._directed_started_at, 2)
        self._stop_threads.set()
        if self._context_guidance:
            self._context_guidance.stop_work()
        self._close_open_vhs()
        if fuzzer := self._global_fuzzer:
            try:
                fuzzer.stop()
            except Exception as exc:  # noqa: BLE001
                logger.warning("%s: stopping fuzzer %s: %s", self.lg.name, fuzzer.spec.name, exc)
        context_report = self._context_guidance.finish() if self._context_guidance else None
        for failure in self._fuzzer_errors:
            source_log = Path(failure["log"])
            saved_log = Path(self.store.run_dir) / "results/runtime" / self.lg.name / (source_log.parent.name + ".log")
            saved_log.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source_log, saved_log)
            failure["report_log"] = saved_log.relative_to(self.store.run_dir).as_posix()
        if self._monitor is not None:
            self._monitor.stop(drain=False)
        measurement_started = time.monotonic()
        rows, err = self._collect_coverage()
        final = {}
        if not err:
            self._accept_coverage(rows)
            self._resolve_coverage_push(rows, measurement_started)
            final = coverage.snapshot(rows, self.ws.path("coverage/snapshot_final.json"))
        comparison = {}
        if not err and self.cfg.mode == "directed" and self._has_coverage():
            control = None
            if self._control.get("completed"):
                elapsed = self._control.get("directed_seconds", 0)
                if abs(elapsed - self._control["seconds"]) <= max(1.0, 0.02 * self._control["seconds"]):
                    control = self.ws.path("fuzz/baseline/corpus")
                else:
                    self._control["error"] = "fuzzing durations differed"
            comparison = self.breakthroughs.compare("/ws/out/coverage/" + self.lg.binary,
                                                     self._project_functions, self._left, control)
            if self._control:
                comparison["control"] = self._control
        self.ws.stop()
        vhs = self.store.vhs(self.lg.name)
        crashes = self.store.crashes(self.lg.name)
        report = {
            "runtime_identity": self._runtime_identity,
            "build_evidence": self._build_evidence,
            # What a finder actually ran on, not what was queued: a 900s stage
            # can queue forty functions and reach two.
            "functions_analysed": len(self._analysed_fns),
            "functions_reused": len(self._previously_analysed_fns),
            "functions_queued": len(self._queued_fns),
            "vhs": len(vhs),
            "vhs_by_status": {s: sum(1 for v in vhs if v["status"] == s) for s in {v["status"] for v in vhs}},
            "pocs": sum(1 for v in vhs if v["poc_status"] == "crashed"),
            "crashes": len(crashes),
            "crash_signatures": [c["signature_short"] for c in crashes],
            # Artifacts that were not bugs: slow inputs and greedy ones. Worth
            # reporting (a harness this slow explores badly) but not bug counts.
            "artifacts_skipped": dict(self._monitor.skipped) if self._monitor else {},
            "seeds": self.store.seed_count(self.lg.name),
            "corpus_inputs": _corpus_count(self.ws.path("fuzz/global/corpus")),
            "coverage_final": final,
            "coverage_comparison": comparison,
            "breakthroughs": self.breakthroughs.records,
            "coverage_final_error": err,
            "coverage_pushes": self._breaker_runs,
            "coverage_pushes_without_gain": self._breaker_no_progress,
            "fuzzer_errors": list(self._fuzzer_errors),
            "elapsed_s": round(time.monotonic() - self._t0, 1),
            "available_seconds": round(self._stage_budget, 1),
            **({"context_guidance": context_report} if context_report is not None else {}),
        }
        used = report["elapsed_s"]
        asked = self._stage_budget
        logger.info("%s: stage done in %.0fs of the %.0fs available (%.0f%%); %d/%d functions, %d VH, "
                    "%d PoC, %d crash", self.lg.name, used, asked, 100.0 * used / max(1.0, asked),
                    report["functions_analysed"], report["functions_queued"], report["vhs"],
                    report["pocs"], report["crashes"])
        from fbv3.files import atomic_text
        atomic_text(self.ws.root / "report.json", json.dumps(report, indent=2) + "\n")
        self.store.emit("lg_finished", lg=self.lg.name, **{k: report[k] for k in
                                                            ("vhs", "pocs", "crashes", "functions_analysed")})
        return report
