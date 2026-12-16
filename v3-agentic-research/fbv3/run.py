"""One FBv3 run: preflight, then the stages, then the result.

    discovery -> harness -> directed

Everything a run produces lives under one directory: the store
(``fbv3.sqlite`` + ``events.jsonl``), one workspace per logic group, every
agent session's prompts / trajectory / tool calls, and ``result.json``.

A run always leaves a ``result.json`` behind -- on success, on a crash, and on
Ctrl-C -- and always removes the containers it labelled.
"""

from __future__ import annotations

import json
import logging
import os
import signal
import threading
import time
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from dataclasses import dataclass
from pathlib import Path

from fbv3 import exploration, report
from fbv3.budget import BudgetExpired, pool_timeout, remaining_timeout
from fbv3.config import ConfigError, Prebuilt, Target, Task
from fbv3.directed.loop import DirectedRun, LogicGroup
from fbv3.harness.integrate import IntegrateStage
from fbv3.harness.pipeline import HarnessStage, required_builds
from fbv3.runtime import auth
from fbv3.runtime.pool import AgentPool
from fbv3.sandbox import docker, image
from fbv3.sandbox.workspace import Workspace
from fbv3.store import Store

logger = logging.getLogger(__name__)


class PreflightError(RuntimeError):
    pass


class StageIncomplete(RuntimeError):
    """A required stage has no validated output for the next stage."""


@dataclass
class Preflight:
    ok: bool
    checks: list[tuple[str, bool, str]]

    def text(self) -> str:
        return "\n".join(f"  [{'ok ' if good else 'FAIL'}] {name}: {detail}"
                         for name, good, detail in self.checks)


def preflight(task: Task, *, build_image: bool = True, deadline: float | None = None,
              triage_only: bool = False) -> Preflight:
    from fbv3.resources import environment, selected
    with environment("small" if selected() == "small" else task.resource_profile):
        return _preflight(task, build_image=build_image, deadline=deadline, triage_only=triage_only)


def _preflight(task: Task, *, build_image: bool = True, deadline: float | None = None,
               triage_only: bool = False) -> Preflight:
    """Everything that must hold before a run spends an agent session."""
    from fbv3.display import console_activity
    checks: list[tuple[str, bool, str]] = []

    def check(name: str, fn) -> None:
        try:
            remaining_timeout(1, deadline)
            with console_activity("Checking " + name):
                checks.append((name, True, fn() or "ok"))
        except Exception as exc:  # noqa: BLE001 -- every failure is reported, none raises
            checks.append((name, False, f"{type(exc).__name__}: {exc}"))

    def docker_ok() -> str:
        proc = docker.run(["docker", "version", "--format", "{{.Server.Version}}"], timeout=remaining_timeout(60, deadline))
        if proc.returncode != 0:
            raise PreflightError(proc.stderr.decode()[-200:] or "docker is not usable")
        return "server " + proc.stdout.decode().strip()

    from fbv3.files import output_space
    check("workspace disk", lambda: output_space(Path(task.output or "runs")))
    if not checks[-1][1]:
        return Preflight(False, checks)
    if task.discovery.lg_baseline:
        from fbv3 import lg_selection
        check("LG baseline", lambda: f"{len(lg_selection.baseline(task))} known groups")
        if not checks[-1][1]:
            return Preflight(False, checks)
    check("docker", docker_ok)
    check("resource limits", lambda: str(docker.effective_limits(task.limits.ws_memory_mb, task.limits.ws_cpus)))
    for target in task.prebuilt:
        check(f"prebuilt {target.name}", lambda p=target: _check_prebuilt(p))
    if not triage_only and "directed" in task.stages and task.directed.mode != "baseline":
        for target in task.prebuilt:
            def coverage_ok(p=target):
                if not p.coverage_out or not (Path(p.coverage_out) / p.binary).is_file():
                    raise PreflightError(f"{p.name} needs a coverage build for {task.directed.mode} mode; "
                                         "provide --coverage-build, restart the source integration with "
                                         "resume --restart, or explicitly select --mode baseline")
                return str(Path(p.coverage_out) / p.binary)
            check(f"{target.name} coverage", coverage_ok)
        if not all(good for _, good, _ in checks):
            return Preflight(False, checks)
    if task.repository_url and not task.source_dir:
        from fbv3.source import check_repository
        check("Git repository", lambda: check_repository(task.repository_url, task.revision, deadline=deadline))
        for path, url in sorted(task.repository_submodules.items()):
            check("Git submodule " + path, lambda url=url: check_repository(url, deadline=deadline))
    if task.source_dir and {"analysis", "integrate", "policy"} & set(task.stages):
        def tree_ok() -> str:
            p = Path(task.source_dir)
            if not p.is_dir():
                raise PreflightError(f"source_dir {p} is not a directory")
            n = 0
            for _, directories, files in os.walk(p):
                remaining_timeout(1, deadline)
                directories[:] = [name for name in directories if name != ".git"]
                suffixes = ((".java", ".kt", ".scala") if task.language in ("java", "jvm") else
                            (".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx"))
                n += sum(Path(name).suffix.lower() in suffixes for name in files)
            if n == 0 and "integrate" in task.stages:
                raise PreflightError(f"{p} holds no {task.language} source files")
            label = "JVM" if task.language in ("java", "jvm") else "C/C++"
            return f"{p} ({n} {label} source/header files)"

        check("source tree", tree_ok)
    if not triage_only and task.integrate.initial_build and "integrate" in task.stages:
        from fbv3.harness.integrate import read_initial_build
        check("integration draft", lambda: (read_initial_build(Path(task.integrate.initial_build)) and task.integrate.initial_build))
    images = [("builder image", task.builder_image), ("runner image", task.runner_image)]
    if "integrate" in task.stages:
        images.append(("toolchain image", task.integrate.base_image))
    elif "directed" in task.stages:
        toolchain = task.builder_image or task.integrate.base_image
        if toolchain not in {tag for _, tag in images}:
            images.append(("triage toolchain image" if task.triage.enabled else "coverage toolchain image", toolchain))
    for name, tag in images:
        if not tag:
            continue
        check(name, lambda t=tag: f"{t} present" if docker.image_exists(t, timeout=remaining_timeout(60, deadline))
              else (_ for _ in ()).throw(PreflightError(f"{t} is not pulled: docker pull {t}")))
    if build_image:
        check("workspace image", lambda: image.ensure_image(timeout_s=remaining_timeout(3600, deadline)))
    # A prebuilt baseline replay needs no reasoning session. This is also a
    # useful installation test before the user connects a subscription.
    needs_agents = not (task.stages == ("directed",) and task.directed.mode == "baseline" and not task.triage.enabled)
    if needs_agents:
        with console_activity("Checking model backends"):
            for backend, good, detail in _backends(task, deadline=deadline):
                checks.append(("local model" if backend == "local" else f"{backend} login", good, detail))
        if task.agents.codex_daybreak:
            def daybreak_check():
                if "codex" not in task.backends_used():
                    raise PreflightError("Daybreak was requested but no Codex backend is available")
                with auth.deadline_scope(deadline):
                    return auth.check_codex_daybreak()
            check("Codex Daybreak", daybreak_check)
    for path in ([] if triage_only else
                 [*task.directed.corpus_dirs, *(d for p in task.prebuilt for d in p.corpus_dirs)]):
        check("seed corpus", lambda p=path: str(Path(p).resolve()) if Path(p).is_dir()
              else (_ for _ in ()).throw(PreflightError(f"seed corpus directory does not exist: {p}")))
    if deadline is not None:
        check("time budget", lambda: f"{remaining_timeout(task.limits.wall_time_seconds or 3600, deadline)} seconds remain")
    return Preflight(all(good for _, good, _ in checks), checks)


def _logins(task: Task, *, deadline=None) -> dict[str, tuple[bool, str]]:
    out: dict[str, tuple[bool, str]] = {}
    for backend in sorted(task.backends_used()):
        try:
            remaining_timeout(1, deadline)
            with auth.deadline_scope(deadline):
                if backend == "local":
                    from fbv3.runtime.local_api import check_local
                    detail = check_local(task.agents.local, timeout=remaining_timeout(120, deadline))
                else:
                    detail = auth.CHECKS[backend]()
                out[backend] = (True, detail)
        except Exception as exc:  # noqa: BLE001
            out[backend] = (False, str(exc))
    return out


def _backends(task: Task, *, deadline=None) -> list[tuple[str, bool, str]]:
    """Check the logins, and make one subscription enough.

    The default role configuration uses both backends. If only one login is
    available, assign every role to it before the run starts. Runtime fallback
    can handle rate limits and failed startups; a security refusal always ends
    the operation.
    """
    logins = _logins(task, deadline=deadline)
    out = [(b, good, detail) for b, (good, detail) in sorted(logins.items())]
    if "local" in logins:
        return out
    working = [b for b, (good, _) in logins.items() if good]
    if len(working) != 1 or all(good for _, good, _ in out):
        return out  # both there, or none: nothing to decide
    only = working[0]
    moved = sorted({r for r, rc in task.agents.roles.items() if rc.backend != only})
    for rc in task.agents.roles.values():
        rc.backend = only
    task.agents.fallback = False
    task.agents.alternate = ()
    note = f"not logged in, so every role runs on {only}"
    if moved:
        note += f" ({len(moved)} role(s) moved: {', '.join(moved)})"
    return [(b, True, detail if good else note) for b, good, detail in out]


def _check_prebuilt(p: Prebuilt) -> str:
    out = Path(p.asan_out)
    if not (out / p.binary).is_file():
        raise PreflightError(f"{out / p.binary} does not exist")
    if p.source_dir and not Path(p.source_dir).is_dir():
        raise PreflightError(f"source_dir {p.source_dir} does not exist")
    if p.build_recipe and not Path(p.build_recipe).is_file():
        raise PreflightError(f"build recipe {p.build_recipe} does not exist")
    missing = [s for s in p.harness_sources if not Path(s).is_file()]
    if missing:
        raise PreflightError(f"harness source(s) not found: {missing}")
    from fbv3.harness.sources import source_layout
    try:
        source_layout(p.harness_sources, Path(p.harness_root) if p.harness_root else None)
    except ValueError as exc:
        raise PreflightError(str(exc)) from exc
    return f"{p.binary} ok"


class Runner:
    def __init__(self, task: Task, *, out_dir: Path | None = None, deadline: float | None = None):
        self.task = task
        stamp = time.strftime("%Y%m%d-%H%M%S")
        self.run_dir = Path(out_dir or task.output or f"runs/{task.name}-{stamp}").resolve()
        self.run_dir.mkdir(parents=True, exist_ok=True)
        if any(self.run_dir.iterdir()):
            raise ConfigError(f"run directory is not empty: {self.run_dir}; choose a new output directory")
        try:
            # Exclusive creation also excludes another runner claiming the same empty directory.
            (self.run_dir / ".fbv3-run").touch(exist_ok=False)
        except FileExistsError as exc:
            raise ConfigError(f"run directory is already claimed: {self.run_dir}") from exc
        self.store = Store(self.run_dir)
        self.pool = AgentPool(task.agents, self.store)
        self.stop = self.pool.stopped
        self.run_id = ""
        self.pool.on_refusal = lambda: docker.kill_run_containers(self.run_id)
        self.shared: Workspace | None = None
        self._t0 = time.monotonic()
        self._deadline = deadline
        self._groups: list[dict] = []
        self._stages: list[str] = []
        self._handlers = {}
        self._budget_expired = threading.Event()

    # -- plumbing ---------------------------------------------------------------------

    def _handle_signals(self) -> None:
        def handler(signum, _frame):
            logger.warning("signal %s: stopping; the result will still be written", signum)
            self.stop.set()
            self.pool.stopped.set()
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                self._handlers[sig] = signal.signal(sig, handler)
            except ValueError:
                pass  # not the main thread (embedded use): the caller owns the signals

    def _source(self) -> Path:
        """The project source every agent reads, on the host."""
        assert self.shared is not None
        src_dir = Path(self.task.source_dir) if self.task.source_dir else None
        if src_dir is None and not self.task.repository_url:
            src_dir = next((Path(p.source_dir) for p in self.task.prebuilt if p.source_dir), None)
        if src_dir is not None:
            from fbv3.source import snapshot_source

            snapshot_source(src_dir, self.shared.path("src"), exclude=(self.run_dir,),
                            deadline=self.pool.deadline, stopped=self.stop)
        elif self.task.repository_url:
            from fbv3.source import checkout_repository
            checkout_repository(self.task.repository_url, self.task.revision, self.shared.path("src"),
                                submodules=self.task.repository_submodules, deadline=self.pool.deadline, stopped=self.stop)
        elif self.task.builder_image:
            self.shared.extract_source(self.task.builder_image)
        return self.shared.path("src")

    def _ws_image_for(self, ws_image: str) -> str:
        """Agents work in the image their commands have to run in.

        A plain source tree is explored and built in the toolchain image, which
        has clang and the OSS-Fuzz conventions; otherwise the small analysis
        image is enough.
        """
        if "integrate" in self.task.stages:
            return self.task.integrate.base_image
        return ws_image

    def _logic_groups(self, harnesses) -> list[LogicGroup]:
        groups: list[LogicGroup] = []
        want = self.task.directed.sanitizer
        for h in harnesses:
            if not h.usable:
                continue
            missing = set((*required_builds(self.task), want)) - h.builds.keys()
            if missing:
                raise StageIncomplete(f"{h.target} is missing required builds: {', '.join(sorted(missing))}")
            san = want
            recipe = Path(h.source_path).parent / "build.sh" if h.source_path else None
            if recipe is None or not recipe.is_file():
                recipe = self.run_dir / "shared/builds/integrate/build.sh"
            groups.append(LogicGroup(
                name=h.target, binary=h.binary, asan_out=Path(h.builds[san]),
                coverage_out=Path(h.builds["coverage"]) if "coverage" in h.builds else None,
                build_recipe=recipe if recipe.is_file() else None,
                harness_sources=[Path(h.source_path)] if h.source_path else [],
                corpus_dirs=[Path(path) for path in getattr(h, "corpus_dirs", ())],
                description=getattr(h, "description", "") or h.notes,
                entries=tuple(getattr(h, "entries", ())), sanitizer=san))
        for p in self.task.prebuilt:
            if self.task.directed.mode != "baseline" and not p.coverage_out:
                raise StageIncomplete(f"{p.name} needs a coverage build; provide --coverage-build, "
                                      "resume --restart, or explicitly select --mode baseline")
            groups.append(LogicGroup(
                name=p.name, binary=p.binary, asan_out=Path(p.asan_out),
                coverage_out=Path(p.coverage_out) if p.coverage_out else None,
                build_recipe=Path(p.build_recipe) if p.build_recipe else None,
                harness_sources=[Path(s) for s in p.harness_sources],
                harness_root=Path(p.harness_root) if p.harness_root else None,
                corpus_dirs=[Path(s) for s in p.corpus_dirs],
                description=p.description, entries=tuple(p.entries), sanitizer=p.sanitizer))
        return groups

    # -- the run -----------------------------------------------------------------------

    def _save_context(self) -> None:
        self.store._x("INSERT OR REPLACE INTO run_metadata (key,value) VALUES ('finalization_context',?)",
            (json.dumps({"stages": self._stages, "logic_groups": self._groups}),))

    def _start_stage(self, name: str) -> None:
        if name not in self._stages:
            self._stages.append(name)
            self._save_context()
            self.store.emit("stage_started", stage=name)

    def _resolve_language(self, source: Path, *, result=None, selected=()) -> None:
        from fbv3.files import atomic_text
        from fbv3.program_analysis import resolve_language
        decision = resolve_language(source, result=result, selected=selected, deadline=self.pool.deadline)
        self.task.language = decision["language"]
        self.store._x("UPDATE runs SET task=? WHERE id=?", (json.dumps(self.task.to_dict()), self.run_id))
        atomic_text(self.run_dir / "results/program/language.json", json.dumps({"requested": "auto", **decision}, indent=2) + "\n")
        self.store.emit("language_selected", **decision)
        logger.info("harness language: %s (%s)", decision["language"], decision["reason"].replace("_", " "))

    def _harness_deadline(self, integration) -> float | None:
        if self.pool.deadline is None or "directed" not in self.task.stages or not (integration and integration.usable):
            return self.pool.deadline
        from fbv3.harness.pipeline import improvement_deadline
        return improvement_deadline(self.task, self.store, self.pool.deadline)

    def _exploration_deadline(self) -> float | None:
        """Reserve one shared triage window, independently of the number of LGs."""
        end = self.pool.deadline
        if end is None:
            return None
        remaining = max(0.0, end - time.monotonic())
        reserve = self.task.triage.reserve_seconds if self.task.triage.enabled else 0
        return end - min(reserve, remaining / 2)

    def _run_parallel_groups(self, groups, *, src, ws_image, llvm) -> str:
        """Only the coordinator mutates the run summary. Each worker owns one LG."""
        task = self.task
        width = min(task.directed.lg_parallelism, len(groups))
        waves = (len(groups) + width - 1) // width
        end = self._exploration_deadline()
        self.store.emit("directed_plan", groups=len(groups), parallelism=width, waves=waves)
        logger.info("directed: %d LGs, up to %d in parallel, %d batch(es)", len(groups), width, waves)

        # Reserve one replacement atomically. Two idle LGs must never retire
        # for the same last waiting target.
        lock = threading.Lock()
        next_index = width
        reserved = {}

        def reserve(index):
            nonlocal next_index
            with lock:
                if index in reserved:
                    return True
                if next_index == len(groups) or self.stop.is_set():
                    return False
                reserved[index] = next_index
                next_index += 1
                return True

        running = {}

        def release_idle_time():
            # Once the last LG has a slot nobody waits for a share any more.
            if end is None:
                return
            with lock:
                if next_index < len(groups):
                    return
                active = list(running.values())
            for run in active:
                run.extend_deadline(end)

        def explore(index, deadline):
            if self.stop.is_set():
                raise StageIncomplete("stopped before starting exploration")
            lg = groups[index]
            run = DirectedRun(
                task, lg, self.store, self.pool, run_id=self.run_id,
                lg_root=self.run_dir / "lg" / lg.name, ws_image=ws_image,
                runner_image=task.runner_image or task.builder_image, src_dir=src,
                llvm_dir=llvm, deadline=deadline, stop=self.stop,
                reserve_successor=lambda: reserve(index))
            running[index] = run
            try:
                release_idle_time()
                return run.run()
            finally:
                running.pop(index, None)

        errors, incomplete, finished = [], [], set()
        self._groups = [{"lg": lg.name, "binary": lg.binary, "mode": task.directed.mode,
                         "entries": list(lg.entries), "description": lg.description, "sanitizer": lg.sanitizer,
                         "root": str(self.run_dir / "lg" / lg.name), "stage_status": "queued"} for lg in groups]
        pending = {}
        with ThreadPoolExecutor(max_workers=width, thread_name_prefix="fbv3-lg") as workers:
            def launch(index, now):
                if self.stop.is_set() or (end is not None and now >= end):
                    incomplete.append(f"{groups[index].name}: no exploration time left")
                    return
                # A slot starts its next LG immediately. Unused time is shared
                # across the remaining turns, including this one.
                turns = waves - index // width
                seconds = exploration.share_seconds(end, now, turns, task.directed.duration_seconds)
                self._groups[index]["stage_status"] = "running"
                self._save_context()
                self.store.emit("directed_budget", lg=groups[index].name, turns_left=turns,
                                parallelism=width, available_seconds=round(seconds, 2))
                logger.info("directed: %s starts with %.0fs available", groups[index].name, seconds)
                pending[workers.submit(explore, index, now + seconds)] = index

            initial = time.monotonic()
            for index in range(width):
                launch(index, initial)
            while pending:
                done, _ = wait(pending, return_when=FIRST_COMPLETED)
                for future in done:
                    index = pending.pop(future)
                    name = groups[index].name
                    try:
                        result = future.result()
                    except Exception as exc:
                        message = f"{name}: {type(exc).__name__}: {exc}"
                        if isinstance(exc, (BudgetExpired, StageIncomplete)):
                            incomplete.append(message)
                        else:
                            errors.append(message)
                            logger.exception("directed worker failed for %s", name)
                        self._groups[index].update(stage_status="incomplete", stage_incomplete_reason=message)
                    else:
                        self._groups[index] = result
                        finished.add(name)
                        if result.get("fuzzer_errors"):
                            failure = result["fuzzer_errors"][0]
                            incomplete.append(f"{name}: {failure['reason']} (exit {failure['exit_code']}); log: {failure['log']}")
                        elif result.get("stage_incomplete_reason"):
                            incomplete.append(f"{name}: {result['stage_incomplete_reason']}")
                    self._save_context()
                    if not self.stop.is_set() and reserve(index):
                        with lock:
                            successor = reserved.pop(index)
                        self.store.emit("lg_handoff", lg=name, successor=groups[successor].name)
                        launch(successor, time.monotonic())
                    release_idle_time()

        # Triage writes shared evidence. Keep one consumer after all exploration
        # so a slow replay cannot delay another batch of fuzzers.
        if task.triage.enabled and finished and not self.stop.is_set():
            from fbv3.triage import TriageStage
            self._start_stage("triage")
            for lg in groups:
                if self.stop.is_set():
                    break
                if lg.name not in finished:
                    continue
                triage = TriageStage(task, self.store, self.pool, run_id=self.run_id,
                                     run_dir=self.run_dir, source=src, deadline=self.pool.deadline)
                triage.run(lg)
                if triage.interrupted:
                    incomplete.append(f"{lg.name}: one or more report triages did not finish")
        if errors:
            raise RuntimeError(" | ".join(errors))
        return " | ".join(incomplete)

    def run(self) -> dict:
        from fbv3.resources import environment, selected
        from fbv3.locks import file_lock
        with environment("small" if selected() == "small" else self.task.resource_profile):
            with file_lock(self.run_dir / ".fbv3-edit.lock", "scan"):
                self.store._x("INSERT OR REPLACE INTO run_metadata (key,value) VALUES ('scan_lock_version','1')")
                return self._run()

    def _run(self) -> dict:
        task = self.task
        auto_language = task.language == "auto"
        self.run_id = self.store.start_run(task.name, task.to_dict())
        self._handle_signals()
        from fbv3.runtime.process import identity
        import os
        self.store._x("INSERT OR REPLACE INTO run_metadata (key,value) VALUES ('orchestrator_process',?)",
                      (json.dumps(identity(os.getpid())),))
        if task.parent_run_id:
            self.store.emit("continued_from", parent_run_id=task.parent_run_id)
        timer = None
        if task.limits.wall_time_seconds:
            self.pool.deadline = self._deadline if self._deadline is not None else time.monotonic() + task.limits.wall_time_seconds
            self.store._x("INSERT OR REPLACE INTO run_metadata(key,value) VALUES ('deadline_at',?)",
                          (str(time.time() + max(0, self.pool.deadline - time.monotonic())),))
            def expired():
                self._budget_expired.set()
                self.stop.set()
                self.pool.stopped.set()
                self.store.emit("budget_expired", seconds=task.limits.wall_time_seconds)
                logger.warning("whole-run budget expired after %ss; preserving partial results", task.limits.wall_time_seconds)
                docker.kill_run_containers(self.run_id)
            timer = threading.Timer(max(0, self.pool.deadline - time.monotonic()), expired)
            timer.daemon = True
            timer.start()
        status, end_reason, error = "completed", "", ""
        logger.info("run %s in %s", self.run_id[:12], self.run_dir)
        from fbv3.progress import Publisher
        progress = Publisher(self.run_dir).start()
        from fbv3.files import RunStorageGuard
        def storage_low(reason):
            self.stop.set()
            logger.error("%s; stopping and preserving existing evidence", reason)
            docker.kill_run_containers(self.run_id)
        storage = RunStorageGuard(self.run_dir, storage_low)
        try:
            storage.start()
            if storage.reason:
                raise StageIncomplete(storage.reason)
            from fbv3.provenance import runtime_info
            provenance = self.run_dir / "results/tool.json"
            provenance.parent.mkdir(parents=True, exist_ok=True)
            provenance.write_text(json.dumps(runtime_info(), indent=2) + "\n")
            from fbv3.provenance import pin_runtime_images
            pin_runtime_images(task, self.run_dir, deadline=self.pool.deadline)
            self.store._x("UPDATE runs SET task=? WHERE id=?", (json.dumps(task.to_dict()), self.run_id))
            with self.store.working("workspace", "Prepare the analysis container image"):
                ws_image = image.ensure_image(self.run_dir / "logs" / "ws_image_build.log",
                                              timeout_s=pool_timeout(self.pool, 3600))
            self.shared = Workspace(root=self.run_dir / "shared", run_id=self.run_id, deadline=self.pool.deadline).layout()
            with self.store.working("source", "Freeze the selected source"):
                src = self._source()
            from fbv3.provenance import record_source
            source_info = record_source(self.run_dir, src, requested_revision=task.revision,
                                        deadline=self.pool.deadline, stopped=self.stop)
            if auto_language:
                self._resolve_language(src)
            from fbv3.display import cli_command
            for item in source_info.get("missing_submodules") or []:
                selected_submodules = {**task.repository_submodules}
                if item.get("repository_url"):
                    selected_submodules[item["path"]] = item["repository_url"]
                command = cli_command("scan", task.repository_url,
                    *(["--revision", task.revision] if task.revision else []),
                    *(argument for name, url in sorted(selected_submodules.items()) for argument in ("--submodule", name + "=" + url)),
                    "--budget", 20) if task.repository_url and item.get("repository_url") else ""
                logger.warning("source submodule %s is not checked out%s", item["path"],
                    "; select it with " + command if command else "; initialize it in a local checkout if it is required")
            # llvm-cov and llvm-symbolizer must match the clang that built the
            # targets, and they come out of that image. An integrated tree has
            # no project image, so they come from the toolchain image instead:
            # without them the directed stage loses its function index, both
            # from coverage and from the symbol fallback, and says so only in a
            # warning while appearing to run normally.
            tools_image = (task.integrate.base_image if "integrate" in task.stages
                           else task.builder_image or (task.integrate.base_image if "directed" in task.stages else ""))
            llvm = self.shared.extract_llvm_tools(tools_image) if tools_image else None
            harnesses = []
            integration = None
            needs_container = bool({"policy", "analysis", "integrate", "discovery", "harness"} & set(task.stages))
            if needs_container:
                # The exploration container matches the build: an agent told the
                # build may fetch must be able to try that while exploring.
                self.shared.start(self._ws_image_for(ws_image), memory_mb=task.limits.ws_memory_mb,
                                  cpus=task.limits.ws_cpus, pids=task.limits.ws_pids,
                                  network=("integrate" in task.stages
                                           and task.integrate.allow_network))
                targets = list(task.targets)
                if "policy" in task.stages and not self.stop.is_set():
                    from fbv3 import policy_stage
                    self._start_stage("policy")
                    derived = policy_stage.run(task, self.store, self.pool, self.shared,
                                               run_id=self.run_id, run_dir=self.run_dir)
                    if derived["status"] != "completed":
                        status, end_reason = "incomplete", "the upstream policy analysis did not finish"
                has_candidates = bool(targets)
                if "analysis" in task.stages and not self.stop.is_set():
                    from fbv3 import program_analysis
                    self._start_stage("analysis")
                    analyzed = program_analysis.run(task, self.store, self.pool, self.shared,
                                                     run_id=self.run_id, run_dir=self.run_dir)
                    if analyzed["status"] != "completed":
                        status, end_reason = "incomplete", "the whole-program analysis did not finish"
                    has_candidates |= bool((analyzed.get("analysis") or {}).get("candidates"))
                    targets = program_analysis.select(task, analyzed, self.run_dir)
                    if analyzed["status"] != "completed" and not (task.targets or task.prebuilt):
                        raise StageIncomplete("the whole-program analysis did not produce validated entry points")
                    if auto_language and analyzed.get("analysis"):
                        self._resolve_language(src, result=analyzed, selected=targets)
                elif targets:
                    from fbv3 import lg_selection
                    targets = lg_selection.select(task, targets, self.run_dir, source="user_requested")
                if has_candidates and not targets and not task.prebuilt:
                    raise StageIncomplete("LG selection found no distinct targets. See results/program/selection.json")
                collect_first = ("integrate" in task.stages and "harness" in task.stages
                                 and bool(targets) and not task.integrate.initial_build)
                if "integrate" in task.stages and not self.stop.is_set():
                    self._start_stage("integrate")
                if "integrate" in task.stages and not self.stop.is_set() and not collect_first:
                    integration = IntegrateStage(task, self.store, self.pool, self.shared,
                                                 run_id=self.run_id, run_dir=self.run_dir).run(
                        targets[0] if targets else None)
                    if not integration.usable:
                        status = "incomplete"
                        end_reason = "the source tree could not be made to build a fuzz target"
                        logger.error("%s", end_reason)
                        integration = None
                    else:
                        logger.info("integrated: %s via %s", integration.binary,
                                    integration.harness_path)
                        harnesses = [integration]
                        # Reuse the proven first build as the draft for its selected entry.
                        if targets and not targets[0].overlay:
                            targets[0].overlay = integration.harness_path
                            targets[0].binary = targets[0].binary or integration.binary
                        if not targets and "harness" in task.stages and integration.entry_function:
                            targets = [Target(function=integration.entry_function,
                                              description=integration.notes, overlay=integration.harness_path,
                                              binary=integration.binary)]
                stage = HarnessStage(task, self.store, self.pool, self.shared,
                                     run_id=self.run_id, run_dir=self.run_dir,
                                     integration=integration)
                if not targets and ("discovery" in task.stages or
                                    (integration is not None and "harness" in task.stages)):
                    self._start_stage("discovery")
                    targets = stage.discover()
                    if not targets:
                        status, end_reason = "incomplete", "discovery found no target functions"
                    logger.info("discovery proposed: %s", ", ".join(t.function for t in targets) or "(none)")
                if "harness" in task.stages and targets and not self.stop.is_set() and (
                        collect_first or integration is not None or task.builder_image):
                    self._start_stage("harness")
                    improved = stage.run(targets, deadline=self._harness_deadline(integration))
                    if not improved or any(not h.usable for h in improved):
                        reason = "were deferred" if any(h.status == "deferred" for h in improved) else "failed"
                        status, end_reason = "incomplete", "one or more harness targets " + reason
                    harnesses = [h for h in improved if h.usable] or harnesses
                    for h in harnesses:
                        logger.info("harness %s: %s (%s)", h.target, h.status, h.binary or "no binary")
                self.shared.stop()
            if "directed" in task.stages and not self.stop.is_set():
                self._start_stage("directed")
                groups = self._logic_groups(harnesses)
                from fbv3.continuation import import_pending
                continued = import_pending(task, self.store, groups, deadline=self.pool.deadline, stopped=self.stop)
                if continued:
                    logger.info("continued %d unfinished hypothesis(es) for independent verification", continued)
                if not groups:
                    status = "incomplete"
                    end_reason = "no usable fuzz target for the directed stage"
                else:
                    reason = self._run_parallel_groups(groups, src=src, ws_image=ws_image, llvm=llvm)
                    if reason:
                        status, end_reason = "incomplete", " | ".join(filter(None, (end_reason, reason)))
            if self.stop.is_set():
                status, end_reason = "cancelled", end_reason or "stopped by a signal"
        except (BudgetExpired, StageIncomplete) as exc:
            status, end_reason = ("cancelled" if self.stop.is_set() and not self._budget_expired.is_set() else "incomplete"), str(exc)
            logger.info("run stopped: %s", exc)
        except Exception as exc:  # noqa: BLE001 -- recorded, then re-raised after the result
            status, error = "error", f"{type(exc).__name__}: {exc}"
            logger.exception("run failed")
        finally:
            storage.close()
            if timer is not None:
                timer.cancel()
                timer.join()
            if self._budget_expired.is_set():
                status, end_reason = "incomplete", "whole-run wall-clock budget exhausted"
            if storage.reason:
                status, end_reason, error = "incomplete", storage.reason, ""
            if self.pool.refusal:
                from fbv3.budget import ProviderRefusal
                status, end_reason, error = "incomplete", str(ProviderRefusal(self.pool.refusal)), ""
            try:
                summary = self._finish(status, end_reason, error)
            finally:
                progress.close()
                for sig, previous in self._handlers.items():
                    signal.signal(sig, previous)
        return summary

    def _finish(self, status: str, end_reason: str, error: str) -> dict:
        try:
            if self.shared is not None:
                self.shared.stop()
        except Exception:  # noqa: BLE001
            pass
        docker.kill_run_containers(self.run_id)
        self._save_context()
        self.store._x("INSERT OR REPLACE INTO run_metadata (key,value) VALUES ('finalization_state','pending')")
        self.store.end_run(status, end_reason, error)
        if any(group.get("stage_status") == "running" for group in self._groups):
            from fbv3.recovery import _recover_target_progress
            self._groups = _recover_target_progress(self.store, self.run_dir, self.store.run())
        from fbv3.finding_updates import recover as recover_updates, refresh_metadata
        try:
            recover_updates(self.store, self.run_dir)
            refresh_metadata(self.store, self.run_dir)
        except Exception as exc:
            logger.warning("interrupted finding update recovery failed: %s", exc)
        from fbv3.triage import package_pending, reconcile_duplicates

        packaging_error = ""
        try:
            if (any((self.run_dir / "results/raw-crashes").glob("*/runtime.json"))
                    or any((self.run_dir / "results/raw-crashes").glob("*/*.bin"))):
                from fbv3.triage import preserve_environment
                preserve_environment(self.task, self.run_dir, self.run_dir / "shared/src")
            package_pending(self.task, self.store, self.run_dir, self.run_dir / "shared/src", logic_groups=self._groups)
        except Exception as exc:  # noqa: BLE001 -- a partial package must not hide the run result
            logger.warning("pending crash packaging failed: %s", exc)
            packaging_error = f"pending crash packaging failed: {exc}"

        pocs = []
        try:
            reconcile_duplicates(self.store, self.run_dir)
            pocs = report.package(self.store, self.run_dir)
        except Exception as exc:  # noqa: BLE001 -- original inputs remain in the run
            logger.warning("crash report packaging failed: %s", exc)
            packaging_error = (packaging_error + "; " if packaging_error else "") + f"crash report packaging failed: {exc}"
        summary = report.summarize(self.store, status=status, end_reason=end_reason, stages=self._stages,
                                   logic_groups=self._groups, elapsed_s=time.monotonic() - self._t0)
        summary["error"] = error
        summary["packaged"] = pocs
        summary["run_dir"] = str(self.run_dir)
        def delivery_failed(reason):
            self.store._x("INSERT OR REPLACE INTO run_metadata (key,value) VALUES ('report_scan_outcome',?)",
                          (json.dumps({"status": status, "end_reason": end_reason, "error": error}),))
            previous_reason = summary.get("end_reason") or ""
            summary.update(status="incomplete", end_reason=(previous_reason + "; " if previous_reason else "") + reason,
                           error=summary.get("error") or reason)
            self.store.end_run(summary["status"], summary["end_reason"], summary["error"])
        if packaging_error:
            delivery_failed("report generation failed: " + packaging_error)
        report_written = False
        try:
            summary["report"] = str(report.write_markdown(self.store, summary, self.run_dir,
                                                          restore_outcome=not bool(packaging_error)))
        except Exception as exc:  # noqa: BLE001 -- a report is not worth losing a run over
            logger.warning("the report could not be written: %s", exc)
            delivery_failed("report generation failed: " + str(exc))
        else:
            report_written = not bool(packaging_error)
        if not report_written:
            from fbv3.display import absolute_path, cli_command
            logger.warning("repair the saved reports with: %s", cli_command("recover", absolute_path(self.run_dir), "--refresh-reports"))
        report.write_result(summary, self.run_dir)
        if report_written:
            self.store._x("INSERT OR REPLACE INTO run_metadata (key,value) VALUES ('finalization_state','complete')")
        self.store.close()
        return summary
