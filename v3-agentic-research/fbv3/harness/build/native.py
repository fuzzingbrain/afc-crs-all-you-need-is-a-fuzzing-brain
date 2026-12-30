"""How C and C++ harnesses are built, run and measured."""

from __future__ import annotations

import logging
import shutil
import threading
import time
import uuid
from pathlib import Path

from fbv3.common import constants, crash_inputs
from fbv3.common.time_limit import remaining_timeout
from fbv3.harness.build.batch import HarnessBuild, HarnessSource, build_batch, script_for
from fbv3.harness.build.builder import classify_infra
from fbv3.core.fuzz import coverage
from fbv3.core.fuzz.corpus import import_directories
from fbv3.core.fuzz.fuzzer import CrashMonitor
from fbv3.harness.adversarial_probing import smoke_pool
from fbv3.harness.build.environment import EnvironmentUnavailable, InstallFailed, prepare_base, project_image, trial_container
from fbv3.harness.adversarial_probing.reachability import check_entry
from fbv3.harness.adversarial_probing.smoke import RUN_ENV, smoke
from fbv3.harness.stage import INFRA, RECIPE, SOURCE, BuildResult
from fbv3.common.provenance import record_image
from fbv3.common.sandbox.workspace import copy_runtime_bundle

logger = logging.getLogger(__name__)
COVERAGE = "coverage"


WRITING = """\
Write one libFuzzer source file in {language}. It is compiled at /src/{path}, in the project
root; resolve quoted includes from there. Define {signature}.
The fuzzing engine provides main(). You can check its syntax with `gcc -fsyntax-only` or `g++ -fsyntax-only`.
The build is what counts: a header that the build generates or installs can be missing here, and that is
no fault of the source."""

BUILDING = """\
The recipe runs through OSS-Fuzz's `compile` with /src as a writable copy of the source, once per
instrumentation. $CC, $CXX, $CFLAGS, $CXXFLAGS, $LIB_FUZZING_ENGINE, $OUT and $WORK are set.
Compile everything with $CC and $CXX: the fuzzing engine and the coverage tools belong to that clang.
Never install or select another C/C++ compiler; when the project rejects this one, change its flags.
- common builds the project once, with $CFLAGS and $CXXFLAGS so that the library itself is
  instrumented, using $FBV3_BUILD_JOBS jobs. Never compile a harness in common, and return to /src.
- each link block compiles only its own harness from its /src path, with its further_files, and links it with the library and
  $LIB_FUZZING_ENGINE, keeping the sanitizer flags, into $OUT/<binary>. The blocks run at the same
  time in subshells: use separate object files, absolute paths, and no result of another block.
The build output is moved before a target runs: link the project statically, or keep its shared
libraries below $OUT with a run path relative to $ORIGIN, never one below /out.
Take configuration macros, generated headers and link dependencies from the configured build instead
of guessing. Build in the source tree or $WORK so that coverage keeps the source paths. List extra data
files a harness needs at run time in $OUT/<binary>.runtime.json as
{"format": "fbv3-runtime-v1", "files": [...]}, with paths relative to $OUT; copy files from elsewhere into $OUT first."""
LIMITS = ("timeout", "out-of-memory")  # replay results of an input that is too slow or too greedy


class NativeToolchain:

    def __init__(self, task, store, ws, *, run_id: str, run_dir: Path, deadline=None, stopped=None):
        self.task, self.store, self.ws = task, store, ws
        self.run_id, self.run_dir = run_id, Path(run_dir)
        self.deadline, self.stopped = deadline, stopped
        self.run_build = task.directed.sanitizer  # what the harness is tested, smoked and fuzzed with
        self._seen: set[Path] = set()
        self._lock = threading.Lock()
        self._smokes = None
        self._bases: dict[str, str] = {}

    # -- what the sessions are told -----------------------------------------------------

    def writing_rules(self, harness) -> str:
        cpp = self.task.language == "c++"
        return WRITING.format(language="C++" if cpp else "C", path=self.source_path(harness), signature=(
            'extern "C" ' if cpp else "") + "int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)")

    def building_rules(self) -> str:
        return BUILDING

    def link_output(self, binary: str) -> str:
        """Where the link block of one harness leaves its result."""
        return "$OUT/" + binary

    def tool_text(self) -> str:
        return ("reach_probe is the reach check (GDB: does one input get to a function or file:line), run_target "
                "is the run check (does one input trigger an error; detect_leaks=true also reports leaks)")

    # -- names and places --------------------------------------------------------------

    def directory(self, harness, version=None) -> Path:
        root = self.ws.path(f"builds/{harness.name}")
        return root if version is None else root / f"v{version.number}"

    def source_path(self, harness) -> str:
        return f"fbv3_{harness.name}" + (".cc" if self.task.language == "c++" else ".c")

    def binary_name(self, harness) -> str:
        return "fuzz_" + harness.name.replace(".", "_")

    def session_context(self, harness, version) -> dict:
        """What the run and reach checks and ``create_seed`` need for one version."""
        binary = Path(version.builds[self.run_build]) / version.binary
        seeds = self.directory(harness, version) / "seeds"
        seeds.mkdir(parents=True, exist_ok=True)
        return {"target_bin": self.ws.to_container(binary), "seed_corpus": str(seeds),
                "harness_names": self._own_names(version)}

    @staticmethod
    def _own_names(version) -> list[str]:
        """What belongs to the harness and not to the library, for signatures."""
        return [version.binary, *[Path(name).stem for name in version.paths]]

    def save_source(self, harness, code: dict) -> dict:
        directory = self.ws.path(f"builds/{harness.name}/v{len(harness.versions) + 1}")
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / self.source_path(harness)
        path.write_text(code["code"])
        parts = code.get("parts") or {}
        for name, text in parts.items():
            (directory / name).write_text(text)
        return {"extra_sources": [str(directory / name) for name in parts], "path": self.source_path(harness), "source_path": str(path), "source_root": str(directory),
                "notes": code.get("notes", ""), "binary": self.binary_name(harness)}

    # -- building ------------------------------------------------------------------------

    def build(self, harnesses, recipe: dict) -> dict[str, BuildResult]:
        """The run build and the coverage build of every harness, one command each."""
        results = {h.name: BuildResult(binary=h.versions[-1].binary) for h in harnesses}
        for sanitizer in (self.run_build, COVERAGE):
            left = [h for h in harnesses if not results[h.name].failure]
            image, compiled = self._compile(left, recipe, sanitizer) if left else ("", {})
            for name, built in compiled.items():
                result = results[name]
                result.image = image
                if built.ok:
                    result.builds[sanitizer] = built.out_dir
                    continue
                result.failure = (INFRA if built.infra else SOURCE if built.failure_stage == "source" else RECIPE)
                result.log = f"{sanitizer} build: {built.feedback()}"
        for harness in harnesses:
            script = self.directory(harness, harness.versions[-1]) / "build.sh"
            script.write_text(script_for(recipe, [harness.name]))
            results[harness.name].recipe = str(script)
        return results

    def _build_variables(self) -> dict[str, str]:
        """What a build script finds in its environment, apart from the compiler flags."""
        return {"SRC": "/src", "OUT": "/out", "WORK": "/work"}

    def prepare(self, base: str) -> str:
        """The image behind a base, downloaded or built when it is first chosen."""
        if base not in self._bases:
            with self.store.working("build", f"Prepare the build image {base}; the first time takes a while"):
                self._bases[base] = prepare_base(self.task, base, directory=self.ws.path("builds/environments"),
                                                 deadline=self.deadline, stopped=self.stopped)
        return self._bases[base]

    def trial(self, harnesses, base: str):
        """The container the build agent finds out in what the project needs."""
        return trial_container(
            [HarnessSource.of(h.name, h.versions[-1]) for h in harnesses], source=self.ws.path("src"),
            image=self.prepare(base), directory=self.ws.path("builds/environments"),
            environment=self._build_variables(), limits=self.task.limits, run_id=self.run_id,
            deadline=self.deadline, stopped=self.stopped)

    def _image(self, recipe: dict) -> str:
        """The project image: the chosen base with the install commands run on it."""
        base = self.prepare(recipe["base"])
        with self.store.working("build", "Prepare the project image"):
            image = project_image(recipe["install"], base, directory=self.ws.path("builds/environments"),
                                  timeout_s=constants.BUILD_TIMEOUT_S, deadline=self.deadline, stopped=self.stopped)
        record_image(self.run_dir, image, deadline=self.deadline)
        return image

    def _compile(self, harnesses, recipe: dict, sanitizer: str) -> tuple[str, dict]:
        """The project image and what one command built in it, harness by harness."""
        cfg = self.task.harness
        items = [HarnessSource.of(h.name, h.versions[-1]) for h in harnesses]
        root = self.ws.path(f"builds/batches/{uuid.uuid4().hex}")
        started = time.monotonic()
        try:
            image = self._image(recipe)
        except (InstallFailed, EnvironmentUnavailable) as exc:
            infra = "docker" if isinstance(exc, EnvironmentUnavailable) else classify_infra(str(exc), 1)
            self.store.emit("project_image", ok=False, infra=infra or None, error=str(exc)[-2000:])
            return "", {i.harness: HarnessBuild(False, sanitizer, "", failure_stage="install", infra=infra,
                                                error="the install commands failed", log_excerpt=str(exc)) for i in items}
        with self.store.working("build", f"Compile {len(items)} harness(es) with {sanitizer}", sanitizer=sanitizer):
            results = build_batch(
                items, image=image, source_dir=self.ws.path("src"),
                recipe=script_for(recipe, [i.harness for i in items]), build_dir=root, sanitizer=sanitizer,
                engine="libfuzzer", language=self.task.language,
                context_guidance=constants.CONTEXT_GUIDANCE, run_id=self.run_id,
                timeout_s=remaining_timeout(constants.BUILD_TIMEOUT_S, self.deadline, self.stopped),
                memory_mb=cfg.build_memory_mb, cpus=cfg.build_cpus,
                stopped=self.stopped, **self._build_options(recipe))
        elapsed = round(time.monotonic() - started, 1)
        for item in items:
            result = results[item.harness]
            self.store.emit("harness_build", harness=item.harness, version=item.version, sanitizer=sanitizer,
                            ok=result.ok, failure_stage=result.failure_stage or None, infra=result.infra or None,
                            error=result.error or None, log=result.log_path, elapsed_s=elapsed, batch_size=len(items))
        return image, results

    def _build_options(self, recipe: dict) -> dict:
        """What ``build_batch`` needs beyond the arguments of C and C++."""
        return {}

    # -- the smoke run -----------------------------------------------------------------------

    def _smoke_slots(self):
        """How much memory each smoke run gets, and the queue that lets them start."""
        with self._lock:
            if self._smokes is None:
                plan = smoke_pool.plan(self.task, self.task.harness.smoke_parallelism)
                self._smokes = plan, smoke_pool.Admission(plan, stopped=self.stopped)
            return self._smokes

    def smoke(self, harness, version) -> dict:
        from fbv3.common.sandbox import docker
        plan, admission = self._smoke_slots()
        runner = smoke_pool.container_runner(self.ws, plan, image=version.image, run_id=self.run_id, env=RUN_ENV,
                                             pids=self.task.limits.ws_pids, stopped=self.stopped, deadline=self.deadline)
        context = self.session_context(harness, version)
        with admission.slot(), self.store.working("smoke", f"Fuzz {harness.name} v{version.number}", harness=harness.name):
            for _ in range(constants.MAX_RETRIES_PER_BUILD + 1):
                remaining_timeout(1, self.deadline, self.stopped)
                result = smoke(runner, binary=context["target_bin"], work_dir=f"/ws/logs/{harness.name}",
                               seconds=constants.SMOKE_SECONDS,
                               seeds=self.ws.to_container(Path(context["seed_corpus"])),
                               rss_limit_mb=docker.rss_limit(plan.cap_mb, self.task.directed.rss_limit_mb))
                if not result["infra"]:
                    break
        corpus = self.directory(harness, version) / "corpus"
        import_directories([d for d in (self.ws.to_host(result["corpus_dir"]),) if d.is_dir()], corpus)
        crashes = self.ws.to_host(result["crash_dir"])
        result["crash_paths"] = sorted(p for p in crashes.iterdir() if p.is_file()) if crashes.is_dir() else []
        measured = self._measure(harness, version, corpus)
        self.store.emit("harness_smoke", harness=harness.name, version=version.number, seconds=result["seconds"],
                        edges=result["edges"], exec_s=result["exec_s"], crashes=len(result["crash_paths"]),
                        infra=result["infra"] or None, **{k: v for k, v in measured.items() if k != "uncovered"})
        return {**result, "coverage": measured, "corpus_dirs": [str(corpus)]}

    def _measure(self, harness, version, corpus: Path) -> dict:
        rows, error = coverage.collect_functions(
            self.ws.in_image(version.image), coverage_binary=self.ws.to_container(Path(version.builds[COVERAGE]) / version.binary),
            corpus_dir=self.ws.to_container(corpus), timeout_s=remaining_timeout(300, self.deadline, self.stopped))
        project = coverage.project_functions(rows, version.paths, exclude_ambiguous=True)
        total = {key: sum(getattr(row, key) for row in project)
                 for key in ("lines_covered", "lines_total", "branches_covered", "branches_total")}
        entries = {name: check_entry(rows, name, error=error, harness_files=version.paths)["passed"]
                   for name in harness.entries}
        partly = sorted((r for r in project if r.execution_count and coverage.has_uncovered(r)),
                        key=coverage.exploration_order)
        return {**total, "functions_covered": sum(r.execution_count > 0 for r in project),
                "functions_total": len(project), "entries": entries,
                "uncovered": [f"{r.name} ({r.file}:{r.start_line})" for r in partly[:20]],
                **({"error": error} if error else {})}

    # -- crashes ---------------------------------------------------------------------------------

    def _monitor(self, harness, version) -> CrashMonitor:
        return CrashMonitor(
            harness=harness.name, version=version.number, store=self.store,
            image=version.image, build_out=Path(version.builds[self.run_build]),
            binary=version.binary, harness_names=self._own_names(version),
            save_dir=self.directory(harness, version) / "crashes", run_id=self.run_id,
            deadline=self.deadline, stopped=self.stopped,
            raw_dir=crash_inputs.version_dir(self.run_dir, harness.at(version.number)))

    def report_crashes(self, harness, version, inputs) -> list[dict]:
        """Replay new crashing inputs on this exact version and put them on the triage queue.

        An input that only runs out of time or memory is no crash and is not triaged; it is
        returned with ``limit`` because it can show an endless loop in the harness."""
        monitor, reported = self._monitor(harness, version), []
        monitor.save_dir.mkdir(parents=True, exist_ok=True)
        for path in inputs:
            with self._lock:
                new = path not in self._seen
                self._seen.add(path)
            before = dict(monitor.skipped)
            record = monitor.handle("harness", path) if new else None
            if record:
                reported.append(record)
            reported += [{"limit": why, "artifact": str(path)} for why in LIMITS
                         if monitor.skipped.get(why, 0) > before.get(why, 0)]
        return reported

    def fails(self, version, exposing: str) -> bool:
        """Does this input also crash ``version``?"""
        from fbv3.core.fuzz import signature
        from fbv3.core.fuzz.fuzzer import reproduce
        path = self.ws.to_host(exposing) if exposing.startswith(("/ws/", "/src/")) else Path(exposing)
        if not path.is_file():
            return False
        output, code = reproduce(image=version.image,
                                 build_out=Path(version.builds[self.run_build]), binary=version.binary, artifact=path,
                                 run_id=self.run_id, timeout_s=remaining_timeout(120, self.deadline, self.stopped),
                                 stopped=self.stopped)
        found = signature.compute_signature(output, harness_names=self._own_names(version), exit_code=code)
        return bool(found and found.crash_class)

    # -- the finished harness ------------------------------------------------------------------------

    def finalise(self, harness, version) -> None:
        """Add the other builds the task asks for and keep the harness under final/.

        Harnesses are tested and smoke-run with libFuzzer; a task for another engine
        gets the finished harness built for that engine here."""
        final = self.ws.path(f"final/{harness.name}")
        shutil.rmtree(final, ignore_errors=True)
        final.mkdir(parents=True)
        builds = dict(version.builds)
        if self.task.engine != "libfuzzer":
            del builds[self.run_build]
        for sanitizer in dict.fromkeys((self.run_build, *self._finished_builds())):
            if sanitizer in builds:
                continue
            out, error = self._extra_build(harness, version, sanitizer)
            if out:
                builds[sanitizer] = out
            elif sanitizer == self.run_build:
                raise RuntimeError(error)
            else:  # the harness itself is finished; the missing build is on record
                harness.reason = "; ".join(filter(None, (harness.reason, error)))
        kept: dict[str, str] = {}  # one build can serve for several purposes
        for sanitizer, out in builds.items():
            if out not in kept:
                copy_runtime_bundle(Path(out), final / sanitizer, version.binary)
                kept[out] = str(final / sanitizer)
            version.builds[sanitizer] = kept[out]
        for name in (*version.sources, version.recipe):
            shutil.copy2(name, final / Path(name).name)
        if version.install.strip():
            (final / "install.sh").write_text(version.install + "\n")
        corpus = final / "corpus"
        import_directories([Path(d) for d in version.corpus_dirs], corpus)
        version.source_path, version.source_root = str(final / Path(version.source_path).name), str(final)
        version.extra_sources = [str(final / Path(p).name) for p in version.extra_sources]
        version.recipe, version.corpus_dirs = str(final / "build.sh"), [str(corpus)]

    def _finished_builds(self) -> tuple[str, ...]:
        return tuple(self.task.harness.sanitizers)

    def _extra_build(self, harness, version, sanitizer: str) -> tuple[str, str]:
        """(output directory, "") or ("", why there is none)."""
        cfg = self.task.harness
        source = HarnessSource.of(harness.name, version)
        for _ in range(constants.MAX_RETRIES_PER_BUILD + 1):
            result = build_batch(
                [source], image=version.image, source_dir=self.ws.path("src"),
                recipe=Path(version.recipe).read_text(), build_dir=self.ws.path(f"builds/batches/{uuid.uuid4().hex}"),
                sanitizer=sanitizer, engine=self.task.engine, language=self.task.language,
                context_guidance=constants.CONTEXT_GUIDANCE, run_id=self.run_id,
                timeout_s=remaining_timeout(constants.BUILD_TIMEOUT_S, self.deadline, self.stopped),
                memory_mb=cfg.build_memory_mb, cpus=cfg.build_cpus,
                stopped=self.stopped)[harness.name]
            if result.ok:
                return result.out_dir, ""
            if not result.infra:
                break
        return "", f"the {sanitizer} build of the finished harness failed: {result.feedback()[:2000]}"
