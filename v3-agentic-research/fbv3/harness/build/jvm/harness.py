"""How Java harnesses are built, run and measured: the counterpart of ``harness.native``."""
from __future__ import annotations

import re
import shutil
import uuid
from pathlib import Path

from fbv3.common import constants
from fbv3.common.time_limit import TimeLimitReached, remaining_timeout
from fbv3.harness.build.native import NativeToolchain
from fbv3.harness.adversarial_probing.smoke import parse_stats
from fbv3.harness.stage import INFRA, RECIPE, SOURCE, BuildResult
from fbv3.core.jvm.evidence import bundle_manifest, save
from fbv3.core.jvm.runtime import MANIFEST, JavaRuntime, counts, executed, harness_dir, import_inputs, keep, manifest, package
from fbv3.common.sandbox.workspace import copy_runtime_bundle

WRITING = """\
Write one Jazzer harness in Java: {path}, `public class {name}` without a package, with
`public static void fuzzerTestOneInput(byte[] data)`. FuzzedDataProvider is allowed instead of
byte[]. Set up what has to exist once in `public static void fuzzerInitialize()`.
Jazzer provides main() and reports every exception that leaves the harness."""

BUILDING = """\
The recipe runs with bash in a fresh container; /src is a writable copy of the source, $OUT is the
output and $JAZZER_HOME/jazzer_standalone.jar holds the Jazzer API. The harnesses run on the `java` of
this image, so the classes must not need a newer JDK. Nothing has to be instrumented:
Jazzer does that when it loads the classes, and the same build is used for coverage.
- common compiles the project once with debug information (javac -g). Put its own compiled classes,
  as class directories or JARs, into $OUT/project and the JARs of its dependencies into $OUT/lib.
  Leave out tests and never compile a harness here.
- each link block compiles only its own harness into $OUT/harness/<binary>, for example
  mkdir -p $OUT/harness/<binary> && javac -g -encoding UTF-8 -cp \
"$OUT/project:$OUT/project/*:$OUT/lib/*:$JAZZER_HOME/jazzer_standalone.jar" \
-d $OUT/harness/<binary> /src/<Harness>.java
  and the further_files of that harness, if it has any.
  The blocks run at the same time in subshells: use no result of another block.
The system writes the launcher $OUT/<binary> itself. Only when the classes need more to run, common
writes $OUT/fbv3-jvm.json with any of: jvm_args, runtime_env, runtime_setup_sh (shell run before every
start, in a private working directory), runtime_files and workdir_files (paths under $OUT to keep, or to
copy into that directory), native_sanitizers (JNI code built with ASan or UBSan; install clang-18, llvm-18
and libclang-rt-18-dev for it, and give runtime_env CC=clang-18 and ASAN_SYMBOLIZER_PATH=/usr/bin/llvm-symbolizer-18), source_roots, source_excludes, source_encoding."""


class JavaToolchain(NativeToolchain):
    """Shares names, places, crash handling and finalisation with C/C++; compiling, running and
    measuring are Java's own."""


    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._fingerprint = ""
        self._recipes: dict[tuple, dict] = {}  # what a build packaged, until it is kept beside its bundle

    # -- what the sessions are told -----------------------------------------------------

    def writing_rules(self, harness) -> str:
        return WRITING.format(path="/src/" + self.source_path(harness), name=self._class(harness))

    def building_rules(self) -> str:
        return BUILDING

    def link_output(self, binary: str) -> str:
        return f"$OUT/{harness_dir(binary)}/"

    def tool_text(self) -> str:
        return ("jvm_probe runs one input and is both checks: it returns the failure, if any, and the methods, lines "
                "and branches that input executed. jvm_observe runs a small Java program against the target's classes, "
                "inspect_jvm_class shows the real signatures of a class")

    # -- names and places --------------------------------------------------------------

    @staticmethod
    def _class(harness) -> str:
        return "Fuzz_" + re.sub(r"\W", "_", harness.name, flags=re.ASCII)

    def source_path(self, harness) -> str:
        return self._class(harness) + ".java"

    def session_context(self, harness, version) -> dict:
        campaign = JavaRuntime.campaign(self.directory(harness, version) / "campaign")
        return {"jvm": self._runtime(version).context(campaign), "seed_corpus": str(campaign / "corpus"),
                "harness_names": self._own_names(version)}

    def _runtime(self, version) -> JavaRuntime:
        return JavaRuntime(self.task, Path(version.builds[self.run_build]), version.binary, self.ws.path("src"),
                           run_id=self.run_id, deadline=self.deadline, stopped=self.stopped)

    # -- building ------------------------------------------------------------------------

    def build(self, harnesses, recipe: dict) -> dict[str, BuildResult]:
        """One command for every harness; what it leaves is the run build and the coverage build."""
        from fbv3.harness.build.batch import script_for
        results = {h.name: BuildResult(binary=h.versions[-1].binary) for h in harnesses}
        image, compiled = self._compile(harnesses, recipe, self.run_build)
        for harness in harnesses:
            version, result, built = harness.versions[-1], results[harness.name], compiled[harness.name]
            script = self.directory(harness, version) / "build.sh"
            script.write_text(script_for(recipe, [harness.name]))
            result.recipe, result.image = str(script), image
            if not built.ok:
                result.failure = INFRA if built.infra else SOURCE if built.failure_stage == "source" else RECIPE
                result.log = "build: " + built.feedback()
                continue
            bundle = self.directory(harness, version) / "out"
            shutil.rmtree(bundle, ignore_errors=True)
            copy_runtime_bundle(Path(built.out_dir), bundle, version.binary)
            keep(bundle, self._recipes.pop((harness.name, version.number)), image=image,
                 source_sha256=self._source_fingerprint())
            result.builds = {self.run_build: str(bundle), "coverage": str(bundle)}
        return results

    def _source_fingerprint(self) -> str:
        from fbv3.common.provenance import source_fingerprint
        with self._lock:
            self._fingerprint = self._fingerprint or source_fingerprint(self.ws.path("src"), deadline=self.deadline)
            return self._fingerprint

    def _build_variables(self) -> dict[str, str]:
        return {**super()._build_variables(), "JAZZER_HOME": "/opt/jazzer"}

    def _build_options(self, recipe: dict) -> dict:
        """What ``build_batch`` needs beyond the C/C++ arguments."""
        from fbv3.harness.build.batch import script_for

        def finish(out, item):
            self._recipes[item.harness, item.version] = package(
                out, binary=item.binary, target_class=Path(item.path).stem, path=item.path, code=item.code,
                build_sh=script_for(recipe, [item.harness]), rss_limit_mb=self.task.directed.rss_limit_mb,
                cpus=self.task.directed.fuzzer_cpus)
        return {"package": finish}

    # -- the smoke run -----------------------------------------------------------------------

    def smoke(self, harness, version) -> dict:
        from fbv3.core.fuzz.replay_status import failure_reason
        seconds = constants.SMOKE_SECONDS
        runtime = self._runtime(version)
        with self._smoke_slots()[1].slot(), self.store.working("smoke", f"Fuzz {harness.name} v{version.number}", harness=harness.name):
            for _ in range(constants.MAX_RETRIES_PER_BUILD + 1):
                remaining_timeout(1, self.deadline, self.stopped)
                campaign = runtime.campaign(self.ws.path(f"logs/{harness.name}/smoke-{uuid.uuid4().hex[:8]}"))
                import_inputs(self.directory(harness, version) / "campaign/corpus", campaign)
                result = runtime.fuzz(campaign, seconds, max_crashes=1000)
                output = (campaign / "fuzzer.log").read_text(errors="replace")
                crashes = sorted(p for p in (campaign / "crashes").iterdir() if p.is_file())
                infra = failure_reason(output, result.returncode) if result.returncode and not crashes else ""
                if not infra:
                    break
        stats = {"edges": 0, "features": 0, "exec_s": 0, **parse_stats(output)}
        corpus = self.directory(harness, version) / "corpus"
        corpus.mkdir(parents=True, exist_ok=True)
        import_inputs(campaign / "corpus", self.directory(harness, version))
        measured = self._measure(harness, runtime, campaign)
        self.store.emit("harness_smoke", harness=harness.name, version=version.number, seconds=seconds,
                        edges=stats["edges"], exec_s=stats["exec_s"], crashes=len(crashes), infra=infra or None,
                        **{k: v for k, v in measured.items() if k != "uncovered"})
        return {"seconds": seconds, **stats, "infra": infra, "output_tail": output[-4000:], "crash_paths": crashes,
                "coverage": measured, "corpus_dirs": [str(corpus)]}

    def _measure(self, harness, runtime: JavaRuntime, campaign: Path) -> dict:
        try:
            measured = runtime.coverage(campaign, "coverage")
        except TimeLimitReached:
            raise
        except (RuntimeError, OSError) as exc:
            return {"entries": {name: False for name in harness.entries}, "uncovered": [], "error": str(exc)[-2000:]}
        reached = {m["file"] for m in measured["methods"] if m["covered"]}
        missed = sorted(((line["branches_missed"], file, line["line"]) for file, lines in measured["lines"].items()
                         if file in reached for line in lines if line["branches_missed"]), reverse=True)
        return {**counts(measured), "entries": {name: executed(measured, name) for name in harness.entries},
                "uncovered": [f"{file}:{line} ({n} branches)" for n, file, line in missed[:20]]}

    # -- the finished harness ------------------------------------------------------------------------

    def _finished_builds(self) -> tuple[str, ...]:
        return ()  # Jazzer's detectors are always on; there is no other Java build to make

    def finalise(self, harness, version) -> None:
        saved = manifest(Path(version.builds[self.run_build]))
        super().finalise(harness, version)
        bundle = Path(version.builds[self.run_build])
        if bundle_manifest(bundle) != saved["files"]:
            raise RuntimeError("the kept Java build differs from the one that was tested")
        save(bundle.parent / MANIFEST, saved)
