"""Teach a plain C/C++ source tree to build a fuzz target.

The harness stage borrows a project's own OSS-Fuzz build. This stage comes
before it and removes that requirement: an agent writes the ``build.sh``
(reusing the project's own integration when the tree has one) plus a first
harness, and what it produces -- a build script, a harness path, an ASan build
and a coverage build -- is exactly what the later stages need. So any source
tree becomes an input, and nothing downstream changes.

The gate is the same idea as the harness stage's, with one addition that
matters more than all the others: **a coverage build must show the project's
own functions**. ``llvm-cov`` reports only the translation units that were
instrumented, so if build.sh compiled the library without ``$CFLAGS`` -- or
linked a system package -- the project's files are simply absent. That build
succeeds, fuzzes fast and finds nothing, which is indistinguishable from a
library with no bugs; it is the one failure this stage must never pass.
"""

from __future__ import annotations

import json
import logging
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from fbv3 import prompts
from fbv3.build.workspace_build import build_workspace
from fbv3.config import Target, Task
from fbv3.config import ConfigError
from fbv3.budget import pool_timeout
from fbv3.fuzz import coverage
from fbv3.harness.pipeline import HarnessOutcome, gate, preserve_smoke_corpus, required_builds
from fbv3.runtime.pool import AgentPool
from fbv3.sandbox import docker
from fbv3.sandbox.workspace import Workspace, copy_runtime_bundle

logger = logging.getLogger(__name__)


@dataclass
class Integration(HarnessOutcome):
    """A harness outcome that also carries how the tree is built."""

    build_sh: str = ""
    harness_path: str = ""
    source_dir: str = ""
    entry_function: str = ""
    gate_result: dict = field(default_factory=dict)


def _read_json(path: Path) -> dict:
    try:
        value = json.loads(path.read_text())
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError):
        return {}


def read_initial_build(path: Path) -> dict:
    data = _read_json(path)
    required = ("build_sh", "harness_path", "harness_code")
    # Older integrated-harness sessions saved their recipe in ctx.json and
    # their most recent successful source in last_build.json/harness.json.
    # Recover that repair without modifying the original session evidence.
    if isinstance(data.get("code"), str) and data.get("overlay"):
        context = _read_json(path.parent.parent / "ctx.json")
        recipe = data.get("build_sh") or (context.get("build_sh")
            if context.get("harness_path") == data["overlay"] else "")
        if recipe:
            data = {**data, "build_sh": recipe, "harness_path": data["overlay"],
                    "harness_code": data["code"],
                    "entry_function": data.get("entry_function") or context.get("entry_function", "")}
    if not all(isinstance(data.get(key), str) and data[key].strip() for key in required):
        raise ConfigError(f"saved integration draft is incomplete: {path}")
    return {key: data[key] for key in (*required, "binary", "target_name", "error", "build_log_excerpt", "entry_function")
            if isinstance(data.get(key), str)}


class _OneOff:
    """A throwaway container, shaped like a Workspace for ``coverage`` to use."""

    def __init__(self, image: str, cov_out: Path, run_id: str = "", corpus_dir: Path | None = None,
                 memory_mb: int = 1024, cpus: float = 1.0, stopped=None):
        self.image, self.cov_out, self.run_id = image, Path(cov_out).resolve(), run_id
        self.memory_mb, self.cpus = memory_mb, cpus
        self.stopped = stopped
        self.prof = Path(tempfile.mkdtemp(prefix="fbv3-prof-"))
        self._own_corpus = corpus_dir is None
        self.corpus = Path(corpus_dir).resolve() if corpus_dir is not None else Path(tempfile.mkdtemp(prefix="fbv3-corpus-"))

    def exec(self, argv, *, timeout: int = 900, stdin: bytes | None = None, **_) -> subprocess.CompletedProcess:
        cmd = ["docker", "run", "--rm", *(["-i"] if stdin is not None else []), "--entrypoint", argv[0],
               *docker.label_args(self.run_id, "probe"), "--user", docker.uid_gid(),
               "-e", "HOME=/tmp", "--network", "none", *docker.resource_args(self.memory_mb, self.cpus),
               *docker.bind_mount(self.cov_out, "/cov", "ro"), *docker.bind_mount(self.prof, "/ws/coverage"),
               *docker.bind_mount(self.corpus, "/corpus", "ro"), self.image, *argv[1:]]
        return docker.run_container(cmd, timeout=timeout, **({"input": stdin} if stdin is not None else {}),
                                    **({"stopped": self.stopped} if self.stopped is not None else {}))

    def cleanup(self) -> None:
        shutil.rmtree(self.prof, ignore_errors=True)
        if self._own_corpus:
            shutil.rmtree(self.corpus, ignore_errors=True)


def instrumented_functions(*, image: str, cov_out: Path, binary: str, run_id: str = "",
                           timeout_s: int = 900, corpus_dir: Path | None = None,
                           memory_mb: int = 1024, cpus: float = 1.0, stopped=None) -> tuple[list, str]:
    """(project functions llvm-cov knows about, error).

    Empty with no error means the build is not instrumented: the library's
    translation units never reached the coverage mapping.
    """
    one = _OneOff(image, cov_out, run_id, corpus_dir, memory_mb, cpus, stopped)
    try:
        return coverage.collect_functions(one, coverage_binary=f"/cov/{binary}",
                                          corpus_dir="/corpus", timeout_s=timeout_s)
    finally:
        one.cleanup()


class IntegrateStage:
    def __init__(self, task: Task, store, pool: AgentPool, ws: Workspace, *, run_id: str, run_dir: Path):
        self.task, self.store, self.pool, self.ws = task, store, pool, ws
        self.run_id, self.run_dir = run_id, run_dir
        self.cfg = task.integrate
        self.source_dir = ws.path("src")
        from fbv3.policy import generation_context
        self.policy_context = generation_context(task, ws.path("src"))
        from fbv3.program_analysis import context
        self.policy_context += context(run_dir)

    # -- helpers -------------------------------------------------------------------------

    def _ctx(self, slug: str) -> dict:
        return {
            "container": self.ws.container, "ws_root": str(self.ws.root), "run_id": self.run_id,
            "source_dir": str(self.source_dir), "base_image": self.cfg.base_image,
            "language": self.task.language, "builds_dir": str(self.ws.path(f"builds/{slug}")),
            "seed_corpus": str(self.ws.path(f"state/harness-seeds/{slug}")),
            "allow_network": self.cfg.allow_network, "build_timeout_s": self.cfg.build_timeout_s,
            "build_memory_mb": self.cfg.build_memory_mb, "build_cpus": self.cfg.build_cpus,
            "sanitizers": list(self.task.harness.sanitizers),
            "smoke_seconds": self.task.harness.smoke_seconds,
            "min_edges": self.task.harness.min_edges, "min_exec_s": self.task.harness.min_exec_s,
            "probe_memory_mb": self.task.limits.ws_memory_mb,
            "smoke_rss_limit_mb": self.task.directed.rss_limit_mb,
            "context_guidance": self.task.directed.context_guidance,
        }

    def _session(self, system: str, task: str, slug: str):
        return self.pool.run("integrator", scope="integrate", system=system, task=task + self.policy_context,
                             tools=prompts.ROLE_TOOLS["integrator"], ctx=self._ctx(slug),
                             session_root=self.ws.path("sessions"), subject=slug)

    # -- the gate -------------------------------------------------------------------------

    def _check(self, slug: str, sub: dict, expected_entry: str = "", round_no: int = 1) -> tuple[dict, str]:
        """(record, feedback). Feedback empty means the candidate passed."""
        build_out = Path(sub["build_dir"]) / "out"
        binary = sub["binary"]
        if not (build_out / binary).is_file():
            return {"stage": "binary"}, ("The submitted build has no fuzz target at "
                                         f"$OUT/{binary}. Rebuild and check what build.sh wrote.")

        # The decisive check: a coverage build must know the project's own code.
        cov_dir = self.ws.path(f"builds/{slug}/checks-{round_no}/coverage")
        build_timeout = pool_timeout(self.pool, self.cfg.build_timeout_s)
        logger.info("%s: building the independent coverage target %s (up to %ds)", slug, binary, build_timeout)
        with self.store.working("build", f"Compile {binary} with coverage", target=slug, sanitizer="coverage"):
            cov = build_workspace(
                base_image=self.cfg.base_image, source_dir=self.source_dir,
                build_sh=sub["build_sh"], harness_files={sub["harness_path"]: sub["harness_code"]},
                build_dir=cov_dir, sanitizer="coverage", engine="libfuzzer", context_guidance=self.task.directed.context_guidance,
                language=self.task.language, run_id=self.run_id, timeout_s=build_timeout,
                memory_mb=self.cfg.build_memory_mb, cpus=self.cfg.build_cpus,
                allow_network=self.cfg.allow_network, expected_binary=binary, stopped=self.pool.stopped)
        if not cov.ok:
            return ({"stage": "coverage_build", "error": cov.error},
                    "The same build.sh must also work for a coverage build (SANITIZER=coverage), "
                    "which the bug-hunting stage needs. It failed:\n" + cov.feedback()[:2500])

        coverage_timeout = pool_timeout(self.pool, 900)
        logger.info("%s: checking the project's coverage mapping (up to %ds)", slug, coverage_timeout)
        rows, err = instrumented_functions(image=self.cfg.base_image, cov_out=Path(cov.out_dir),
                                           binary=cov.binary, run_id=self.run_id, timeout_s=coverage_timeout,
                                           memory_mb=self.cfg.build_memory_mb, cpus=self.cfg.build_cpus,
                                           stopped=self.pool.stopped)
        if err:
            return ({"stage": "coverage_export", "error": err},
                    "The coverage build produced no usable coverage data: " + err[:1200]
                    + "\nKeep $CFLAGS/$CXXFLAGS on the final compiler link command as well as compilation, "
                      "and link $LIB_FUZZING_ENGINE. A fixed -fsanitize=address link can omit the LLVM profile runtime.")
        rows = [row for row in rows if not coverage.is_harness_function(
            row.name, row.file, [sub["harness_path"]])]
        files = sorted({r.file for r in rows})
        if not rows:
            return ({"stage": "instrumentation", "functions": 0},
                    "The library is NOT instrumented. A coverage build of your build.sh contains none "
                    "of the project's own functions, which means its translation units were compiled "
                    "without $CFLAGS -- or build.sh linked a prebuilt or system copy of the library "
                    "instead of building it from source. The build works and the fuzzer runs, but the "
                    "sanitizer never checks the library's memory, so no bug in it can ever be found. "
                    "Pass $CFLAGS/$CXXFLAGS into the library's own compilation "
                    "(CC=$CC CFLAGS=\"$CFLAGS\" ./configure, cmake -DCMAKE_C_FLAGS=\"$CFLAGS\", "
                    "make CFLAGS=\"$CFLAGS\") and link the static library you just built.")

        # Then the ordinary harness gate: static principles + our own smoke run.
        shutil.rmtree(self.ws.path("out/address"), ignore_errors=True)
        copy_runtime_bundle(build_out, self.ws.path("out/address"), binary)
        logger.info("%s: running the independent %ds smoke check", slug, self.task.harness.smoke_seconds)
        g = gate(self.ws, self.task, code=sub["harness_code"],
                 binary_container=f"/ws/out/address/{binary}", harness_names=[binary],
                 seed_corpus=self.ws.to_container(self.ws.path(f"state/harness-seeds/{slug}")))
        record = {"stage": "gate", "functions": len(rows), "files": len(files),
                  "coverage_out": cov.out_dir, "coverage_binary": cov.binary, "gate": g}
        if g.get("infra"):
            return ({"stage": "infra", "error": g["infra"]},
                    "INFRA: the smoke run could not start (" + g["infra"] + "). Nothing is wrong with "
                    "your build as far as this tells us; it will be retried.")
        errors = [f for f in g["findings"] if f["severity"] == "error"]
        if errors:
            return record, ("The first harness has a defect the checks reject:\n"
                            + "\n".join(f"{f['principle']}: {f['message']}" for f in errors))
        verdict = g["smoke"]["verdict"]
        if verdict == "no_run":
            return record, ("The fuzz target does not run at all, so the link is wrong even though the "
                            "build succeeded:\n" + g["smoke"].get("output_tail", "")[-1500:])
        if verdict == "resource_limit":
            return record, (g["smoke"]["detail"] + " Prefer small iteration-local scratch storage with checked "
                            "growth when the public API requires more capacity. Do not mask target inputs or "
                            "disable sanitizer checks.\n" + g["smoke"].get("output_tail", "")[-1500:])
        if verdict == "dead":
            return record, (f"The build is instrumented ({len(rows)} functions over {len(files)} files), "
                            "but fuzzing the harness barely covers anything: "
                            f"{g['smoke'].get('edges')} edges. The harness is not reaching the library's "
                            "logic -- check that the input actually drives the entry point.")
        if expected_entry and "analysis" in self.task.stages:
            from fbv3.harness.reachability import check_entry, feedback
            corpus = self.ws.to_host(g["smoke"]["corpus_dir"]) if g["smoke"].get("corpus_dir") else None
            reached, error = instrumented_functions(image=self.cfg.base_image, cov_out=Path(cov.out_dir),
                binary=cov.binary, run_id=self.run_id, corpus_dir=corpus,
                timeout_s=pool_timeout(self.pool, 180), memory_mb=self.cfg.build_memory_mb, cpus=self.cfg.build_cpus,
                stopped=self.pool.stopped)
            entry_gate = check_entry(reached, expected_entry, error=error,
                                     harness_files=[sub["harness_path"]])
            record["entry_reachability"] = entry_gate
            if not entry_gate["passed"]:
                record["stage"] = "entry_reachability"
                return record, feedback(entry_gate)
        return record, ""

    def _complete_builds(self, slug: str, round_no: int, sub: dict, record: dict) -> str:
        builds = {"address": str(Path(sub["build_dir"]) / "out"), "coverage": record["coverage_out"]}
        failures = []
        for san in required_builds(self.task):
            if san in builds:
                continue
            with self.store.working("build", f"Compile {sub['binary']} with {san}", target=slug, sanitizer=san):
                extra = build_workspace(
                    base_image=self.cfg.base_image, source_dir=self.source_dir, build_sh=sub["build_sh"],
                    harness_files={sub["harness_path"]: sub["harness_code"]},
                    build_dir=self.ws.path(f"builds/{slug}/checks-{round_no}/{san}"), sanitizer=san,
                    engine="libfuzzer", context_guidance=self.task.directed.context_guidance, language=self.task.language, run_id=self.run_id,
                    timeout_s=pool_timeout(self.pool, self.cfg.build_timeout_s),
                    memory_mb=self.cfg.build_memory_mb, cpus=self.cfg.build_cpus,
                    allow_network=self.cfg.allow_network, expected_binary=sub["binary"], stopped=self.pool.stopped)
            if extra.ok:
                builds[san] = extra.out_dir
            else:
                failures.append(extra.feedback())
                self.store.emit("sanitizer_build_failed", project=self.task.project,
                                sanitizer=san, error=extra.error, log=extra.log_path)
        record["builds"] = builds
        if failures:
            record["stage"] = "sanitizer_build"
            return ("Every requested sanitizer must build before integration is accepted. "
                    "Repair build.sh or the harness using these compiler diagnostics.\n\n"
                    + "\n\n".join(failures))
        return ""

    # -- the stage -------------------------------------------------------------------------

    def run(self, target: Target | None = None) -> Integration:
        slug = "integrate"
        self.ws.path(f"builds/{slug}").mkdir(parents=True, exist_ok=True)
        out = Integration(target=slug, status="failed", description=target.description if target else "",
                          entries=tuple(dict.fromkeys((target.function, *target.entries))) if target else ())
        previous = ""
        if self.cfg.initial_build:
            draft = read_initial_build(Path(self.cfg.initial_build))
            (self.ws.path(f"builds/{slug}") / "starting-point.json").write_text(json.dumps(draft, indent=2) + "\n")
            previous = ("\n\n## Saved integration draft\nA previous scan stopped while working on this build. "
                        "Use its recipe as a starting point. Rebuild it with build_project and satisfy every "
                        "current instrumentation and harness gate; the old result is not an approval.\n"
                        + json.dumps(draft, ensure_ascii=False, indent=2))
        for round_no in range(1, self.cfg.max_rounds + 1):
            pool_timeout(self.pool, 1)
            out.rounds = round_no
            system, task = prompts.integrator(
                project=self.task.project, function=target.function if target else "",
                entries=target.entries if target else (),
                description=target.description if target else "",
                allow_network=self.cfg.allow_network,
                sanitizers=self.task.harness.sanitizers)
            res = self._session(system, task + previous, slug)
            sub = _read_json(res.out_dir / "build.json") if res.session_id else {}
            if not sub:
                sub = _read_json(res.out_dir / "last_build.json") if res.session_id else {}
                if sub:
                    sub["notes"] = "(the session ended without submit_build; this is its last build)"
            if not sub.get("ok"):
                self.store.add_harness_round(slug, round_no, build_ok=0, verdict="no_build",
                                             generator_session=res.session_id)
                previous = ("\n\n## The previous attempt\nIt ended without a working build (session "
                            f"{res.status}). Build early and often: call build_project as soon as you "
                            "have a plausible script, and read the compiler errors.")
                continue
            record, feedback = self._check(slug, sub, target.function if target else sub.get("entry_function", ""), round_no)
            if not feedback:
                feedback = self._complete_builds(slug, round_no, sub, record)
            verdict = "accept" if not feedback else record.get("stage", "rejected")
            self.store.add_harness_round(slug, round_no, build_ok=1, verdict=verdict,
                                          binary=sub["binary"], overlay=sub["harness_path"],
                                          gate=record, generator_session=res.session_id)
            if not feedback:
                src = self.ws.path(f"builds/{slug}") / Path(sub["harness_path"]).name
                src.write_text(sub["harness_code"])
                (self.ws.path(f"builds/{slug}") / "build.sh").write_text(sub["build_sh"])
                out.status = "integrated"
                out.binary, out.harness_path = sub["binary"], sub["harness_path"]
                out.build_sh, out.source_path = sub["build_sh"], str(src)
                out.overlay, out.notes = sub["harness_path"], sub.get("notes", "")
                out.entry_function = sub.get("entry_function") or (target.function if target else "")
                if not out.entries and out.entry_function:
                    out.entries = (out.entry_function,)
                out.source_dir = str(self.source_dir)
                out.corpus_dirs = preserve_smoke_corpus(self.ws, slug, record["gate"])
                out.gate_result = {**record["gate"],
                    **({"entry_reachability": record["entry_reachability"]} if record.get("entry_reachability") else {})}
                out.builds = record["builds"]
                self.store.set_harness(slug, out.status, binary=out.binary, overlay=out.harness_path,
                                       source_path=out.source_path, builds=out.builds,
                                       rounds=round_no, notes=out.notes, entries=out.entries, description=out.description)
                self.store.emit("integrated", project=self.task.project, binary=out.binary,
                                functions=record.get("functions"), files=record.get("files"))
                logger.info("integrated %s: %s (%s instrumented functions in %s files)",
                            self.task.project, out.binary, record.get("functions"),
                            record.get("files"))
                return out
            logger.info("integrate round %d rejected at %s", round_no, record.get("stage"))
            previous = (f"\n\n## The previous attempt (round {round_no})\n{feedback}\n\n"
                        f"### Its build.sh\n```sh\n{sub['build_sh']}\n```\n"
                        f"### Its harness ({sub['harness_path']})\n```c\n{sub['harness_code']}\n```")
        self.store.set_harness(slug, "failed", rounds=out.rounds,
                               notes="no build passed the gate")
        return out
