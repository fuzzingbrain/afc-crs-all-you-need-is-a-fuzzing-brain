"""Native harness generation, smoke gates, independent review and final publication.

Fresh targets submit source to BatchStage. Saved integrations can reuse their validated
first build and entry evidence through run_target.
"""

from __future__ import annotations

import json
import copy
import logging
import shutil
import time
from dataclasses import dataclass, field
from pathlib import Path

from fbv3 import prompts
from fbv3.budget import BudgetExpired, ProviderRefusal, remaining_timeout
from fbv3.build.builder import build_harness
from fbv3.config import Target, Task
from fbv3.harness.principles import static_findings
from fbv3.harness.smoke import run_env, smoke
from fbv3.runtime.pool import AgentPool
from fbv3.sandbox.workspace import Workspace, copy_runtime_bundle

logger = logging.getLogger(__name__)


@dataclass
class HarnessOutcome:
    target: str
    status: str  # accepted | accepted_unreviewed | gate_only | failed
    overlay: str = ""
    binary: str = ""
    source_path: str = ""
    builds: dict[str, str] = field(default_factory=dict)  # sanitizer -> host out dir
    rounds: int = 0
    notes: str = ""
    description: str = ""
    entries: tuple[str, ...] = ()
    corpus_dirs: tuple[str, ...] = ()

    @property
    def usable(self) -> bool:
        return self.status in ("accepted", "accepted_unreviewed", "gate_only", "integrated") and "address" in self.builds


def improvement_deadline(task, store, deadline: float) -> float:
    """Once a target is usable, reserve part of the remaining time for directed work."""
    now = time.monotonic()
    remaining = max(0.0, deadline - now)
    triage = task.triage.reserve_seconds if task.triage.enabled else 0
    reserve = min(remaining / 2, task.directed.duration_seconds + triage)
    store.emit("harness_budget", available_seconds=round(remaining - reserve, 2),
                    directed_reserve_seconds=round(reserve, 2))
    logger.info("harness budget: %.0fs available; %.0fs reserved for the saved target's hunt and triage",
                remaining - reserve, reserve)
    return deadline - reserve

def required_builds(task: Task) -> tuple[str, ...]:
    return tuple(dict.fromkeys(("address", "coverage", *task.harness.sanitizers)))


def _read_json(path: Path) -> dict:
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return {}


def preserve_smoke_corpus(ws, slug: str, gate_result: dict) -> tuple[str, ...]:
    """Keep the independent smoke inputs as the target's initial fuzz corpus."""
    saved = gate_result.get("smoke", {}).get("corpus_dir", "")
    if not saved.startswith("/ws/"):
        return ()
    source = ws.path(saved.removeprefix("/ws/"))
    if not source.resolve().is_relative_to(ws.path("logs").resolve()) or not source.is_dir():
        return ()
    from fbv3.fuzz.corpus import import_directories
    destination = ws.path(f"final/{slug}/corpus")
    import_directories([source], destination)
    return (str(destination),)


def gate(ws: Workspace, task: Task, *, code: str, binary_container: str, harness_names: list[str],
         seed_corpus: str = "", deadline: float | None = None, runner=None,
         memory_mb: int | None = None) -> dict:
    """The deterministic gate on a built candidate: static checks + independent smoke run.

    ``runner(script, timeout) -> (exit_code, output)`` replaces the shared workspace container, so
    several smokes can run at once, each with ``memory_mb`` of its own."""
    hc = task.harness
    findings = [f.to_dict() for f in static_findings(code, hc.sanitizers, task.language)]
    errors = [f for f in findings if f["severity"] == "error"]
    have_sym = (ws.path("out/llvm") / "llvm-symbolizer").is_file()

    def run(script: str, timeout: int) -> tuple[int, str]:
        r = ws.exec(["bash", "-lc", script], timeout=remaining_timeout(timeout, deadline), env=run_env(have_sym))
        return r.returncode, (r.stdout + r.stderr).decode("utf-8", "replace")

    run = runner or run

    sm = smoke(run, binary=binary_container, work_dir="/ws/logs", seconds=hc.smoke_seconds,
               min_edges=hc.min_edges, min_exec_s=hc.min_exec_s, harness_names=harness_names, seed_corpus=seed_corpus,
               memory_mb=memory_mb if memory_mb is not None else task.limits.ws_memory_mb,
               rss_limit_mb=task.directed.rss_limit_mb)
    if sm["verdict"] == "infra":
        # Nothing was learned about the harness, so it is neither passed nor failed.
        return {"passed": False, "reviewable": False, "infra": sm.get("infra", "docker"),
                "findings": findings, "smoke": sm}
    passed = not errors and sm["verdict"] in ("ok", "slow")
    # A crash at smoke time is either a harness bug or a real shallow bug: the
    # reviewer decides, so it does not fail the gate on its own.
    reviewable = not errors and sm["verdict"] in ("ok", "slow", "crash")
    return {"passed": passed, "reviewable": reviewable, "findings": findings, "smoke": sm}


def _gate_text(g: dict) -> str:
    sm = g["smoke"]
    lines = [f"smoke run ({sm.get('seconds')}s): {sm['verdict']} -- edges {sm.get('edges')}, "
             f"exec/s {sm.get('exec_s')}" + (f"; {sm['detail']}" if sm.get("detail") else "")]
    if sm["verdict"] == "crash":
        lines.append(f"Smoke artifacts: {sm.get('corpus_dir', '')}\n" + sm.get("output_tail", "")[-3000:])
    for f in g["findings"]:
        lines.append(f"{f['principle']} [{f['severity']}] line {f['line']}: {f['message']}")
    if entry := g.get("entry_reachability"):
        from fbv3.harness.reachability import feedback
        lines.append(f"selected entry {entry['function']}: executed" if entry["passed"] else feedback(entry))
    return "\n".join(lines)


def _feedback_from_gate(g: dict) -> str:
    out = ["The deterministic gate rejected the harness:", _gate_text(g)]
    sm = g["smoke"]
    if sm["verdict"] == "dead":
        out.append("P4: fuzzing barely reaches the target. Find which check rejects the inputs (read the "
                   "target's first checks and valid input examples) and derive the input so it passes.")
    elif sm["verdict"] == "no_run":
        out.append("The fuzz target did not run at all:\n" + sm.get("output_tail", "")[-2000:])
    return "\n".join(out)


def _feedback_from_review(review: dict) -> str:
    lines = ["The reviewer requested changes:"]
    for v in review.get("violations") or []:
        tag = "BLOCKING" if v.get("blocking") else "non-blocking"
        lines.append(f"- {v.get('principle', '?')} ({tag}) lines {v.get('lines', '?')}: {v.get('description', '')}"
                     + (f" -- consequence: {v['consequence']}" if v.get("consequence") else ""))
    if review.get("feedback"):
        lines.append("\nFeedback:\n" + review["feedback"])
    return "\n".join(lines)


class HarnessStage:
    def __init__(self, task: Task, store, pool: AgentPool, ws: Workspace, *, run_id: str, run_dir: Path,
                 integration=None):
        self.task, self.store, self.pool, self.ws = task, store, pool, ws
        self.deadline = getattr(pool, "deadline", None)
        self._has_usable_target = False
        self.run_id, self.run_dir = run_id, run_dir
        # When the tree was integrated in this run, every build goes through the
        # build.sh the integrator wrote instead of a project image's own.
        self.integration = integration
        from fbv3.policy import generation_context
        self.policy_context = generation_context(task, ws.path("src"))
        from fbv3.program_analysis import context
        self.policy_context += context(run_dir)

    # -- helpers -------------------------------------------------------------------------

    def _timeout(self, limit: int) -> int:
        return remaining_timeout(limit, self.deadline, self.pool.stopped)

    def _ctx(self, target: Target, slug: str, **extra) -> dict:
        hc = self.task.harness
        integrated = {}
        if self.integration is not None:
            integrated = {"source_dir": self.integration.source_dir,
                          "build_sh": self.integration.build_sh,
                          "harness_path": self.integration.harness_path,
                          "base_image": self.task.integrate.base_image,
                          "allow_network": self.task.integrate.allow_network}
        return {
            "container": self.ws.container, "ws_root": str(self.ws.root), "run_id": self.run_id,
            "entry_function": target.function,
            "builder_image": self.task.builder_image, "language": self.task.language,
            "builds_dir": str(self.ws.path(f"builds/{slug}")), "overlay_hint": target.overlay,
            "seed_corpus": str(self.ws.path(f"state/harness-seeds/{slug}")),
            "expected_binary": target.binary, "sanitizers": list(hc.sanitizers),
            "smoke_seconds": hc.smoke_seconds, "min_edges": hc.min_edges, "min_exec_s": hc.min_exec_s,
            "build_timeout_s": hc.build_timeout_s, "build_memory_mb": hc.build_memory_mb,
            "build_cpus": hc.build_cpus, "harness_names": [target.binary] if target.binary else [],
            "probe_memory_mb": self.task.limits.ws_memory_mb, "probe_cpus": self.task.limits.ws_cpus,
            "probe_pids": self.task.limits.ws_pids,
            "smoke_rss_limit_mb": self.task.directed.rss_limit_mb,
            "context_guidance": self.task.directed.context_guidance,
            **integrated,
            **extra,
        }

    def _session(self, role: str, target: Target, slug: str, system: str, task: str, **ctx_extra):
        return self.pool.run(role, scope="harness", system=system, task=task + self.policy_context,
                             deadline=self.deadline,
                             tools=ctx_extra.pop("tools", prompts.ROLE_TOOLS[role]), ctx=self._ctx(target, slug, **ctx_extra),
                             session_root=self.ws.path("sessions"), subject=slug)

    # -- discovery -------------------------------------------------------------------------

    def discover(self) -> list[Target]:
        n = self.task.discovery.max_targets
        system, task = prompts.discoverer(project=self.task.project, max_targets=n)
        from fbv3 import lg_selection
        task += lg_selection.guidance(self.task)
        facts = []
        res = self.pool.run("discoverer", scope="discovery", system=system, task=task + self.policy_context,
                            tools=prompts.ROLE_TOOLS["discoverer"], ctx=self._ctx(Target("discovery"), "discovery"),
                            session_root=self.ws.path("sessions"), subject="discovery")
        path = res.out_dir / "targets.jsonl" if res.session_id else None
        targets: list[Target] = []
        if path and path.is_file():
            for line in path.read_text().splitlines():
                if line.strip():
                    t = json.loads(line)
                    facts.append(t)
                    targets.append(Target(function=t["function"], description=t.get("description", ""),
                                          entries=tuple(t.get("entries") or ()), overlay=t.get("overlay", "")))
        out = lg_selection.select(self.task, targets, self.run_dir, source="discovery", facts=facts, limit=n)
        self.store.emit("discovery", targets=[t.function for t in out[:n]], session=res.session_id,
                        status=res.status)
        return out[:n]

    # -- one target ----------------------------------------------------------------------------

    def research(self, target: Target, slug: str) -> str:
        if self.task.harness.reuse_program_analysis:
            from fbv3.program_analysis import research_for_target
            text = research_for_target(self.run_dir, self.ws.path("src"), target.function, deadline=self.deadline)
            if text:
                (self.ws.path(f"builds/{slug}") / "research.md").write_text(text)
                self.store.emit("harness_research_reused", target=target.function, source="program_analysis")
                logger.info("%s: reusing source-verified API constraints from program analysis", slug)
                return text
        system, task = prompts.researcher(project=self.task.project, function=target.function,
                                          description=target.description, entries=target.entries)
        res = self._session("researcher", target, slug, system, task)
        report = res.out_dir / "report.md" if res.session_id else None
        if report and report.is_file():
            text = report.read_text()
            (self.ws.path(f"builds/{slug}") / "research.md").write_text(text)
            return text
        return ""

    def _integrated_candidate(self, target: Target) -> dict:
        """Reuse this run's proven first build for its independent review."""
        integrated = self.integration
        evidence = getattr(integrated, "gate_result", {}) or {}
        entry = evidence.get("entry_reachability") or {}
        if not (integrated and integrated.usable and entry.get("passed")
                and entry.get("function") == target.function and evidence.get("reviewable")):
            return {}
        source = Path(integrated.source_path)
        builds = integrated.builds
        if not source.is_file() or not all((Path(builds.get(kind, "")) / integrated.binary).is_file()
                                            for kind in ("address", "coverage")):
            return {}
        return {"overlay": integrated.harness_path, "binary": integrated.binary,
                "build_dir": str(Path(builds["address"]).parent), "code": source.read_text(),
                "notes": integrated.notes, "gate": copy.deepcopy(evidence),
                "coverage_out": builds["coverage"]}

    def run_target(self, target: Target) -> HarnessOutcome:
        slug = target.slug()
        hc = self.task.harness
        self.ws.path(f"builds/{slug}").mkdir(parents=True, exist_ok=True)
        initial = self._integrated_candidate(target)
        research = self.research(target, slug) if hc.research and not initial else ""
        researched = bool(not hc.research or not initial)
        previous = ""
        recipe = self.integration.build_sh if self.integration is not None else ""
        best: dict | None = None  # a gated candidate the reviewer did not reject
        outcome = HarnessOutcome(slug, "failed", description=target.description,
                                 entries=tuple(dict.fromkeys((target.function, *target.entries))))
        for round_no in range(1, hc.max_rounds + 1):
            self._timeout(1)
            outcome.rounds = round_no
            generator_session, generation_status = "", "reused_integration"
            if initial and round_no == 1:
                sub = initial
                logger.info("%s: reviewing the integrated harness and its saved entry-coverage evidence", slug)
            else:
                if not researched:
                    research = self.research(target, slug)
                    researched = True
                system, task = prompts.harness(
                    project=self.task.project, function=target.function, description=target.description,
                    entries=target.entries, overlay=target.overlay, research=research, previous=previous,
                    sanitizers=hc.sanitizers, language=self.task.language)
                gen = self._session("harness", target, slug, system, task,
                                    **({"build_sh": recipe} if self.integration is not None else {}))
                generator_session, generation_status = gen.session_id, gen.status
                sub = _read_json(gen.out_dir / "harness.json") if gen.session_id else {}
                if not sub:
                    last = _read_json(gen.out_dir / "last_build.json") if gen.session_id else {}
                    if last.get("ok"):
                        sub = {"overlay": last["overlay"], "binary": last["binary"], "build_dir": last["build_dir"],
                               **({"build_sh": last["build_sh"]} if last.get("build_sh") else {}),
                               "code": last["code"], "notes": "(the session ended without submit_harness; "
                                                              "this is its last successful build)"}
            if not sub:
                self.store.add_harness_round(slug, round_no, build_ok=0, verdict="no_build",
                                             generator_session=generator_session)
                previous = ("## Previous round\nThe previous session ended without a successful build "
                            f"(status {generation_status}). Build early and often; submit what builds.\n")
                continue
            # Never trust the submission's claims: check the binary exists and holds this code.
            build_out = Path(sub["build_dir"]) / "out"
            binary = sub["binary"]
            code = sub["code"]
            if not (build_out / binary).is_file():
                self.store.add_harness_round(slug, round_no, build_ok=0, verdict="missing_binary",
                                             generator_session=generator_session)
                previous = "## Previous round\nThe submitted build has no fuzz target binary. Rebuild.\n"
                continue
            src_path = self.ws.path(f"builds/{slug}") / f"round{round_no}{Path(sub['overlay']).suffix or '.c'}"
            src_path.write_text(code)
            names = [binary, Path(sub["overlay"]).stem]
            g = initial["gate"] if initial and round_no == 1 else gate(self.ws, self.task, code=code, binary_container=self.ws.to_container(build_out / binary),
                     harness_names=names, seed_corpus=self.ws.to_container(self.ws.path(f"state/harness-seeds/{slug}")),
                     deadline=self.deadline)
            cand = {"overlay": sub["overlay"], "binary": binary, "build_out": str(build_out), "code": code,
                    "source_path": str(src_path), "notes": sub.get("notes", ""), "gate": g}
            if self.integration is not None:
                recipe = sub.get("build_sh") or recipe
                cand["build_sh"] = recipe
            if initial and round_no == 1:
                cand["coverage_out"] = initial["coverage_out"]
            elif g["reviewable"] and "analysis" in self.task.stages:
                self._check_entry(target, slug, round_no, cand)
            verdict, review, reviewer_session = self.review_candidate(target, round_no, cand)
            build_feedback = ""
            if ((verdict == "accept" and (g["passed"] or g["smoke"]["verdict"] == "crash")) or
                    (verdict == "no_review" and g["passed"])):
                build_feedback = self._complete_builds(slug, round_no, cand)
                if build_feedback:
                    verdict = "required_build_failed"
            self.store.add_harness_round(
                slug, round_no, overlay=sub["overlay"], binary=binary, source_path=str(src_path), build_ok=1,
                gate=g, review=review, verdict=verdict, generator_session=generator_session,
                reviewer_session=reviewer_session)
            if initial and round_no == 1 and verdict == "request_fix":
                # The runner may otherwise fall back to this same integration
                # when the repair budget runs out. Preserve it as evidence only.
                self.integration.status = "rejected"
                self.store.set_harness(self.integration.target, "rejected", overlay=self.integration.overlay,
                    binary=self.integration.binary, source_path=self.integration.source_path,
                    builds=self.integration.builds, rounds=self.integration.rounds,
                    notes="Independent harness review requested changes: " + str(review.get("feedback") or ""),
                    entries=self.integration.entries, description=self.integration.description)
                # There is no saved target left to hunt. Its reserved time is
                # useful only after a repair passes the independent checks.
                overall_deadline = getattr(self.pool, "deadline", None)
                if not self._has_usable_target and self.deadline is not None and (
                        overall_deadline is None or self.deadline < overall_deadline):
                    self.deadline = overall_deadline
                    self.store.emit("harness_reserve_released", target=slug,
                                    reason="the integrated harness was rejected")
                    logger.info("%s: released the hunt reserve to repair the rejected harness", slug)
            if verdict == "accept" and (g["passed"] or g["smoke"]["verdict"] == "crash"):
                best = cand
                outcome.status = "accepted" if hc.review else "gate_only"
                break
            if verdict == "no_review" and g["passed"]:
                best = cand
                outcome.status = "accepted_unreviewed"
                break
            fb = build_feedback or (_feedback_from_review(review) if verdict == "request_fix" else _feedback_from_gate(g))
            previous = (f"## Previous round ({round_no})\n{fb}\n\n### Previous code ({sub['overlay']})\n"
                        f"```c\n{code}\n```\n")
            if self.integration is not None:
                previous += f"\n### Previous build.sh\n```sh\n{recipe}\n```\n"
        if best is None:
            self.store.set_harness(slug, "failed", rounds=outcome.rounds, notes="no candidate passed the harness checks and review")
            return outcome
        return self._finalise(target, slug, best, outcome)

    def review_candidate(self, target, round_no, cand):
        hc, slug = self.task.harness, target.slug()
        g, binary = cand["gate"], cand["binary"]
        build_out, code = Path(cand["build_out"]), cand["code"]
        names = [binary, Path(cand["overlay"]).stem]
        review: dict = {}
        verdict = "gate_failed"
        if g["reviewable"] and hc.review:
            rsys, rtask = prompts.reviewer(
                project=self.task.project, function=target.function, description=target.description,
                overlay=cand["overlay"], binary=self.ws.to_container(build_out / binary), code=code,
                notes=cand.get("notes", ""), findings=json.dumps(g["findings"], indent=1),
                gate=_gate_text(g), round_no=round_no, sanitizers=hc.sanitizers)
            rev = self._session("reviewer", target, slug, rsys, rtask,
                                target_bin=self.ws.to_container(build_out / binary), harness_names=names)
            review = _read_json(rev.out_dir / "review.json") if rev.session_id else {}
            verdict = review.get("verdict") or "no_review"
            if verdict == "accept" and any(isinstance(item, dict) and item.get("blocking")
                                           for item in review.get("violations") or []):
                verdict = "request_fix"
                review = {**review, "verdict": verdict,
                          "feedback": "Resolve the blocking review violations. " + str(review.get("feedback") or "")}
            reviewer_session = rev.session_id
        elif g["reviewable"]:
            verdict = "accept" if g["passed"] else "gate_failed"
            reviewer_session = ""
        else:
            reviewer_session = ""
        return verdict, review, reviewer_session

    def _check_entry(self, target: Target, slug: str, round_no: int, cand: dict) -> None:
        from fbv3.fuzz import coverage
        from fbv3.harness.reachability import check_entry

        logger.info("%s: checking that %s executes in an independent coverage build", slug, target.function)
        result = self._build_final(cand, "coverage", self.ws.path(f"builds/{slug}/entry-{round_no}"))
        if result.ok:
            rows, error = coverage.collect_functions(
                self.ws, coverage_binary=self.ws.to_container(Path(result.out_dir) / cand["binary"]),
                corpus_dir=cand["gate"]["smoke"]["corpus_dir"], timeout_s=self._timeout(180))
        else:
            rows, error = [], result.feedback()
        evidence = check_entry(rows, target.function, error=error, harness_files=[cand["overlay"]])
        cand["gate"]["entry_reachability"] = evidence
        if evidence["passed"]:
            cand["coverage_out"] = result.out_dir
        else:
            cand["gate"]["passed"] = cand["gate"]["reviewable"] = False

    def _complete_builds(self, slug: str, round_no: int, cand: dict) -> str:
        builds = {"address": cand["build_out"]}
        if cand.get("coverage_out"):
            builds["coverage"] = cand["coverage_out"]
        failures = []
        for san in required_builds(self.task):
            if san in builds:
                continue
            with self.store.working("build", f"Compile {cand['binary']} with {san}", target=slug, sanitizer=san):
                result = self._build_final(cand, san, self.ws.path(f"builds/{slug}/required-{round_no}/{san}"))
            if result.ok:
                builds[san] = result.out_dir
            else:
                failures.append(result.feedback())
                self.store.emit("final_build_failed", target=slug, sanitizer=san, error=result.error,
                                log=result.log_path)
        cand["builds"] = builds
        if failures:
            logger.warning("%s: required builds failed; returning compiler diagnostics for repair", slug)
            return ("The independently reviewed harness is not ready: every requested build must succeed. "
                    "Repair the harness or its build recipe, retain sanitizer instrumentation, and rebuild.\n\n"
                    + "\n\n".join(failures))
        return ""

    def _finalise(self, target: Target, slug: str, best: dict, outcome: HarnessOutcome) -> HarnessOutcome:
        final = self.ws.path(f"final/{slug}")
        final.mkdir(parents=True, exist_ok=True)
        builds: dict[str, str] = {}
        for san in required_builds(self.task):
            destination = final / san
            shutil.rmtree(destination, ignore_errors=True)
            copy_runtime_bundle(Path(best["builds"][san]), destination, best["binary"])
            builds[san] = str(destination)
        if best.get("build_sh"):
            (final / "build.sh").write_text(best["build_sh"])
        src = final / Path(best["overlay"]).name
        src.write_text(best["code"])
        outcome.overlay, outcome.binary, outcome.source_path = best["overlay"], best["binary"], str(src)
        outcome.builds, outcome.notes = builds, best.get("notes", "")
        outcome.corpus_dirs = preserve_smoke_corpus(self.ws, slug, best["gate"])
        self.store.set_harness(slug, outcome.status, overlay=best["overlay"], binary=best["binary"],
                               source_path=str(src), builds=builds, rounds=outcome.rounds, notes=outcome.notes,
                               entries=outcome.entries, description=outcome.description)
        return outcome

    def _build_final(self, best: dict, sanitizer: str, build_dir: Path):
        """The coverage / extra-sanitizer build, by whichever mechanism built the candidate."""
        hc = self.task.harness
        if self.integration is not None:
            from fbv3.build.workspace_build import build_workspace

            return build_workspace(
                base_image=self.task.integrate.base_image,
                source_dir=Path(self.integration.source_dir), build_sh=best.get("build_sh") or self.integration.build_sh,
                harness_files={self.integration.harness_path: best["code"]}, build_dir=build_dir,
                sanitizer=sanitizer, engine=self.task.engine, context_guidance=self.task.directed.context_guidance, language=self.task.language,
                run_id=self.run_id, timeout_s=self._timeout(self.task.integrate.build_timeout_s),
                memory_mb=self.task.integrate.build_memory_mb, cpus=self.task.integrate.build_cpus,
                allow_network=self.task.integrate.allow_network, expected_binary=best["binary"],
                stopped=self.pool.stopped)
        return build_harness(builder_image=self.task.builder_image, overlay=best["overlay"],
                             source=best["code"], build_dir=build_dir, sanitizer=sanitizer,
                             engine=self.task.engine, context_guidance=self.task.directed.context_guidance, language=self.task.language, run_id=self.run_id,
                             timeout_s=self._timeout(hc.build_timeout_s), memory_mb=hc.build_memory_mb,
                             cpus=hc.build_cpus, expected_binary=best["binary"], stopped=self.pool.stopped)

    def run(self, targets: list[Target], deadline: float | None = None) -> list[HarnessOutcome]:
        deadlines = [value for value in (deadline, getattr(self.pool, "deadline", None)) if value is not None]
        self.deadline = min(deadlines) if deadlines else None
        if self.integration is None:
            from fbv3.harness.batch import BatchStage
            return BatchStage(self).run(targets)
        improvement_deadline = self.deadline
        self._has_usable_target = False
        out = []
        for index, t in enumerate(targets):
            try:
                self._timeout(1)
                outcome = self.run_target(t)
                out.append(outcome)
                if outcome.usable:
                    self._has_usable_target = True
                    self.deadline = improvement_deadline
            except ProviderRefusal:
                raise
            except BudgetExpired:
                logger.info("harness stage stopped before %s completed: wall-clock budget exhausted", t.slug())
                note = "The harness improvement budget expired; saved builds and evidence are retained."
                for pending in targets[index:]:
                    self.store.set_harness(pending.slug(), "deferred", notes=note)
                    out.append(HarnessOutcome(pending.slug(), "deferred", notes=note))
                break
            except Exception as exc:  # noqa: BLE001 -- one target's failure must not end the run
                logger.exception("harness stage failed for %s", t.slug())
                self.store.set_harness(t.slug(), "failed", notes=f"{type(exc).__name__}: {exc}")
                out.append(HarnessOutcome(t.slug(), "failed", notes=str(exc)))
        return out
