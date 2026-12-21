"""Generate per LG, compile compatible revisions together, then evaluate independently."""
from __future__ import annotations

import json
import logging
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from pathlib import Path

from fbv3 import prompts
from fbv3.budget import BudgetExpired, ProviderRefusal
from fbv3.build.batch import Submission, batches, build_batch
from fbv3.config import Target
from fbv3.fuzz import coverage
from fbv3.harness import pipeline, smoke_pool
from fbv3.harness.reachability import check_entry

logger = logging.getLogger(__name__)
APPROVED = {"accept", "gate_only", "accepted_unreviewed"}


@dataclass
class Work:
    target: Target
    outcome: pipeline.HarnessOutcome
    research: str = ""
    feedback: str = ""
    generator: str = ""
    reviewer: str = ""
    review: dict = field(default_factory=dict)
    candidate: dict = field(default_factory=dict)
    submission: Submission | None = None
    verdict: str = ""
    attempts: list[dict] = field(default_factory=list)
    recipe: dict | None = None

    @property
    def lg(self):
        return self.outcome.target


def script_for(recipe, items):
    # Each link runs from the same post-build directory, including during isolation.
    parts = ["#!/bin/bash", "set -e", 'echo common > "$OUT/.fbv3-phase"', recipe["common"],
             'echo links > "$OUT/.fbv3-phase"']
    # Bash disables errexit inside the condition of an if/||. Run the
    # subshell as an ordinary command with its own errexit instead.
    parts.extend(["set +e", "fbv3_failed=0", "fbv3_pids=()"])
    for index, item in enumerate(items):
        prefix = f'"$OUT/.fbv3-link-{index}"'
        parts.extend(["(", "set -e", recipe["links"][item.lg], f") >{prefix}.log 2>&1 &",
                      'fbv3_pids+=("$!")'])
    for index, _ in enumerate(items):
        prefix = f'"$OUT/.fbv3-link-{index}"'
        parts.extend([f'wait "${{fbv3_pids[{index}]}}"', "fbv3_rc=$?",
                      f'echo "$fbv3_rc" >{prefix}.rc', f"cat {prefix}.log",
                      'if [ "$fbv3_rc" -ne 0 ]; then fbv3_failed=1; fi'])
    parts.append('exit "$fbv3_failed"')
    return "\n".join(parts) + "\n"


class BatchStage:
    def __init__(self, stage):
        self.stage = stage
        self.ws, self.store, self.task = stage.ws, stage.store, stage.task
        self.source = "integrate" in self.task.stages
        self.cfg = self.task.integrate if self.source else self.task.harness
        self.image = self.cfg.base_image if self.source else self.task.builder_image
        self.limit = self.task.harness.max_build_retries
        self.reserved = False

    @contextmanager
    def isolate(self, group):
        try:
            yield
        except BudgetExpired:
            raise
        except Exception as exc:
            logger.exception("Harness operation failed for %s", [w.lg for w in group])
            for work in group:
                if work.outcome.status == "pending":
                    work.verdict = "build_unresolved"
                    work.feedback = f"{type(exc).__name__}: {exc}"

    def generate_all(self, pending, revision):
        """Research and write every pending target's harness at the same time.

        Targets share nothing while they are written: each has its own work
        directory, session and result object, so they only wait for the agent
        sessions themselves. A provider refusal or an expired budget in any of
        them ends the stage once the others have stopped.
        """
        workers = max(1, min(self.task.harness.parallelism, len(pending)))
        self.store.emit("harness_generate", targets=len(pending), parallelism=workers, revision=revision)

        def one(work):
            with self.isolate([work]):
                self.generate(work, revision)

        self.concurrently(pending, one, workers)

    @staticmethod
    def concurrently(items, fn, workers):
        """Run ``fn`` on every item with ``workers`` at a time; stop-type errors surface after all finish."""
        stopped = []
        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="fbv3-harness") as pool:
            futures = [pool.submit(fn, item) for item in items]
            for future in futures:
                try:
                    future.result()
                except BudgetExpired as exc:
                    stopped.append(exc)
        refusal = next((exc for exc in stopped if isinstance(exc, ProviderRefusal)), None)
        if refusal or stopped:
            raise refusal or stopped[0]

    def generate(self, work, revision):
        target, lg = work.target, work.lg
        root = self.ws.path(f"builds/{lg}")
        root.mkdir(parents=True, exist_ok=True)
        if revision == 1 and self.task.harness.research:
            work.research = self.stage.research(target, lg)
        suffix = ".cc" if self.task.language == "c++" else ".c"
        path = f"fbv3_{lg}{suffix}" if self.source else target.overlay
        binary = target.binary or (f"fuzz_{lg.replace('.', '_')}" if self.source else "")
        system = ("Write one complete libFuzzer harness for the assigned public API. Inspect /src with exec. "
                  "Do not build the project or run a fuzzer. Submit only source with submit_candidate. The build agent compiles all LGs together. "
                  "Use create_seed for useful inputs. Preserve the API contract and exercise downstream logic.\n"
                  + prompts.principles_text(self.task.harness.sanitizers))
        if self.source:
            system += (f"\nThe compiler will read this new translation unit at /src/{path}, in the project root. "
                       "Resolve quoted includes from that directory. Do not copy relative paths from a nested "
                       "example or fuzzer. Specify extra include directories and dependencies in notes.")
        if path.endswith(".c") or (not path and self.task.language == "c"):
            system += ('\nThis is a C source file. Use int LLVMFuzzerTestOneInput(const uint8_t *data, '
                       'size_t size). Do not use C++ syntax such as extern "C" in C.')
        elif path:
            system += '\nUse extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) in C++.'
        task = (f"Project {self.task.project}, {self.task.language}, engine {self.task.engine}. "
                f"LG {lg} revision {revision}: {target.function}, related entries {target.entries}.\n"
                f"{target.description}\nSource: {path or 'choose an existing /src/ overlay'}. "
                f"Executable: {binary or 'identify the actual output of the existing build'}.\n"
                f"{work.research}\n{work.feedback}")
        session = self.stage._session("harness", target, lg, system, task,
            tools=("exec", "create_seed", "submit_candidate") if self.source else
                  ("exec", "list_build_targets", "create_seed", "submit_candidate"),
            submission_role="batch_generator",
            assigned_path=path, expected_binary=binary, image_overlay=not self.source, lg=lg, revision=revision)
        work.generator = session.session_id
        data = pipeline._read_json(session.out_dir / "candidate.json") if session.session_id else {}
        if not data:
            work.verdict = "no_submission"
            work.feedback += "\nSubmit the complete harness with submit_candidate."
            return
        item = Submission(lg, revision, path or data["path"], data["code"], binary or data["binary"])
        if item.identity() != {key: data.get(key) for key in item.identity()}:
            raise ValueError("Candidate identity or content changed after submission")
        src = root / f"round{revision}{Path(item.path).suffix}"
        src.write_text(item.code)
        work.submission = item
        work.candidate = dict(code=item.code, binary=item.binary, overlay=item.path, source_path=str(src),
                              notes=data.get("notes", ""), builds={})

    def plan(self, group, previous=None, failure=""):
        if previous:
            previous = {"common": previous["common"], "links": {w.lg: previous["links"][w.lg] for w in group}}
        manifest = [dict(w.submission.identity(), submitted=self.ws.to_container(w.candidate["source_path"]),
                         notes=w.candidate["notes"]) for w in group]
        system = ("You are the build agent. Inspect /src via exec. Reuse applicable OSS-Fuzz or project "
                  "build instructions. Use exec for inspection only. Do not compile, configure, install "
                  "dependencies or run targets in the workspace. The scheduler runs the actual build "
                  "and returns diagnostics for any needed corrections. Submit a bash recipe with submit_recipe(common, links). "
                  "The scheduler runs it via OSS-Fuzz compile in a fresh builder for each sanitizer. "
                  "common builds the project once from /src with $CC/$CXX and $CFLAGS/$CXXFLAGS, "
                  "including its own instrumented libraries. links maps each LG to an independent bash "
                  "block compiling only /src/<path> and linking $LIB_FUZZING_ENGINE to $OUT/<binary>. "
                  "Read the project's own build flags including public header configuration macros and "
                  "generated headers. Derive link dependencies from the configured build, avoid guessing "
                  "system libraries. Keep previously working steps when repairing a recipe. "
                  "Build in the source tree or $WORK and preserve source paths for coverage. "
                  "Use absolute harness paths and $FBV3_BUILD_JOBS for parallelism. "
                  "Do not change directory globally without returning to /src. Never compile harnesses in common. "
                  "Each block runs in a subshell after common. Any subset must work. Never rewrite harnesses. "
                  "Keep the sanitizer flags on the final link too. Package extra data using $OUT/<binary>.runtime.json. "
                  "The submitted paths are for inspection only. /ws is unavailable during compile.")
        task = json.dumps(dict(project=self.task.project, engine=self.task.engine, image=self.image,
            language=self.task.language, sanitizers=pipeline.required_builds(self.task),
            network=self.cfg.allow_network, inputs=manifest, previous=previous, failure=failure))
        session = self.stage._session("integrator", Target("batch"), "batch", system, task,
            tools=("exec", "submit_recipe"), submission_role="batch_builder", batch_lgs=[w.lg for w in group])
        data = pipeline._read_json(session.out_dir / "recipe.json") if session.session_id else {}
        if not data or set(data.get("links", {})) != {w.lg for w in group}:
            return None
        self.store.emit("batch_recipe", session=session.session_id, targets=[w.lg for w in group],
                        repair=bool(previous), path=str(session.out_dir / "recipe.json"))
        return data

    def compile(self, group, san, recipe, attempt=0):
        items = [w.submission for w in group]
        attempt_id = uuid.uuid4().hex
        root = self.ws.path(f"builds/batches/{attempt_id}")
        script = script_for(recipe, items) if recipe else None
        self.store.emit("batch_build", attempt_id=attempt_id, sanitizer=san,
                        inputs=[i.identity() for i in items], directory=str(root))
        started = time.monotonic()
        with self.store.working("build", f"Compile {len(group)} harnesses with {san}", sanitizer=san):
            results = build_batch(items, image=self.image, source_dir=self.ws.path("src") if self.source else None,
                recipe=script, build_dir=root, sanitizer=san, engine=self.task.engine, language=self.task.language,
                context_guidance=self.task.directed.context_guidance, run_id=self.stage.run_id,
                timeout_s=self.stage._timeout(self.cfg.build_timeout_s), memory_mb=self.cfg.build_memory_mb,
                cpus=self.cfg.build_cpus, allow_network=self.source and self.cfg.allow_network,
                stopped=self.stage.pool.stopped)
        elapsed = round(time.monotonic() - started, 3)
        retry = []
        for work in group:
            item, result = work.submission, results[work.lg]
            cand = work.candidate
            details = dict(attempt_id=attempt_id, sanitizer=san, elapsed_s=elapsed, batch_size=len(group),
                           ok=result.ok, binary=result.binary, error=result.error, log=result.log_path,
                           failure_stage=result.failure_stage, infra=result.infra)
            work.attempts.append(details)
            self.store.emit("batch_result", **details, target=work.lg, revision=item.revision,
                            generator_session=work.generator, source_sha256=item.identity()["sha256"])
            if result.ok:
                cand["builds"][san] = result.out_dir
                if san == "address":
                    work.submission = replace(item, binary=result.binary)
                    cand.update(binary=result.binary, build_out=result.out_dir)
                    if recipe:
                        work.recipe = recipe
                        cand["build_sh"] = "\n".join(("#!/bin/bash", "set -e", recipe["common"],
                                                       "(", "set -e", recipe["links"][work.lg], ")", ""))
                continue
            if result.infra:
                if attempt < self.limit:
                    retry.append(work)
                else:
                    work.verdict = "infra"
                    work.feedback = result.feedback()
                continue
            if result.failure_stage == "source":
                # The shared library build already succeeded. A new recipe
                # could introduce unrelated failures into a source-only repair.
                work.recipe = recipe
                self.repair(work, "build_failed", result.feedback())
            else:
                retry.append(work)
        if not retry:
            return
        if self.source and all(results[w.lg].failure_stage == "link" and not results[w.lg].infra
                               for w in retry):
            # Each failed command block already ran in isolation. Give the builder
            # one chance per attempt to correct shared flags for all affected LGs.
            feedback = {w.lg: results[w.lg].feedback() for w in retry}
            with self.isolate(retry):
                self.retry_recipe(retry, recipe, json.dumps(feedback), attempt)
            return
        if self.source and all(results[w.lg].failure_stage == "common" for w in retry):
            self.retry_recipe(retry, recipe, results[retry[0].lg].feedback(), attempt)
            return
        if all(results[w.lg].infra for w in retry):
            if self.stage.deadline is not None and self.stage.deadline - time.monotonic() < max(2, elapsed):
                for work in retry:
                    work.verdict, work.feedback = "infra", results[work.lg].feedback()
                return
            self.compile(retry, san, recipe, attempt + 1)
            return
        if len(group) > 1 and (len(retry) == len(group) or attempt >= self.limit):
            for work in retry:
                with self.isolate([work]):
                    self.compile([work], san, recipe, attempt)
        elif len(group) > 1:
            self.compile(retry, san, recipe, attempt + 1)
        else:
            work = retry[0]
            result = results[work.lg]
            if not self.source and result.failure_stage == "mapping":
                self.repair(work, "target_mapping", result.feedback())
                return
            if self.source and attempt < self.limit:
                self.retry_recipe([work], recipe, result.feedback(), attempt)
            else:
                work.verdict = "build_unresolved"
                work.feedback = result.feedback()

    def retry_recipe(self, group, recipe, feedback, attempt):
        updated = self.plan(group, recipe, feedback) if attempt < self.limit else None
        if not updated:
            for work in group:
                work.verdict, work.feedback = "build_unresolved", feedback
            return
        # A changed recipe invalidates all gates, including address smoke.
        for work in group:
            work.verdict, work.review, work.reviewer = "", {}, ""
            work.candidate["builds"].clear()
            work.candidate.pop("gate", None)
        self.evaluate(group, updated, attempt + 1)

    def repair(self, work, verdict, detail):
        work.verdict = verdict
        item = work.submission
        work.feedback = (f"Previous round for {work.lg} revision {item.revision} ({item.path}):\n"
                         f"{detail}\nPrevious code:\n{item.code}")

    def smoke(self, work, *, runner=None, memory_mb=None):
        cand = work.candidate
        binary = self.ws.to_container(Path(cand["build_out"]) / cand["binary"])
        gate = pipeline.gate(self.ws, self.task, code=cand["code"], binary_container=binary,
            harness_names=[cand["binary"], Path(cand["overlay"]).stem],
            seed_corpus=self.ws.to_container(self.ws.path(f"state/harness-seeds/{work.lg}")),
            deadline=self.stage.deadline, runner=runner, memory_mb=memory_mb)
        cand["gate"] = gate
        if gate.get("infra"):
            work.verdict, work.feedback = "infra", gate["infra"]
        elif not gate["reviewable"]:
            self.repair(work, "gate_failed", pipeline._feedback_from_gate(gate))

    def smoke_all(self, group):
        """Smoke every built harness of ``group``, together as far as the machine's memory allows."""
        todo = [w for w in group if not w.verdict]
        if not todo:
            return
        smoke_plan = smoke_pool.plan(self.task, len(todo))
        self.store.emit("harness_smoke", targets=len(todo), slots=smoke_plan.slots, cap_mb=smoke_plan.cap_mb,
                        budget_mb=smoke_plan.budget_mb, limited_by=smoke_plan.limited_by)
        logger.info("smoke: %d harness(es), %d at a time (%s), %d MB cap each, %d MB budget",
                    len(todo), smoke_plan.slots, smoke_plan.limited_by, smoke_plan.cap_mb, smoke_plan.budget_mb)
        if smoke_plan.slots == 1:
            for work in todo:
                with self.isolate([work]):
                    self.smoke(work)
            return
        try:
            runner = smoke_pool.container_runner(
                self.ws, smoke_plan, run_id=self.stage.run_id, pids=self.task.limits.ws_pids,
                env=pipeline.run_env((self.ws.path("out/llvm") / "llvm-symbolizer").is_file()),
                stopped=self.stage.pool.stopped, deadline=self.stage.deadline)
        except RuntimeError as exc:
            logger.warning("smoke runs one at a time in the workspace: %s", exc)
            for work in todo:
                with self.isolate([work]):
                    self.smoke(work)
            return
        admission = smoke_pool.Admission(smoke_plan, stopped=self.stage.pool.stopped)

        def one(work):
            with self.isolate([work]):
                with admission.slot():
                    self.smoke(work, runner=runner, memory_mb=smoke_plan.cap_mb)

        self.concurrently(todo, one, smoke_plan.slots)

    def review(self, work):
        cand = work.candidate
        gate = cand["gate"]
        if self.source or "threat_model_discovery" in self.task.stages:
            rows, error = coverage.collect_functions(self.ws,
                coverage_binary=self.ws.to_container(Path(cand["builds"]["coverage"]) / cand["binary"]),
                corpus_dir=gate["smoke"]["corpus_dir"], timeout_s=self.stage._timeout(180))
            if error or (self.source and not coverage.project_functions(rows, [cand["overlay"]], exclude_ambiguous=True)):
                work.verdict = "build_unresolved"
                work.feedback = error or "Coverage has no instrumented project functions"
                return
            if "threat_model_discovery" in self.task.stages:
                entry = check_entry(rows, work.target.function, error=error, harness_files=[cand["overlay"]])
                gate["entry_reachability"] = entry
                if not entry["passed"]:
                    gate["passed"] = gate["reviewable"] = False
                    self.repair(work, "gate_failed", pipeline._feedback_from_gate(gate))
                    return
        verdict, work.review, work.reviewer = self.stage.review_candidate(work.target, work.outcome.rounds, cand)
        if verdict == "accept" and (gate["passed"] or gate["smoke"]["verdict"] == "crash"):
            work.verdict = "accept" if self.task.harness.review else "gate_only"
        elif verdict == "no_review" and gate["passed"]:
            work.verdict = "accepted_unreviewed"
        else:
            detail = pipeline._feedback_from_review(work.review) if verdict == "request_fix" else pipeline._feedback_from_gate(gate)
            if verdict == "request_fix" and gate["smoke"]["verdict"] == "crash":
                detail += "\n" + pipeline._gate_text(gate)
            self.repair(work, "gate_failed" if verdict == "accept" else verdict, detail)

    def evaluate(self, group, recipe, attempt=0):
        for san in pipeline.required_builds(self.task):
            active = [w for w in group if not w.verdict or w.verdict in APPROVED]
            active = [w for w in active if san not in w.candidate["builds"]]
            if not active:
                continue
            with self.isolate(active):
                self.compile(active, san, recipe, attempt)
            if san == "address":
                self.smoke_all(active)
                continue
            for work in active:
                if work.verdict:
                    continue
                with self.isolate([work]):
                    if san == "coverage":
                        self.review(work)
                        if work.verdict == "build_unresolved" and self.source and attempt < self.limit:
                            self.retry_recipe([work], recipe, work.feedback, attempt)

    def finish(self, work):
        cand = work.candidate
        outcome = work.outcome
        gate = dict(cand.get("gate") or {})
        if work.submission:
            gate["submission"] = work.submission.identity()
            gate["build_attempts"] = work.attempts
        self.store.add_harness_round(work.lg, outcome.rounds, generator_session=work.generator,
            reviewer_session=work.reviewer, review=work.review, gate=gate, verdict=work.verdict,
            build_ok=int("address" in cand.get("builds", {})), overlay=cand.get("overlay"),
            binary=cand.get("binary"), source_path=cand.get("source_path"))
        if work.verdict in APPROVED:
            final = replace(outcome, status="accepted" if work.verdict == "accept" else work.verdict)
            try:
                work.outcome = self.stage._finalise(work.target, work.lg, cand, final)
                if not self.reserved and "directed" in self.task.stages and self.stage.deadline is not None:
                    self.stage.deadline = pipeline.improvement_deadline(self.task, self.store, self.stage.deadline)
                    self.reserved = True
            except (OSError, ValueError) as exc:
                outcome.status, outcome.notes = "failed", str(exc)
                self.store.set_harness(work.lg, outcome.status, rounds=outcome.rounds, notes=outcome.notes)
        elif work.verdict in ("infra", "build_unresolved") or outcome.rounds >= self.task.harness.max_rounds:
            outcome.status = "deferred" if work.verdict == "infra" else "failed"
            outcome.notes = work.feedback.split("\nPrevious code:")[0]
            self.store.set_harness(work.lg, outcome.status, rounds=outcome.rounds, notes=outcome.notes)

    def run(self, targets):
        work = [Work(t, pipeline.HarnessOutcome(t.slug(), "pending", description=t.description,
                entries=tuple(dict.fromkeys((t.function, *t.entries))))) for t in targets]
        if len({w.lg for w in work}) != len(work) or any(w.lg in (".", "..") for w in work):
            raise ValueError("Batch requires unique safe target slugs")
        by_name = {w.lg: w for w in work}
        try:
            for revision in range(1, self.task.harness.max_rounds + 1):
                pending = [w for w in work if w.outcome.status == "pending"]
                if not pending:
                    break
                for w in pending:
                    self.stage._timeout(1)
                    w.outcome.rounds = revision
                    if w.verdict not in ("request_fix", "gate_failed", "build_failed"):
                        w.recipe = None
                    w.submission, w.candidate, w.review, w.attempts = None, {}, {}, []
                    w.generator = w.reviewer = w.verdict = ""
                self.generate_all(pending, revision)
                submitted = [w.submission for w in pending if w.submission]
                for items in batches(submitted, self.task.harness.max_per_build):
                    group = [by_name[i.lg] for i in items]
                    with self.isolate(group):
                        self.process_group(group)
                    for w in group:
                        self.finish(w)
                for w in pending:
                    if not w.submission:
                        self.finish(w)
        except ProviderRefusal:
            raise
        except BudgetExpired:
            for w in work:
                if w.outcome.status == "pending":
                    if w.verdict in APPROVED and set(pipeline.required_builds(self.task)) <= w.candidate["builds"].keys():
                        self.finish(w)
                        continue
                    w.outcome.status, w.outcome.notes = "deferred", "Batch deadline expired"
                    self.store.set_harness(w.lg, "deferred", rounds=w.outcome.rounds, notes=w.outcome.notes)
        return [w.outcome for w in work]

    def process_group(self, group):
        recipe = None
        if self.source and group[0].recipe and all(w.recipe is group[0].recipe for w in group):
            # The assigned path and executable are fixed across source revisions.
            # Reuse only commands, never binaries, smoke results or decisions.
            recipe = group[0].recipe
            self.store.emit("batch_recipe_reused", targets=[w.lg for w in group])
        elif self.source:
            for _ in range(self.task.integrate.max_rounds):
                self.stage._timeout(1)
                recipe = self.plan(group)
                if recipe:
                    break
        if self.source and not recipe:
            for w in group:
                w.verdict, w.feedback = "build_unresolved", "Missing build recipe"
            return
        self.evaluate(group, recipe)
