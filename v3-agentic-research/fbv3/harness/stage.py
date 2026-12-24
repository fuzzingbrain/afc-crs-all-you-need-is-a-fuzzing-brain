"""From logic groups to finished harnesses, the same way for every language.

Phase one writes each harness until it builds. Phase two (Adversarial Probing) tests, seeds,
smoke-runs and reviews it, round by round. All harnesses finish their round
before anything is built, so a project is compiled once per round.

This module only decides what happens next. ``agents`` runs the model sessions
and ``toolchain`` builds and executes, which is where languages differ. The
store is the only copy of the state: every step is saved before the next one.
"""

from __future__ import annotations

import logging
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from fbv3.agent.pool import ProviderRefusal
from fbv3.common import constants
from fbv3.common.time_limit import TimeLimitReached, remaining_timeout
from fbv3.harness.adversarial_probing.checks import submission_gaps
from fbv3.harness.build.environment import EnvironmentUnavailable
from fbv3.harness.model import ACCEPTED, ADVERSARIAL_PROBING, BUILD, CHANGE, DEFERRED, FAILED, PENDING, WRITE, Harness

logger = logging.getLogger(__name__)

SOURCE, RECIPE, INFRA = "source", "recipe", "infra"  # whose fault a failed build is


@dataclass
class BuildResult:
    """One harness's result from one build."""

    failure: str = ""  # empty: every required build is there
    log: str = ""
    binary: str = ""
    recipe: str = ""  # the saved script that built this harness alone
    image: str = ""  # the project image it was built in
    builds: dict[str, str] = field(default_factory=dict)


def batches(harnesses: list[Harness], limit: int) -> list[list[Harness]]:
    size = max(1, limit)
    return [harnesses[n:n + size] for n in range(0, len(harnesses), size)]


class HarnessStage:
    def __init__(self, config, store, agents, toolchain, *, deadline=None, stopped=None, faults=None, accepted=None):
        self.cfg, self.store, self.agents, self.toolchain = config, store, agents, toolchain
        self.deadline, self.stopped = deadline, stopped
        self.faults = faults or (lambda harness: [])  # triage's (version, reason, input) for harness faults
        self.accepted = accepted or (lambda stage: None)

    # -- state -------------------------------------------------------------------

    def _step(self, harness: Harness, stage: str) -> None:
        remaining_timeout(1, self.deadline, self.stopped)
        harness.stage = stage
        self.store.save_harness(harness)

    def _end(self, harness: Harness, status: str, reason: str = "") -> None:
        if status == FAILED:  # work cut short by the end of the run is not a failure of the harness
            remaining_timeout(1, self.deadline, self.stopped)
        harness.status, harness.reason = status, reason
        self.store.save_harness(harness)
        logger.info("harness %s: %s%s", harness.name, status, f" ({reason[:200]})" if reason else "")

    def _each(self, harnesses: list[Harness], action) -> None:
        """Run ``action`` on every harness at once. One failure ends that harness only."""
        if not harnesses:
            return

        def one(harness):
            try:
                try:
                    action(harness)
                except ProviderRefusal as exc:
                    self._refused(harness, str(exc))
            except TimeLimitReached:
                raise
            except Exception as exc:  # noqa: BLE001 -- recorded as this harness's reason
                logger.exception("harness %s failed", harness.name)
                self._end(harness, FAILED, f"{type(exc).__name__}: {exc}")

        ended = []
        with ThreadPoolExecutor(max(1, min(self.cfg.parallelism, len(harnesses))), "fbv3-harness") as pool:
            for future in [pool.submit(one, harness) for harness in harnesses]:
                try:
                    future.result()
                except TimeLimitReached as exc:
                    ended.append(exc)
        if ended:
            raise ended[0]

    # -- the whole stage -----------------------------------------------------------

    def run(self, harnesses: list[Harness]) -> list[Harness]:
        for harness in harnesses:
            self.store.save_harness(harness)
        try:
            while pending := [h for h in harnesses if h.status == PENDING]:
                # Everyone finishes this round first; then one build serves them all.
                self._each([h for h in pending if h.next_step != BUILD], self._advance)
                for group in batches([h for h in harnesses if h.status == PENDING and h.next_step == BUILD], constants.MAX_HARNESSES_PER_BUILD):
                    self._build(group)
        except TimeLimitReached as exc:
            for harness in harnesses:
                if harness.status == PENDING:
                    self._end(harness, DEFERRED, f"the run's time ended during {harness.stage}: {exc}")
        return harnesses

    def _advance(self, harness: Harness) -> None:
        if harness.next_step == WRITE:
            self._write(harness)
            return
        if harness.next_step == ADVERSARIAL_PROBING:
            self._adversarial_probing_round(harness)
        while harness.status == PENDING and harness.next_step == CHANGE:
            self._change(harness)

    # -- phase one: until it builds ---------------------------------------------------

    def _write(self, harness: Harness) -> None:
        if harness.research is None:
            self._step(harness, "research")
            harness.research = self.agents.research(harness)
            if harness.research is None:
                self._end(harness, FAILED, "no accepted API research report")
                return
        while harness.rounds_before_adversarial_probing < constants.MAX_ROUNDS_BEFORE_ADVERSARIAL_PROBING:
            harness.rounds_before_adversarial_probing += 1
            self._step(harness, "write")
            if self._submit(harness):
                return
            harness.feedback = "The last session ended without submit_harness_code. Finish the draft and submit it."
        self._end(harness, FAILED, "no version built before Adversarial Probing: " + harness.feedback[:2000])

    def _submit(self, harness: Harness) -> bool:
        """One writing session; a submission becomes a new version waiting for the next build."""
        code = self.agents.write(harness, harness.research, harness.feedback)
        if not code:
            return False
        harness.add_version(**self.toolchain.save_source(harness, code))
        harness.feedback, harness.next_step = "", BUILD
        self.store.save_harness(harness)
        return True

    # -- building -----------------------------------------------------------------------

    def _build(self, group: list[Harness]) -> None:
        """Build ``group`` with one command, repeating for recipe and infrastructure failures."""
        for harness in group:
            self._step(harness, "build")
        recipe = self._known_recipe(group)
        previous, feedback = recipe or group[0].recipe, ""
        kinds, unavailable = {h.name: RECIPE for h in group}, ""  # why each one is still not built
        for retry in range(constants.MAX_RETRIES_PER_BUILD + 1):
            remaining_timeout(1, self.deadline, self.stopped)
            if recipe is None:
                try:
                    recipe = self.agents.recipe(group, previous, feedback)
                except EnvironmentUnavailable as exc:
                    logger.warning("the build agent has no container: %s", exc)
                    kinds, unavailable = {h.name: INFRA for h in group}, str(exc)
                    continue
                except ProviderRefusal as exc:
                    reason = str(exc)
                    self._each(group, lambda harness: self._refused(harness, reason))
                    return
                kinds, unavailable = {h.name: RECIPE for h in group}, ""
                if recipe is None:
                    feedback = feedback or "The last session ended without submit_recipe."
                    continue
            results = self.toolchain.build(group, recipe)
            failed = []
            for harness in group:
                result = results[harness.name]
                if not result.failure:
                    self._built(harness, result, recipe)
                elif result.failure == SOURCE:
                    harness.recipe = recipe
                    self._source_failed(harness, result.log)
                else:
                    failed.append(harness)
            if not failed:
                return
            group = failed
            logs = {h.name: results[h.name].log for h in group}
            feedback = "\n\n".join(f"## {name}\n{log}" for name, log in logs.items())
            kinds = {name: results[name].failure for name in logs}
            if RECIPE in kinds.values():  # otherwise the same recipe again
                previous, recipe = recipe, None
        for harness in group:
            self._build_exhausted(harness, kinds[harness.name], unavailable or feedback)

    @staticmethod
    def _known_recipe(group: list[Harness]) -> dict | None:
        """The commands that already work, when they cover every harness of this build."""
        known = [h.recipe for h in group]
        if any(r is None for r in known) or len({(r["base"], r["install"], r["common"]) for r in known}) != 1:
            return None
        return {**known[0], "links": {h.name: h.recipe["links"][h.name] for h in group}}

    def _built(self, harness: Harness, result: BuildResult, recipe: dict) -> None:
        version = harness.versions[-1]
        version.binary, version.builds, version.recipe = result.binary, dict(result.builds), result.recipe
        version.base, version.install, version.image = recipe["base"], recipe["install"], result.image
        harness.last_good_build = version.number
        harness.recipe, harness.next_step = recipe, ADVERSARIAL_PROBING
        if not harness.adversarial_probing_rounds:
            harness.adversarial_probing_rounds = 1
        self.store.save_harness(harness)

    def _source_failed(self, harness: Harness, log: str) -> None:
        harness.feedback = "Your last source did not compile. Fix the draft and submit it again:\n" + log
        if harness.adversarial_probing_rounds:
            self._next_round(harness, CHANGE)
        elif harness.rounds_before_adversarial_probing < constants.MAX_ROUNDS_BEFORE_ADVERSARIAL_PROBING:
            harness.next_step = WRITE
        else:
            self._end(harness, FAILED, "no version built before Adversarial Probing: " + log[:2000])

    def _build_exhausted(self, harness: Harness, kind: str, log: str) -> None:
        if harness.adversarial_probing_rounds:
            harness.next_step = ADVERSARIAL_PROBING
            self.agents.restore_draft(harness, harness.version(harness.last_good_build))
            harness.feedback = (f"Your last change did not take effect: its build failed ({kind}). "
                                f"You are back on version {harness.last_good_build}, and so is your draft.\n" + log[-3000:])
        else:
            self._end(harness, DEFERRED if kind == INFRA else FAILED, f"build failed ({kind}): {log[-2000:]}")

    # -- phase two: Adversarial Probing -------------------------------------------------------------------

    def _next_round(self, harness: Harness, then: str) -> None:
        if harness.adversarial_probing_rounds < constants.MAX_ADVERSARIAL_PROBING_ROUNDS:
            harness.adversarial_probing_rounds += 1
            harness.next_step = then
            self.store.save_harness(harness)
            return
        self._settle(harness, f"no version met the submission threshold in {constants.MAX_ADVERSARIAL_PROBING_ROUNDS} Adversarial Probing rounds")

    def _settle(self, harness: Harness, otherwise: str) -> None:
        """No further round: the best build counts, or there is no harness."""
        self._apply_faults(harness)
        if harness.best_build is not None:
            self._finish(harness)
        else:
            self._end(harness, FAILED, otherwise)

    def _refused(self, harness: Harness, reason: str) -> None:
        """The provider refused work on this harness: nothing more is asked about it."""
        logger.warning("harness %s: %s", harness.name, reason)
        self._settle(harness, reason)

    def _adversarial_probing_round(self, harness: Harness) -> None:
        version = harness.version(harness.last_good_build)
        self._step(harness, "point_tests")
        found = self.agents.point_tests(harness, version, harness.research, harness.feedback)
        crashes = self.toolchain.report_crashes(harness, version, found.get("crash_inputs", []))
        if found["tests"] is None:  # untested and without seeds: nothing to smoke-run or review yet
            missing = "The last session ended without submit_point_tests. Finish the tests and the seeds and submit them."
            harness.feedback = "\n".join(filter(None, (harness.feedback.removesuffix(missing).rstrip(), missing)))
            self._log_round(harness, version, "no point tests", missing)
            self._next_round(harness, ADVERSARIAL_PROBING)
            return
        harness.feedback = ""
        if found.get("harness_fault"):
            faults = [t for t in found["tests"] if t["result"] == "harness_fault"]
            for fault in faults:
                self._disqualify(harness, version, f"{fault['item']}: {fault['observation']}", fault.get("input", ""))
            faults_text = "\n".join(f"- {t['item']}: {t['observation']}" for t in faults)
            harness.feedback = "Your single-point tests found a fault in the harness:\n" + faults_text
            self._log_round(harness, version, "harness fault", faults_text)
            self._next_round(harness, CHANGE)
            return
        self._step(harness, "smoke")
        smoke = self.toolchain.smoke(harness, version)
        version.coverage = smoke["coverage"]
        gaps = submission_gaps(version.coverage, harness.entries)
        if smoke.get("infra"):
            gaps.append(f"the smoke run did not complete: {smoke['infra']}")
        if not gaps:
            version.qualified, version.corpus_dirs = True, list(smoke["corpus_dirs"])
        crashes += self.toolchain.report_crashes(harness, version, smoke["crash_paths"])
        self._apply_faults(harness)
        self._step(harness, "review")
        if version.disqualified:
            gaps = [*gaps, "this version has a confirmed harness fault: " + version.disqualified]
        decision = self.agents.review(harness, version, harness.research, found, {**smoke, "crashes": crashes}, gaps)
        self.toolchain.report_crashes(harness, version, decision.get("crash_inputs", []))
        choice = decision.get("decision", "continue")
        self._log_round(harness, version, choice, decision.get("reason", ""))
        if choice == "submit" and not gaps:
            self._apply_faults(harness)  # triage may have finished during the review
            if not version.disqualified:
                self._finish(harness)
                return
            harness.feedback = "Your version was not accepted, it has a confirmed harness fault: " + version.disqualified
            self._next_round(harness, CHANGE)
            return
        harness.feedback = decision.get("reason", "")
        self._next_round(harness, CHANGE if choice == "change" else ADVERSARIAL_PROBING)

    @staticmethod
    def _log_round(harness, version, outcome: str, reason: str) -> None:
        version.adversarial_probing_log.append({"round": harness.adversarial_probing_rounds, "outcome": outcome, "reason": reason})

    def _change(self, harness: Harness) -> None:
        self._step(harness, "change")
        if not self._submit(harness):
            harness.feedback += "\nThe last session ended without submit_harness_code."
            self._next_round(harness, CHANGE)

    def _apply_faults(self, harness: Harness) -> None:
        for number, reason, exposing in self.faults(harness):
            version = harness.version(number)
            if version is not None and not version.disqualified:
                self._disqualify(harness, version, "triage: " + reason, exposing)

    def _disqualify(self, harness: Harness, version, reason: str, exposing: str) -> None:
        """Take the standing from ``version`` and from every earlier one the same input breaks."""
        version.disqualified = version.disqualified or reason
        while exposing and harness.best_build is not None:
            earlier = harness.final
            if earlier.number > version.number or not self.toolchain.fails(earlier, exposing):
                break
            earlier.disqualified = reason
        self.store.save_harness(harness)

    def _finish(self, harness: Harness) -> None:
        self._step(harness, "finalise")
        self.toolchain.finalise(harness, harness.final)
        self._end(harness, ACCEPTED, harness.reason)
        self.accepted(self)
