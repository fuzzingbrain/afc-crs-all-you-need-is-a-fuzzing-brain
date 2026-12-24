"""Every path of the target flow, with scripted sessions and a scripted toolchain."""

import threading
from types import SimpleNamespace

import pytest

from fbv3.agent.pool import ProviderRefusal
from fbv3.agent.session import SessionResult
from fbv3.common import constants
from fbv3.common.time_limit import TimeLimitReached
from fbv3.harness.model import Harness, LogicGroup
from fbv3.harness.stage import INFRA, RECIPE, SOURCE, BuildResult, HarnessStage
from fbv3.common.store import Store

GOOD = {"lines_covered": 9, "branches_covered": 4, "entries": {"api": True}}
WEAK = {"lines_covered": 9, "branches_covered": 0, "entries": {"api": False}}
PASS = {"harness_fault": False, "tests": [{"item": "P1.6", "result": "passed", "observation": "ok"}]}
FAULT = {"harness_fault": True, "tests": [{"item": "P1.5", "result": "harness_fault", "observation": "overread",
                                           "input": "/ws/bad.bin"}]}


class World:
    """Scripts are per harness; each list is used up in order and its last entry repeats."""

    def __init__(self, tmp_path, names=("a",), **scripts):
        self.scripts = {"research": [{"api": {}}], "code": ["code"], "tests": [PASS], "coverage": [GOOD],
                        "decision": ["submit"], "recipe": [True], "build": [""], **scripts}
        self.used, self.lock, self.log, self.faulty = {}, threading.Lock(), [], ()
        self.store = Store(tmp_path)
        self.triage, self.during_review, self.infra = {}, {}, ""
        self.harnesses = [Harness(n, LogicGroup(n, ("api",))) for n in names]
        self.stage = HarnessStage(SimpleNamespace(parallelism=4), self.store, self, self,
                                  faults=lambda h: self.triage.get(h.name, []))

    def take(self, kind, name="*"):
        with self.lock:
            script = self.scripts[kind]
            script = script.get(name, [None]) if isinstance(script, dict) else script
            n = self.used.get((kind, name), 0)
            self.used[kind, name] = n + 1
            self.log.append((kind, name))
            value = script[min(n, len(script) - 1)]
        if isinstance(value, BaseException):
            raise value
        return value

    def run(self):
        self.stage.run(self.harnesses)
        saved = self.store.harnesses()
        assert saved == sorted(self.harnesses, key=lambda h: h.name)
        return saved

    def count(self, kind, name="*"):
        return self.used.get((kind, name), 0)

    # agents
    def research(self, h): return self.take("research", h.name)
    def write(self, h, report, feedback):
        self.feedback = feedback
        return self.take("code", h.name)
    def restore_draft(self, h, v): self.restored = v.number
    def recipe(self, group, previous, feedback):
        ok = self.take("recipe")
        return {"base": "clang", "install": "", "common": "c", "links": {h.name: "l" for h in group}} if ok else None
    def point_tests(self, h, v, report, feedback):
        self.tested = (v.number, feedback)
        return self.take("tests", h.name)
    def review(self, h, v, report, tests, smoke, gaps):
        self.gaps, self.report = gaps, report
        self.triage.update(self.during_review)
        return {"decision": self.take("decision", h.name), "reason": "because"}

    # toolchain
    def save_source(self, h, code): return {"path": h.name + ".c"}
    def build(self, group, recipe):
        with self.lock:
            self.log.append(("batch", tuple(h.name for h in group)))
        out = {}
        for h in group:
            failure = self.take("build", h.name)
            out[h.name] = BuildResult(failure, "log " + failure) if failure else BuildResult(
                binary=h.name, builds={"address": f"/b/{len(h.versions)}"})
        return out
    def smoke(self, h, v): return {"coverage": self.take("coverage", h.name), "corpus_dirs": [f"/corpus/{v.number}"], "crash_paths": [], "infra": self.infra}
    def report_crashes(self, h, v, inputs): return []
    def fails(self, v, exposing): return v.number in self.faulty
    def finalise(self, h, v): self.finalised = v.number

    @property
    def builds(self):
        return [names for kind, names in self.log if kind == "batch"]


def test_the_straight_path(tmp_path):
    world = World(tmp_path)
    [h] = world.run()
    assert (h.status, h.rounds_before_adversarial_probing, h.adversarial_probing_rounds, h.last_good_build, h.best_build) == ("accepted", 1, 1, 1, 1)
    assert h.final.corpus_dirs == ["/corpus/1"] and world.finalised == 1


def test_missing_code_and_compile_errors_share_one_limit(tmp_path):
    world = World(tmp_path, code=[None, "x", "y"], build=[SOURCE, ""])
    [h] = world.run()
    assert h.status == "accepted" and h.rounds_before_adversarial_probing == 3 and world.count("recipe") == 1
    assert "did not compile" in world.feedback


@pytest.mark.parametrize("scripts", [{"code": [None]}, {"build": [SOURCE]}])
def test_five_versions_before_adversarial_probing_then_failed(tmp_path, scripts):
    world = World(tmp_path, **scripts)
    [h] = world.run()
    assert h.status == "failed" and h.rounds_before_adversarial_probing == 5 == world.count("code", "a") and "before Adversarial Probing" in h.reason


@pytest.mark.parametrize("scripts,status,builds,recipes", [
    ({"recipe": [False]}, "failed", 0, 6), ({"build": [RECIPE]}, "failed", 6, 6), ({"build": [INFRA]}, "deferred", 6, 1)])
def test_a_build_is_retried_five_times(tmp_path, scripts, status, builds, recipes):
    world = World(tmp_path, **scripts)
    [h] = world.run()
    assert h.status == status and world.count("build", "a") == builds and world.count("recipe") == recipes


def test_everyone_finishes_the_round_before_one_shared_build(tmp_path):
    world = World(tmp_path, ("a", "b", "c"), build={"a": [""], "b": [SOURCE, ""], "c": [""]},
                  decision={"a": ["change", "submit"], "b": ["submit"], "c": ["continue", "submit"]})
    a, b, c = world.run()
    assert {h.status for h in (a, b, c)} == {"accepted"}
    assert world.builds == [("a", "b", "c"), ("a", "b")]  # b's rewrite joins a's rebuild; c needs none
    assert (a.best_build, b.best_build, c.best_build) == (2, 2, 1) and c.adversarial_probing_rounds == 2


def test_large_groups_are_split(tmp_path):
    constants.MAX_HARNESSES_PER_BUILD = 2
    world = World(tmp_path, ("a", "b", "c"))
    world.run()
    assert world.builds == [("a", "b"), ("c",)]


def test_an_unmet_threshold_cannot_be_submitted(tmp_path):
    world = World(tmp_path, coverage=[WEAK])
    [h] = world.run()
    assert h.status == "failed" and h.adversarial_probing_rounds == 5 == world.count("tests", "a") and h.best_build is None
    assert world.gaps == ["branch coverage is 0", "entry function api was never executed"]


def test_rounds_used_up_finishes_the_best_build(tmp_path):
    world = World(tmp_path, decision=["change"], coverage=[GOOD, GOOD, WEAK])
    [h] = world.run()
    assert h.status == "accepted" and h.adversarial_probing_rounds == 5 and h.last_good_build == 5 and world.finalised == 2


def test_a_harness_fault_skips_the_smoke_and_disqualifies(tmp_path):
    world = World(tmp_path, tests=[FAULT, PASS])
    [h] = world.run()
    assert h.status == "accepted" and world.count("coverage", "a") == 1 and world.finalised == 2
    assert h.versions[0].disqualified == "P1.5: overread" and "overread" in world.feedback
    assert [(r["round"], r["outcome"]) for v in h.versions for r in v.adversarial_probing_log] == [(1, "harness fault"), (2, "submit")]


@pytest.mark.parametrize("also_faulty,status", [((), "accepted"), ((1,), "failed")])
def test_a_fault_is_checked_on_the_earlier_version_too(tmp_path, also_faulty, status):
    constants.MAX_ADVERSARIAL_PROBING_ROUNDS = 2
    world = World(tmp_path, decision=["change"], tests=[PASS, FAULT])
    world.faulty = also_faulty
    [h] = world.run()
    assert h.status == status and bool(h.versions[0].disqualified) == bool(also_faulty)


def test_a_triage_verdict_takes_the_standing_away(tmp_path):
    constants.MAX_ADVERSARIAL_PROBING_ROUNDS = 1
    world = World(tmp_path, decision=["submit"])
    world.triage["a"] = [(1, "stack overflow in the harness", "/ws/x.bin")]
    [h] = world.run()
    assert h.status == "failed" and h.versions[0].disqualified.startswith("triage:")
    assert "confirmed harness fault" in world.gaps[-1]


def test_a_failed_rebuild_falls_back_to_the_last_good_build(tmp_path):
    world = World(tmp_path, decision=["change", "submit"], build=["", RECIPE])
    [h] = world.run()
    assert h.status == "accepted" and h.last_good_build == 1 and len(h.versions) == 2
    assert world.restored == 1 and world.tested[0] == 1 and "did not take effect" in world.tested[1] and world.count("build", "a") == 7


def test_a_compile_error_in_adversarial_probing_uses_up_a_round(tmp_path):
    world = World(tmp_path, decision=["change"], build=["", SOURCE], coverage=[WEAK])
    [h] = world.run()
    assert h.status == "failed" and h.adversarial_probing_rounds == 5 and h.rounds_before_adversarial_probing == 1 and h.last_good_build == 1


def test_running_out_of_time_defers_only_what_is_pending(tmp_path):
    world = World(tmp_path, ("a", "b"), tests={"a": [PASS], "b": [TimeLimitReached("over")]})
    a, b = world.run()
    assert a.status == "accepted" and b.status == "deferred" and "point_tests" in b.reason


def test_a_stopped_run_defers_a_harness_whose_session_was_cut_short(tmp_path):
    world = World(tmp_path, research=[None])
    world.stage.stopped = threading.Event()
    research = world.research
    world.research = lambda h: world.stage.stopped.set() or research(h)
    [h] = world.run()
    assert h.status == "deferred" and "research" in h.reason


def test_one_harness_error_does_not_stop_the_others(tmp_path):
    world = World(tmp_path, ("a", "b"), research={"a": [RuntimeError("broken")], "b": [{"api": {}}]})
    a, b = world.run()
    assert a.status == "failed" and "broken" in a.reason and b.status == "accepted"


def test_a_round_without_point_tests_never_reaches_smoke_or_review(tmp_path):
    missing = {"harness_fault": False, "tests": None}
    world = World(tmp_path, tests=[missing, missing, PASS])
    [h] = world.run()
    assert h.status == "accepted" and h.adversarial_probing_rounds == 3 and world.count("coverage", "a") == world.count("decision", "a") == 1
    assert world.tested[1].count("without submit_point_tests") == 1 and world.report == {"api": {}}
    world = World(tmp_path / "never", tests=[missing])
    [h] = world.run()
    assert h.status == "failed" and h.adversarial_probing_rounds == 5 and not world.count("coverage", "a")


def test_a_smoke_that_did_not_run_cannot_qualify_a_version(tmp_path):
    world = World(tmp_path)
    world.infra = "killed"
    [h] = world.run()
    assert h.status == "failed" and h.best_build is None and world.gaps == ["the smoke run did not complete: killed"]


def test_a_verdict_that_arrives_during_the_review_stops_the_submission(tmp_path):
    world = World(tmp_path)
    world.during_review["a"] = [(1, "overread in the harness", "")]
    [h] = world.run()
    assert h.status == "accepted" and h.versions[0].disqualified and world.finalised == 2 and "overread" in world.feedback


def test_each_harness_ends_by_its_own_build_failure(tmp_path):
    world = World(tmp_path, ("a", "b"), build={"a": [INFRA], "b": [RECIPE]})
    a, b = world.run()
    assert (a.status, b.status) == ("deferred", "failed") and world.count("recipe") == 6


REFUSED = ProviderRefusal(SessionResult("s", "harness", "codex", "content_filtered", error="flagged"))


@pytest.mark.parametrize("step,kind", [("research", "research"), ("code", "code"), ("tests", "tests")])
def test_a_refused_harness_is_left_out_and_the_others_go_on(tmp_path, step, kind):
    usual = {"research": {"api": {}}, "code": "code", "tests": PASS}[step]
    world = World(tmp_path, ("a", "b"), **{step: {"a": [REFUSED], "b": [usual]}})
    a, b = world.run()
    assert a.status == "failed" and "flagged" in a.reason and b.status == "accepted"
    assert world.count(kind, "a") == 1


def test_a_refused_build_is_not_asked_again(tmp_path):
    world = World(tmp_path, recipe=[REFUSED])
    [h] = world.run()
    assert h.status == "failed" and "flagged" in h.reason and world.count("recipe") == 1


def test_a_refusal_after_a_good_build_keeps_that_build(tmp_path):
    world = World(tmp_path, tests=[PASS, REFUSED], decision=["continue"])
    [h] = world.run()
    assert h.status == "accepted" and world.finalised == 1 and world.count("tests", "a") == 2
