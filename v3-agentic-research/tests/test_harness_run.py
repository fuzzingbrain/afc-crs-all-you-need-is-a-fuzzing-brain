"""write_harnesses: the time kept for directed, and what the stage hears from triage."""
import threading
import time
from types import SimpleNamespace

import pytest

import fbv3.harness.run as harness_run
from fbv3.common.config import Task


def start(monkeypatch, tmp_path, *, stages=("harness", "directed"), left=1000.0, accepts=2):
    task = Task.from_dict({"name": "t", "project": "p", "language": "c", "backend": "claude,codex", "builder_image": "img", "stages": list(stages),
                           "lgs": [{"entry_functions": ["parse"]}], "directed": {"duration_seconds": 300}})
    events, seen = [], SimpleNamespace()
    store = SimpleNamespace(
        emit=lambda event, **fields: events.append((event, fields)),
        crashes=lambda name: [{"id": "c1", "artifact": "/crash"}],
        triages=lambda: [{"harness": "a", "version": 1, "status": "harness_issue", "reason": "leaks", "crash_ids": ["c1"]},
                         {"harness": "a", "version": 2, "status": "confirmed", "reason": "", "crash_ids": ["c1"]},
                         {"harness": "b", "version": 1, "status": "harness_issue", "reason": "other", "crash_ids": []}])
    pool = SimpleNamespace(deadline=None if left is None else time.monotonic() + left, stopped=threading.Event())
    toolchain = SimpleNamespace(deadline=pool.deadline)

    class Stage:
        def __init__(self, config, store, agents, toolchain, *, deadline, stopped, faults, accepted):
            self.deadline, self.stopped = deadline, stopped
            seen.stage, seen.agents, seen.faults, self.accepted = self, agents, faults, accepted

        def run(self, harnesses):
            for _ in range(accepts):
                self.accepted(self)
            return harnesses

    monkeypatch.setattr(harness_run, "HarnessStage", Stage)
    monkeypatch.setattr(harness_run, "HarnessAgents", lambda *a, **kw: SimpleNamespace(deadline=kw["deadline"]))
    assert harness_run.write_harnesses(task, store, pool, None, ["h"], toolchain, run_id="r") == ["h"]
    seen.deadlines = {seen.stage.deadline, seen.agents.deadline, toolchain.deadline}
    return seen, events, pool


def test_the_first_finished_harness_reserves_directed_time_once(monkeypatch, tmp_path):
    seen, events, pool = start(monkeypatch, tmp_path)
    assert [name for name, _ in events] == ["harness_time"]
    deadline, = seen.deadlines  # stage, agents and builds all stop at the same moment
    assert pool.deadline - deadline == pytest.approx(500, abs=1)  # half of what is left: 300s for directed and 600s for triage are more
    assert seen.stage.stopped is pool.stopped


@pytest.mark.parametrize("options", [{"stages": ("harness",)}, {"left": None}, {"accepts": 0}])
def test_nothing_is_reserved_without_need(monkeypatch, tmp_path, options):
    seen, events, pool = start(monkeypatch, tmp_path, **options)
    assert not events and seen.deadlines == {pool.deadline}


def test_the_stage_hears_only_harness_faults_of_its_own_harness(monkeypatch, tmp_path):
    seen, _, _ = start(monkeypatch, tmp_path)
    assert seen.faults(SimpleNamespace(name="a")) == [(1, "leaks", "/crash")]
