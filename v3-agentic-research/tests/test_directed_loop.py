"""The directed loop: the VH chain, the thresholds, and who may promote a VH.

Agent sessions, the workspace container and the fuzzers are stubbed; what is
under test is the orchestration:
the finder's threshold, the verifier's threshold, the fp-seed branch, the PoC
attempt limit, and the rule that only a crash the orchestrator reproduced
itself turns a VH into a PoC.
"""

from __future__ import annotations

import json
import logging
import threading
import time
from pathlib import Path

import pytest

from fbv3.common import constants
from flow_helpers import fixed
from fbv3.common.config import Task
from fbv3.core.loop import DirectedRun, PRIO_FP, PRIO_FINDER
from fbv3.core.fuzz.coverage import FunctionRow
from fbv3.agent.session import SessionResult
from fbv3.common.store import Store
from harness_helpers import finished


def test_source_tree_linking_falls_back_per_file_across_filesystems(tmp_path, monkeypatch):
    import errno
    import os
    from fbv3.core.loop import link_tree
    source, destination = tmp_path / "source", tmp_path / "destination"
    source.mkdir()
    (source / "one.c").write_text("one")
    (source / "nested").mkdir()
    (source / "nested/two.c").write_text("two")
    linked = os.link
    def cross_device(src, dst):
        if str(src).endswith("two.c"):
            raise OSError(errno.EXDEV, "different filesystem")
        return linked(src, dst)
    monkeypatch.setattr(os, "link", cross_device)
    link_tree(source, destination)
    assert (destination / "one.c").read_text() == "one"
    assert (destination / "nested/two.c").read_text() == "two"
    assert (destination / "one.c").stat().st_ino == (source / "one.c").stat().st_ino


def test_previous_completed_functions_are_not_queued_again(tmp_path):
    run, _, _ = make(tmp_path)
    run._previously_analysed_fns = {"old"}
    run._fn_rows = [FunctionRow("old", "/src/a.c", 1, 5, 10), FunctionRow("new", "/src/a.c", 6, 9, 2)]
    run._fill_queue([{"name": "old", "file": "/src/a.c"}])
    assert run._queued_fns == {"new"}
    assert run._analysed_fns == set()
    assert [item[3][0]["name"] for item in queued(run)] == ["new"]


class FakePool:
    """Scripted sessions: ``files[role]`` is written into the session's out dir."""

    def __init__(self, root: Path):
        self.root = root
        self.files: dict[str, dict[str, object]] = {}
        self.status: dict[str, str] = {}
        self.calls: list[tuple[str, str]] = []
        self.prompts: list[tuple[str, str, str]] = []
        self.min_runtimes: list[tuple[str, float]] = []
        self.stopped = __import__("threading").Event()
        self.agents_over = __import__("threading").Event()
        self.time_limits = []
        self.durations: dict[str, float] = {}  # what a session of this role "took"
        self.turns: dict[str, int] = {}
        self.assessments = True
        self.final_text = ""
        self._n = 0

    def run(self, role, *, scope, system, task, tools, ctx, session_root, subject="", deadline=None,
            min_runtime=0.0, time_limit_s=0.0):
        self.min_runtimes.append((role, min_runtime))
        self.time_limits.append((role, time_limit_s))
        self._n += 1
        sid = f"{role}-{self._n}"
        self.calls.append((role, subject))
        self.prompts.append((role, system, task))
        d = Path(session_root) / sid
        (d / "out").mkdir(parents=True, exist_ok=True)
        payload = self.files.get(role)
        if callable(payload):  # a session that also leaves files of its own behind
            payload = payload(d / "out")
        for name, content in (payload or {}).items():
            path = d / "out" / name
            if name.endswith(".jsonl"):
                path.write_text("".join(json.dumps(r) + "\n" for r in content))
            else:
                path.write_text(json.dumps(content))
        assessment = d / "out/finder_assessment.json"
        if role == "finder" and self.assessments and ctx.get("function") and not assessment.exists():
            assessment.write_text(json.dumps({"version": 1, "status": "complete", "function": ctx["function"]["name"],
                "evidence": "Inspected the indexed function's input-dependent memory operations.",
                "citations": ["a.c:1"], "remaining": ""}))
        return SessionResult(sid, role, "claude", self.status.get(role, "completed"), session_dir=str(d),
                             duration_s=self.durations.get(role, 0.0), turns=self.turns.get(role, 0), final_text=self.final_text)


class FakeMonitor:
    """Reproduces only the blobs listed in ``crashing``."""

    def __init__(self, crashing=(), signature="abcd1234"):
        self.crashing = set(crashing)
        self.signature = signature
        self.handled: list[tuple[str, str]] = []
        self.new_crashes = 0
        self.skipped: dict[str, int] = {}

    def handle(self, source, art, vh_id=None, output=None):
        self.handled.append((source, Path(art).name))
        if Path(art).name not in self.crashing:
            return None
        self.new_crashes += 1
        return {"crash_id": "c1", "new": True, "signature": self.signature, "key": "k",
                "crash_class": "heap-buffer-overflow", "describe": "wpng_byte at wpng.c:712",
                "artifact": str(art)}

    def stop(self, *, drain=True):
        pass



def make(tmp_path, **directed) -> tuple[DirectedRun, FakePool, Store]:
    task = Task.from_dict({
        "name": "t", "project": "zlib", "language": "c", "backend": "claude,codex", "stages": ["directed"],
        "prebuilt": [{"name": "fuzz", "binary": "fuzz", "asan_out": str(tmp_path / "out")}],
        "directed": {"duration_seconds": 3600, **fixed(directed)},
    })
    store = Store(tmp_path / "run")
    store.start_run("t", {})
    pool = FakePool(tmp_path / "run")
    harness = finished("fuzz", "fuzz", tmp_path / "out", about="d", entries=("compress2",))
    run = DirectedRun(task, harness, store, pool, run_id="r1", run_root=tmp_path / "harnesses",
                      src_dir=tmp_path / "src")
    run.ws.layout()
    run._harness_src = {"h.c": "int LLVMFuzzerTestOneInput(const uint8_t*d, size_t n){return 0;}"}
    run._deadline = time.monotonic() + 3600
    return run, pool, store


FN = {"name": "deflate", "file": "/src/zlib/deflate.c", "start_line": 10, "end_line": 90, "reason": "r"}
VH_ROW = {"function_name": "deflate", "description": "oob", "finder_score": 0.75,
          "important_controlflow": "c", "sink_code": "memcpy()", "sink_line": 42}


def test_finder_receives_the_exact_measured_short_circuit_expression(tmp_path):
    from fbv3.core.fuzz.coverage import exploration_evidence
    run, pool, _ = make(tmp_path)
    run.src_dir.mkdir()
    (run.src_dir / 'a.c').write_text('if (token->start != -1 && token->end == -1) {}\n')
    row = FunctionRow('parse','/src/a.c',1,1,10,branches_total=4,branches_covered=3,
                      uncovered_branches=((1,5,1,23,1),))
    run._finder({'name':'parse','file':row.file,'start_line':1,'end_line':1,
                 'coverage':exploration_evidence(row)})
    task = next(task for role, _, task in pool.prompts if role == 'finder')
    assert '"source_expression": "token->start != -1"' in task
    assert '"side": "false"' in task and '"branches_covered": 3' in task


def test_directed_session_receives_the_recorded_source_identity(tmp_path):
    results = tmp_path / "run/results"
    results.mkdir(parents=True)
    source = {"source_commit":"a" * 40, "source_content_sha256":"b" * 64,
              "source_dirty":True, "source_repository_url":"https://private.example/repo"}
    (results / "source.json").write_text(json.dumps(source))
    run, pool, _ = make(tmp_path)
    run._finder(FN)
    task = pool.prompts[0][2]
    assert source["source_commit"] in task and source["source_content_sha256"] in task
    assert '"source_dirty": true' in task and "private.example" not in task


def queued(run) -> list:
    items = []
    while not run._bugq.empty():
        items.append(run._bugq.get_nowait())
    return items


# -- the finder --------------------------------------------------------------------------------


def test_the_finder_creates_vhs_and_queues_a_verification(tmp_path):
    run, pool, store = make(tmp_path)
    pool.files["finder"] = {"vhs.jsonl": [VH_ROW]}
    run._finder(FN)
    vhs = store.vhs("fuzz")
    assert len(vhs) == 1 and vhs[0]["status"] == "pending_verify"
    assert vhs[0]["sink_line"] == 42 and vhs[0]["finder_session"] == "finder-1"
    assert [item[0] for item in queued(run)] == [0]  # the verify priority


def test_a_low_scoring_vh_is_rejected_without_a_session(tmp_path):
    run, pool, store = make(tmp_path, verify_threshold=0.5)
    pool.files["finder"] = {"vhs.jsonl": [dict(VH_ROW, finder_score=0.25), VH_ROW]}
    run._finder(FN)
    statuses = sorted(v["status"] for v in store.vhs("fuzz"))
    assert statuses == ["pending_verify", "rejected"]
    assert len(queued(run)) == 1  # only the one above the threshold costs a verifier


def test_the_finder_prompt_carries_the_function_and_the_whole_harness(tmp_path):
    run, pool, _ = make(tmp_path)
    pool.files["finder"] = {"vhs.jsonl": []}
    run._finder(FN)
    role, system, task = pool.prompts[0]
    assert "deflate" in task and "sed -n '10,90p'" in task
    assert run._harness_src["h.c"] in system


# -- the verifier ------------------------------------------------------------------------------


def verdict(score, **kw):
    return {"verdict.json": {"score": score, "evidence": "e", "verification_notes": "n",
                             "poc_guidance": "g", **kw}}


def test_an_accepted_vh_goes_to_the_poc_queue(tmp_path):
    run, pool, store = make(tmp_path, poc_threshold=0.5)
    vh = store.create_vh("fuzz", function_name="deflate")
    pool.files["verifier"] = verdict(0.8)
    run._verify(vh)
    row = store.get_vh(vh)
    assert row["status"] == "pending_poc" and row["score"] == 0.8 and row["poc_guidance"] == "g"
    assert [i[0] for i in queued(run)] == [0]


def test_a_rejected_vh_goes_to_the_fp_seed_lane(tmp_path):
    """A near miss is still worth fuzzing, at the lowest priority."""
    run, pool, store = make(tmp_path, poc_threshold=0.5)
    vh = store.create_vh("fuzz", function_name="deflate")
    pool.files["verifier"] = verdict(0.3)
    run._verify(vh)
    assert store.get_vh(vh)["status"] == "rejected"
    items = queued(run)
    assert [i[0] for i in items] == [PRIO_FP]  # behind every bug task
    assert PRIO_FP > PRIO_FINDER


def test_a_verifier_that_submits_nothing_leaves_the_vh_pending(tmp_path):
    run, pool, store = make(tmp_path)
    vh = store.create_vh("fuzz", function_name="deflate")
    pool.status["verifier"] = "timeout"
    run._verify(vh)
    assert store.get_vh(vh)["status"] == "pending_verify"
    assert store.get_vh(vh)["score"] is None
    assert "no verdict" in store.vh_events(vh)[-1]["reason"]


def test_the_verifier_may_correct_the_hypothesis(tmp_path):
    run, pool, store = make(tmp_path)
    vh = store.create_vh("fuzz", function_name="deflate", description="old", important_controlflow="old")
    pool.files["verifier"] = verdict(0.9, description="actually an underflow", important_controlflow="new")
    run._verify(vh)
    row = store.get_vh(vh)
    assert row["description"] == "actually an underflow" and row["important_controlflow"] == "new"


def test_a_vh_is_verified_once(tmp_path):
    run, pool, store = make(tmp_path)
    vh = store.create_vh("fuzz", function_name="deflate")
    pool.files["verifier"] = verdict(0.1)
    run._verify(vh)
    run._verify(vh)  # a duplicate queue entry must not spend a second session
    assert len(pool.calls) == 1


# -- the PoC agent -----------------------------------------------------------------------------


def seed_poc(run, vh_id: str, names: list[str]) -> Path:
    d = run.ws.path(f"state/vh/{vh_id}/pocs")
    d.mkdir(parents=True, exist_ok=True)
    for n in names:
        (d / n).write_bytes(b"A")
    return d


def test_a_poc_counts_only_when_we_reproduce_it_ourselves(tmp_path):
    """The agent claims a crash; the VH moves only because the monitor saw one."""
    run, pool, store = make(tmp_path)
    vh = store.create_vh("fuzz", function_name="deflate")
    store.move_vh(vh, "pending_poc")
    pool.files["poc"] = {"poc_result.json": {"status": "crashed", "blob": "a-v1.bin"}}
    run._monitor = FakeMonitor(crashing=[])  # nothing reproduces
    seed_poc(run, vh, ["a-v1.bin"])
    run._poc(vh, attempt=0)
    row = store.get_vh(vh)
    assert row["status"] != "poc_generated"
    assert row["poc_status"] is None


@pytest.mark.parametrize("claim", ["absolute", "traversal", "symlink"])
def test_poc_claim_cannot_import_a_host_file_outside_the_workspace(tmp_path, claim):
    run, pool, store = make(tmp_path, max_poc_attempts=1)
    vh = store.create_vh("fuzz", function_name="deflate")
    store.move_vh(vh, "pending_poc")
    outside = tmp_path / "outside.bin"
    outside.write_bytes(b"outside")
    pocs = seed_poc(run, vh, [])
    if claim == "symlink":
        (pocs / "escape.bin").symlink_to(outside)
        name = run.ws.to_container(pocs) + "/escape.bin"
    else:
        name = str(outside) if claim == "absolute" else "/ws/../outside.bin"
    pool.files["poc"] = {"poc_result.json": {"status": "crashed", "blob": name}}
    run._monitor = FakeMonitor(crashing=["outside.bin", "escape.bin"])
    run._poc(vh, attempt=0)
    assert run._monitor.handled == []
    assert store.get_vh(vh)["status"] == "poc_failed"


def test_a_reproduced_crash_promotes_the_vh_with_the_crash_record(tmp_path):
    run, pool, store = make(tmp_path)
    vh = store.create_vh("fuzz", function_name="deflate")
    store.move_vh(vh, "pending_poc")
    pool.files["poc"] = {"poc_result.json": {"status": "crashed", "blob": "a-v2.bin"}}
    run._monitor = FakeMonitor(crashing=["a-v2.bin"])
    seed_poc(run, vh, ["a-v1.bin", "a-v2.bin"])
    run._poc(vh, attempt=0)
    row = store.get_vh(vh)
    assert row["status"] == "poc_generated" and row["poc_status"] == "crashed"
    assert row["crash_id"] == "c1" and "abcd1234" in store.vh_events(vh)[-1]["reason"]


def test_a_crash_the_agent_did_not_submit_still_counts(tmp_path):
    """A session that ran out of turns after crashing has still produced a PoC."""
    run, pool, store = make(tmp_path)
    vh = store.create_vh("fuzz", function_name="deflate")
    store.move_vh(vh, "pending_poc")
    pool.status["poc"] = "max_turns"
    run._monitor = FakeMonitor(crashing=["b-v3.bin"])
    seed_poc(run, vh, ["b-v1.bin", "b-v3.bin"])
    run._poc(vh, attempt=0)
    assert store.get_vh(vh)["status"] == "poc_generated"


def test_a_container_path_from_the_agent_is_resolved(tmp_path):
    run, pool, store = make(tmp_path)
    vh = store.create_vh("fuzz", function_name="deflate")
    store.move_vh(vh, "pending_poc")
    d = seed_poc(run, vh, ["c-v1.bin"])
    pool.files["poc"] = {"poc_result.json": {"status": "crashed",
                                             "blob": run.ws.to_container(d / "c-v1.bin")}}
    run._monitor = FakeMonitor(crashing=["c-v1.bin"])
    run._poc(vh, attempt=0)
    assert store.get_vh(vh)["status"] == "poc_generated"


def test_poc_attempts_are_limited_then_the_vh_fails(tmp_path):
    run, pool, store = make(tmp_path, max_poc_attempts=2)
    vh = store.create_vh("fuzz", function_name="deflate")
    store.move_vh(vh, "pending_poc")
    run._monitor = FakeMonitor(crashing=[])
    run._poc(vh, attempt=0)
    assert store.get_vh(vh)["status"] == "generating_poc"
    assert [i[3] for i in queued(run)] == [(vh, 1)]  # one retry queued
    run._poc(vh, attempt=1)
    assert store.get_vh(vh)["status"] == "poc_failed"
    assert queued(run) == []  # and no third attempt


def test_a_poc_out_of_time_fails_without_a_session(tmp_path):
    run, pool, store = make(tmp_path)
    vh = store.create_vh("fuzz", function_name="deflate")
    store.move_vh(vh, "pending_poc")
    run._deadline = time.monotonic() + 10
    run._poc(vh, attempt=0)
    assert store.get_vh(vh)["status"] == "poc_failed"
    assert pool.calls == []


def test_the_poc_prompt_carries_the_verifier_guidance(tmp_path):
    run, pool, store = make(tmp_path)
    vh = store.create_vh("fuzz", function_name="deflate")
    store.move_vh(vh, "pending_poc")
    store.update_vh(vh, poc_guidance="set the length to 0xffff", evidence="see deflate.c:40")
    run._monitor = FakeMonitor()
    run._poc(vh, attempt=0)
    _, _, task = pool.prompts[0]
    assert "0xffff" in task and "deflate.c:40" in task


# -- the queue ---------------------------------------------------------------------------------


def test_covered_functions_are_queued_most_used_first(tmp_path):
    run, _, _ = make(tmp_path)
    run._fn_rows = [FunctionRow("cold", "/src/a.c", 1, 9, 1), FunctionRow("hot", "/src/a.c", 10, 20, 900),
                    FunctionRow("never", "/src/a.c", 30, 40, 0)]
    assert run._queue_covered() == 2
    names = [item[3][0]["name"] for item in queued(run)]
    assert names == ["hot", "cold"]  # "never" was not executed


def test_reachable_unexplored_parser_precedes_fully_explored_hot_helper(tmp_path):
    run, pool, _ = make(tmp_path)
    run._fn_rows = [FunctionRow("copy_byte", "/src/a.c", 1, 5, 900000,
                        regions_total=1, regions_covered=1, branches_total=2, branches_covered=2),
                    FunctionRow("parse_optional_record", "/src/a.c", 10, 70, 2,
                        regions_total=20, regions_covered=6, branches_total=14, branches_covered=3,
                        uncovered_starts=(20, 45)),
                    FunctionRow("unreachable_internal", "/src/a.c", 80, 99, 0,
                        branches_total=50)]
    assert run._queue_covered() == 2
    tasks = queued(run)
    assert [item[3][0]["name"] for item in tasks] == ["parse_optional_record", "copy_byte"]
    run._finder(tasks[0][3][0])
    assert '"uncovered_starts": [20, 45]' in pool.prompts[0][2]


def test_a_configured_function_limit_still_applies_and_never_repeats(tmp_path):
    run, _, _ = make(tmp_path, max_functions=2)
    run._fn_rows = [FunctionRow(f"f{i}", "/src/a.c", i, i + 5, 10 - i) for i in range(5)]
    assert run._queue_covered() == 2
    assert run._queue_covered() == 0  # nothing new on a second pass
    assert len(run._queued_fns) == 2


def test_a_zero_function_limit_queues_every_reached_function(tmp_path):
    run, _, _ = make(tmp_path, max_functions=0)
    run._fn_rows = [FunctionRow(f"f{i}", "/src/a.c", i, i + 5, 100 - i) for i in range(50)]
    assert run._queue_covered() == 50


def test_the_breaker_backs_off_after_stagnation_but_never_stops(tmp_path):
    run, _, _ = make(tmp_path, breaker=True, coverage_interval_s=100)
    rounds = constants.BREAKER_STAGNANT_ROUNDS
    run._breaker_no_progress = rounds
    run._last_push_at = time.monotonic()
    assert not run._frontier_ready()
    run._last_push_at = time.monotonic() - 101
    assert run._frontier_ready()
    run._breaker_no_progress = rounds + 1  # longer pause after another failure
    assert not run._frontier_ready()
    run._last_push_at = time.monotonic() - 201
    assert run._frontier_ready()


def test_an_lg_can_take_over_time_nobody_is_waiting_for(tmp_path):
    run, _, _ = make(tmp_path)
    before = (run._hard_deadline, run._deadline)
    assert before[0] is not None or run._hard_deadline is None
    if run._hard_deadline is None:
        assert not run.extend_deadline(time.monotonic() + 100)
        return
    assert not run.extend_deadline(before[0] - 1)
    assert run.extend_deadline(before[0] + 100)
    assert (run._hard_deadline, run._deadline) == (before[0] + 100, before[1] + 100)


def test_identically_named_file_local_parsers_receive_separate_analysis(tmp_path):
    run, pool, _ = make(tmp_path)
    run._fn_rows = [FunctionRow("decode", "/src/text/parser.c", 10, 70, 5),
                    FunctionRow("decode", "/src/binary/parser.c", 20, 90, 2)]
    run._fill_queue([{"name": "decode", "file": "/src/text/parser.c", "start_line": 10, "end_line": 70}])
    tasks = queued(run)
    assert [item[3][0]["file"] for item in tasks] == ["/src/text/parser.c", "/src/binary/parser.c"]
    for item in tasks:
        run._finder(item[3][0])
    assert {subject for role, subject in pool.calls if role == "finder"} == {
        "fuzz/decode@text/parser.c", "fuzz/decode@binary/parser.c"}
    assert len(run._analysed_fns) == 2


def test_resume_does_not_treat_one_bare_name_as_both_local_definitions(tmp_path):
    run, _, _ = make(tmp_path)
    run._previously_analysed_fns = {"decode", "decode@text/parser.c"}
    run._accept_coverage([FunctionRow("decode", "/src/text/parser.c", 10, 70, 5),
                          FunctionRow("decode", "/src/binary/parser.c", 20, 90, 2)])
    assert run._queue_covered() == 1
    assert queued(run)[0][3][0]["file"] == "/src/binary/parser.c"
    assert run._previously_analysed_fns == {"decode@text/parser.c"}


def test_newly_reached_code_waits_for_bug_evidence_but_precedes_old_analysis(tmp_path):
    run, _, _ = make(tmp_path)
    run._fn_rows = [FunctionRow("old_helper", "/src/a.c", 1, 9, 1000)]
    run._queue_covered()
    run._enqueue(0, run._verify, "evidence")
    run._enqueue(0, run._poc, "evidence", 0)
    run._accept_coverage([*run._fn_rows, FunctionRow("new_parser", "/src/a.c", 20, 90, 1)])
    assert run._queue_covered("newly covered", fresh=True) == 1
    tasks = queued(run)
    assert [item[2].__name__ for item in tasks] == ["_verify", "_poc", "_finder", "_finder"]
    assert [item[3][0]["name"] for item in tasks[2:]] == ["new_parser", "old_helper"]


def test_newly_reached_parser_can_replace_unstarted_work_at_the_function_limit(tmp_path):
    from dataclasses import replace
    run, pool, store = make(tmp_path, max_functions=2)
    first = FunctionRow("first", "/src/a.c", 1, 9, 100)
    waiting = FunctionRow("waiting", "/src/a.c", 10, 19, 50)
    omitted = FunctionRow("already_reachable", "/src/a.c", 20, 29, 1)
    new = FunctionRow("new_parser", "/src/a.c", 30, 90, 0)
    run._accept_coverage([first, waiting, omitted, new])
    assert run._queue_covered() == 2
    active = run._bugq.get_nowait()
    run._finder(*active[3])
    run._enqueue(0, run._verify, "evidence")
    run._enqueue(0, run._poc, "evidence", 0)
    run._accept_coverage([first, waiting, omitted, replace(new, execution_count=1)])
    assert run._queue_covered("newly covered", fresh=True) == 1
    assert run._queue_covered("same coverage again", fresh=True) == 0
    tasks = queued(run)
    assert [item[2].__name__ for item in tasks] == ["_verify", "_poc", "_finder"]
    assert tasks[-1][3][0]["name"] == "new_parser"
    run._finder(*tasks[-1][3])
    assert len(run._queued_fns) == 2 and run._analysed_fns == {"first", "new_parser"}
    assert [subject for role, subject in pool.calls if role == "finder"] == ["fuzz/first", "fuzz/new_parser"]
    assert '"event": "finder_replaced"' in store.events.read_text()


def test_function_limit_does_not_replace_already_started_analysis(tmp_path):
    run, _, _ = make(tmp_path, max_functions=1)
    run._accept_coverage([FunctionRow("active", "/src/a.c", 1, 9, 1)])
    run._queue_covered()
    active = run._bugq.get_nowait()
    run._accept_coverage([*run._fn_rows, FunctionRow("new", "/src/a.c", 20, 30, 1)])
    assert run._queue_covered("newly covered", fresh=True) == 0
    run._finder(*active[3])
    assert run._analysed_fns == {"active"}


def test_two_fruitless_frontier_sessions_back_off_before_the_next_attempt(tmp_path, monkeypatch):
    from dataclasses import replace
    from fbv3.report import progress
    run, pool, store = make(tmp_path, breaker=True)
    run._exploration_started = True
    row = FunctionRow("parse", "/src/parser.c", 1, 90, 10,
                      regions_total=12, regions_covered=5, branches_total=8, branches_covered=3)
    run._accept_coverage([row])
    run._queued_fns.add("parse")
    monkeypatch.setattr(run, "_collect_coverage", lambda timeout_s=90: ([replace(row, execution_count=999)], ""))
    run._breaker()
    assert run._frontier_ready()
    run._breaker()
    assert not run._frontier_ready()
    assert len(pool.calls) == 2
    run._save_progress()
    shown = progress.snapshot(store.run_dir)
    assert "backing off before its next attempt" in progress.render(shown)
    assert "2 without new coverage" in progress.render_html(shown)
    events = [json.loads(line) for line in (store.run_dir / "events.jsonl").read_text().splitlines()]
    pushes = [event for event in events if event["event"] == "coverage_push"]
    assert [event["gained"] for event in pushes] == [False, False]
    assert [event["stagnant_rounds"] for event in pushes] == [1, 2]
    assert not run._accept_coverage([replace(row, execution_count=100000)])
    assert not run._frontier_ready()
    assert not run._accept_coverage([replace(row, branches_covered=2)])
    assert not run._accept_coverage([row])
    assert not run._frontier_ready()
    assert run._accept_coverage([replace(row, branches_covered=4)])
    assert run._frontier_ready()
    run._save_progress()
    assert "reachable code is analysed" in progress.render(progress.snapshot(store.run_dir))
    run._breaker_no_progress = 999
    constants.BREAKER_STAGNANT_ROUNDS = 0
    assert run._frontier_ready()


def test_parallel_coverage_requests_do_not_double_small_machine_memory(tmp_path, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    run, _, _ = make(tmp_path)
    monkeypatch.setattr(run, "_has_coverage", lambda: True)
    entered, release = threading.Event(), threading.Event()
    lock = threading.Lock()
    active = maximum = calls = 0
    def collect(*args, **kwargs):
        nonlocal active, maximum, calls
        with lock:
            calls += 1
            active += 1
            maximum = max(maximum, active)
        entered.set()
        assert release.wait(5)
        with lock:
            active -= 1
        return [FunctionRow("parse", "/src/parser.c", 1, 90, 1)], ""
    monkeypatch.setattr("fbv3.core.fuzz.coverage.collect_functions", collect)
    with ThreadPoolExecutor(max_workers=2) as executor:
        first = executor.submit(run._collect_coverage, 5)
        assert entered.wait(5)
        second = executor.submit(run._collect_coverage, 5)
        release.set()
        assert not first.result()[1] and not second.result()[1]
    assert calls == 2 and maximum == 1


def test_final_coverage_keeps_the_last_whole_second_after_taking_its_lock(tmp_path, monkeypatch):
    run, _, _ = make(tmp_path)
    monkeypatch.setattr(run, "_has_coverage", lambda: True)
    monkeypatch.setattr(run, "_left", lambda: 1.0)
    limits = []
    def collect(*args, **kwargs):
        limits.append(kwargs["timeout_s"])
        return [FunctionRow("parse", "/src/parser.c", 1, 90, 1)], ""
    monkeypatch.setattr("fbv3.core.fuzz.coverage.collect_functions", collect)
    assert not run._collect_coverage(1)[1]
    assert limits == [1]


def test_the_mapper_list_comes_before_the_covered_set(tmp_path):
    run, _, _ = make(tmp_path)
    run._fn_rows = [FunctionRow("covered", "/src/a.c", 1, 9, 5)]
    run._fill_queue([{"name": "mapped", "file": "/src/b.c", "start_line": 1, "end_line": 4}])
    assert [i[3][0]["name"] for i in queued(run)] == ["mapped", "covered"]


def test_a_function_the_mapper_named_is_not_queued_twice(tmp_path):
    run, _, _ = make(tmp_path)
    run._fn_rows = [FunctionRow("both", "/src/a.c", 1, 9, 5)]
    run._fill_queue([{"name": "both", "file": "/src/a.c", "start_line": 1, "end_line": 9}])
    assert len(queued(run)) == 1


def test_generated_harness_code_never_enters_the_analysis_queue(tmp_path):
    run, _, _ = make(tmp_path)
    run._fn_rows = [FunctionRow("LLVMFuzzerTestOneInput", "/src/generated.cc", 1, 9, 900),
                    FunctionRow("driver_helper", "/src/h.c", 10, 20, 800),
                    FunctionRow("parse", "/src/library/parse.c", 1, 20, 10)]
    run._fill_queue([{"name": "driver_helper", "file": "/src/h.c"},
                     {"name": "LLVMFuzzerInitialize", "file": "/src/generated.cc"}])
    assert [item[3][0]["name"] for item in queued(run)] == ["parse"]
    assert [row.name for row in run._project_functions(run._fn_rows)] == ["parse"]


# -- seeds and the stage summary ------------------------------------------------------------------


def test_seed_sessions_are_counted_in_the_store(tmp_path):
    run, pool, store = make(tmp_path)
    pool.files["seed"] = {"seeds.jsonl": [{"sha1": "a", "size": 2, "corpus": "c1"},
                                          {"sha1": "b", "size": 3, "corpus": "c2"}]}
    run._seed_agent()
    assert store.seed_count("fuzz") == 2


def test_a_stop_ends_the_hunt_immediately(tmp_path):
    run, _, _ = make(tmp_path)
    assert run._left() > 1000
    run.stop_flag.set()
    assert run._left() == 0.0


def staged(run, monkeypatch, log):
    """run() with a fuzzer that only notes when it starts; the rest of the stage is real."""
    (run.ws.path("out/coverage") / "fuzz").write_bytes(b"coverage")
    corpus = run.ws.path("fuzz/global/corpus")
    corpus.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(run, "_prepare", lambda: None)
    monkeypatch.setattr(run, "_collect_coverage", lambda timeout_s=600: ([FunctionRow("f", "/src/f.c", 1, 2, 1)], ""))
    monkeypatch.setattr(run, "_start_global_fuzzer", lambda: log.append(("fuzzer", sorted(p.read_bytes() for p in corpus.iterdir()))))
    monkeypatch.setattr(run, "_wait_for_fuzzing", lambda: True)
    monkeypatch.setattr(run, "_sampler", lambda: None)
    monkeypatch.setattr(run.ws, "stop", lambda: None)
    real = run.pool.run

    def session(role, **kw):
        log.append((role, kw["tools"]))
        return real(role, **kw)
    monkeypatch.setattr(run.pool, "run", session)


def writes_corpus(out):
    seeds = out.parent / "work/seeds"
    seeds.mkdir(parents=True)
    (seeds / "one").write_bytes(b"first")
    (seeds / "two").write_bytes(b"second")
    (seeds / "secret").symlink_to("/etc/hostname")
    return {}


def test_normal_mode_writes_the_corpus_then_only_fuzzes(tmp_path, monkeypatch):
    run, pool, store = make(tmp_path, mode="normal")
    log = []
    staged(run, monkeypatch, log)
    pool.files["corpus"] = writes_corpus
    monkeypatch.setattr(run._fuzzer_failed, "wait", lambda seconds: run.stop_flag.set())
    summary = run.run()
    assert log == [("corpus", ("exec", "create_seed")), ("fuzzer", [b"first", b"second"])]
    assert "stage_incomplete_reason" not in summary and summary["seeds"] == 2
    assert summary["exploration"]["mode"] == "normal" and summary["functions_queued"] == 0


def test_a_corpus_agent_that_writes_nothing_is_reported_and_fuzzing_still_runs(tmp_path, monkeypatch):
    run, pool, _ = make(tmp_path, mode="normal")
    log = []
    staged(run, monkeypatch, log)
    pool.status["corpus"] = "error"
    monkeypatch.setattr(run._fuzzer_failed, "wait", lambda seconds: run.stop_flag.set())
    summary = run.run()
    assert ("fuzzer", []) in log
    assert "the corpus agent wrote no inputs (error" in summary["stage_incomplete_reason"]


def test_medium_mode_writes_the_corpus_then_runs_only_breaker(tmp_path, monkeypatch):
    run, pool, store = make(tmp_path, mode="medium", breaker=True)
    log = []
    staged(run, monkeypatch, log)
    pending = store.create_vh("fuzz", function_name="left by an earlier run")
    pool.files["corpus"] = writes_corpus

    def breaker(out):
        if sum(role == "breaker" for role, _ in pool.calls) == 2:
            run.stop_flag.set()
        return {"seeds.jsonl": [{"sha1": "a", "size": 2, "corpus": "c1"}]}
    pool.files["breaker"] = breaker
    summary = run.run()
    assert [name for name, _ in log] == ["corpus", "fuzzer", "breaker", "breaker"]
    assert summary["functions_queued"] == 0 and store.get_vh(pending)["status"] == "pending_verify"
    assert summary["seeds"] == 4 and "stage_incomplete_reason" not in summary


def test_medium_mode_needs_measured_coverage_before_any_session(tmp_path, monkeypatch):
    run, pool, _ = make(tmp_path, mode="medium")
    log = []
    staged(run, monkeypatch, log)
    monkeypatch.setattr(run, "_collect_coverage", lambda timeout_s=600: ([], "no coverage build"))
    monkeypatch.setattr("fbv3.core.loop.symbols.linked_functions", lambda *a, **k: ([], "none"))
    assert "normal mode" in run.run()["stage_incomplete_reason"] and log == []


def test_the_frontier_lane_is_off_without_a_coverage_build(tmp_path, monkeypatch):
    """coverage_frontier is the breaker's only tool: without it a session is wasted."""
    run, pool, _ = make(tmp_path, breaker=True)
    run._deadline = time.monotonic() + 1  # the scheduler returns at once
    run._schedule()
    assert pool.calls == []
    (run.ws.path("out/coverage")).mkdir(parents=True, exist_ok=True)
    (run.ws.path("out/coverage") / "fuzz").write_bytes(b"\x7fELF")
    assert run._has_coverage()


def test_the_summary_separates_skipped_artifacts_from_crashes(tmp_path):
    """Slow and greedy inputs are reported, but never as bugs."""
    run, _, store = make(tmp_path)
    run._monitor = FakeMonitor()
    run._monitor.skipped = {"timeout": 3, "out-of-memory": 1}
    store.add_crash("fuzz", 1, "k", "sig1", crash_class="heap-buffer-overflow")
    report = run._finish()
    assert report["crashes"] == 1 and report["crash_signatures"] == ["sig1"]
    assert report["artifacts_skipped"] == {"timeout": 3, "out-of-memory": 1}


def test_no_hypothesis_is_left_mid_step_when_the_stage_ends(tmp_path):
    run, _, store = make(tmp_path)
    run._monitor = FakeMonitor()
    verifying = store.create_vh("fuzz", function_name="a")
    store.move_vh(verifying, "verifying")
    pocing = store.create_vh("fuzz", function_name="b")
    store.move_vh(pocing, "pending_poc")
    store.move_vh(pocing, "generating_poc")
    untouched = store.create_vh("fuzz", function_name="c")
    run._finish()
    assert store.get_vh(verifying)["status"] == "pending_verify"  # it never got a verdict
    assert store.get_vh(pocing)["status"] == "poc_failed"  # no attempt is coming
    assert store.get_vh(untouched)["status"] == "pending_verify"
    assert "the stage ended" in store.vh_events(verifying)[-1]["reason"]


def test_closing_leaves_a_finished_hypothesis_alone(tmp_path):
    run, _, store = make(tmp_path)
    run._monitor = FakeMonitor()
    done = store.create_vh("fuzz", function_name="a")
    store.move_vh(done, "pending_poc")
    store.move_vh(done, "generating_poc")
    store.move_vh(done, "poc_generated")
    assert run._close_open_vhs() == 0
    assert store.get_vh(done)["status"] == "poc_generated"


def test_a_crash_a_verifier_stumbled_on_is_reproduced_and_kept(tmp_path):
    """The verifier hand-wrote a crashing input; losing it would be absurd."""
    run, pool, store = make(tmp_path)
    run.ws.path("fuzz/global/corpus").mkdir(parents=True, exist_ok=True)
    run._monitor = FakeMonitor(crashing=["sig-abc.bin"])
    vh = store.create_vh("fuzz", function_name="ConvertMeshMultiMaterial")

    def verdict_with_crash(out_dir):
        d = out_dir / "crashing"
        d.mkdir(parents=True, exist_ok=True)
        (d / "sig-abc.bin").write_bytes(b"AC3Db")
        return {"verdict.json": {"score": 1.0, "evidence": "confirmed by sanitizer report",
                                 "verification_notes": "n", "poc_guidance": "g"}}

    pool.files["verifier"] = verdict_with_crash
    run._verify(vh)
    assert run._monitor.handled == [("verifier_agent", "sig-abc.bin")]
    assert store.get_vh(vh)["status"] == "pending_poc"  # no explicit claim ties this crash to the VH
    assert not list(run.ws.path("fuzz/global/corpus").iterdir())


@pytest.mark.parametrize("claim,reproduces,expected", [
    ("a" * 16, True, "poc_generated"), ("b" * 16, True, "pending_poc"),
    ("a" * 16, False, "pending_poc"), ("", True, "pending_poc")])
def test_verifier_poc_reuse_requires_its_explicit_claim_and_independent_replay(tmp_path, claim, reproduces, expected):
    run, pool, store = make(tmp_path)
    run._monitor = FakeMonitor(crashing=["saved.bin"] if reproduces else [], signature="a" * 16)
    vh = store.create_vh("fuzz", function_name="parse")
    def submitted(out_dir):
        directory = out_dir / "crashing"
        directory.mkdir()
        (directory / "saved.bin").write_bytes(b"reproduction input")
        return verdict(1.0, poc_signature=claim)
    pool.files["verifier"] = submitted
    run._verify(vh)
    row = store.get_vh(vh)
    assert row["status"] == expected
    assert run._monitor.handled == [("verifier_agent", "saved.bin")]
    if expected == "poc_generated":
        assert row["poc_status"] == "crashed" and row["crash_id"] == "c1"
        assert Path(row["poc_blob"]).read_bytes() == b"reproduction input"
        assert queued(run) == []
    else:
        assert len(queued(run)) == 1 and not row["poc_status"]


def test_harvesting_is_quiet_when_a_session_crashed_on_nothing(tmp_path):
    run, pool, store = make(tmp_path)
    run._monitor = FakeMonitor()
    vh = store.create_vh("fuzz", function_name="f")
    pool.files["verifier"] = verdict(0.9)
    run._verify(vh)
    assert run._monitor.handled == []


def test_the_projects_seed_corpus_fills_the_corpus(tmp_path):
    import zipfile

    run, _, store = make(tmp_path)
    run.ws.path("out/address").mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(run.ws.path("out/address") / "fuzz_seed_corpus.zip", "w") as zf:
        zf.writestr("a.bin", b"first")
        zf.writestr("sub/", b"")
        zf.writestr("b.bin", b"second")
    run._seed_corpus()
    files = sorted(p.read_bytes() for p in run.ws.path("fuzz/global/corpus").iterdir())
    assert files == [b"first", b"second"]  # the directory entry is not an input


def test_a_seed_corpus_symlinked_into_the_container_is_reported(tmp_path, caplog):
    """In a build's /out the sidecar is often a symlink to an absolute /out/... path."""
    run, _, store = make(tmp_path)
    run.harness.runtime_out.mkdir(parents=True, exist_ok=True)
    (run.harness.runtime_out / "fuzz_seed_corpus.zip").symlink_to("/out/seed_corpus.zip")
    with caplog.at_level("WARNING"):
        run._seed_corpus()
    assert list(run.ws.path("fuzz/global/corpus").iterdir()) == []
    assert "only resolves in the container" in caplog.text


def test_the_workspace_copy_wins_over_the_unresolvable_one(tmp_path):
    import zipfile

    run, _, store = make(tmp_path)
    run.harness.runtime_out.mkdir(parents=True, exist_ok=True)
    (run.harness.runtime_out / "fuzz_seed_corpus.zip").symlink_to("/out/seed_corpus.zip")
    run.ws.path("out/address").mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(run.ws.path("out/address") / "fuzz_seed_corpus.zip", "w") as zf:
        zf.writestr("a.bin", b"resolved")
    run._seed_corpus()
    assert [p.read_bytes() for p in run.ws.path("fuzz/global/corpus").iterdir()] == [b"resolved"]


def test_one_bad_coverage_sample_does_not_end_the_timeline(tmp_path, monkeypatch):
    run, _, store = make(tmp_path)
    calls = {"n": 0}

    def flaky():
        calls["n"] += 1
        if calls["n"] == 1:
            raise OSError("the container went away")
        store.add_coverage("fuzz", float(calls["n"]), edges=10)

    monkeypatch.setattr(run, "_sample_once", flaky)
    monkeypatch.setattr("fbv3.core.loop.SAMPLE_S", 0.01)
    import threading

    t = threading.Thread(target=run._sampler, daemon=True)
    t.start()
    for _ in range(200):
        if calls["n"] >= 3:
            break
        __import__("time").sleep(0.01)
    run._stop_threads.set()
    t.join(timeout=5)
    assert calls["n"] >= 3  # it kept sampling after the failure
    assert store.coverage("fuzz")


def test_a_failing_coverage_export_does_not_kill_the_refresh(tmp_path, monkeypatch):
    """This thread is phase 2 of the queue: if it dies the run stops growing work."""
    run, _, store = make(tmp_path)
    monkeypatch.setattr(run, "_has_coverage", lambda: True)
    constants.COVERAGE_INTERVAL_S = 0  # exercise retries without real-time delays
    rounds = {"n": 0}

    def flaky(timeout_s=600):
        rounds["n"] += 1
        if rounds["n"] == 1:
            raise RuntimeError("llvm-cov is missing")
        if rounds["n"] == 2:
            return [], "no coverage build"
        run._stop_threads.set()
        return [FunctionRow("deflate", "/src/a.c", 1, 9, 5)], ""

    monkeypatch.setattr(run, "_collect_coverage", flaky)
    run._coverage_refresh()
    assert rounds["n"] == 3  # it survived the raise and the error
    assert "deflate" in run._queued_fns


def test_slow_llvm_replay_cannot_freeze_visible_engine_or_analysis_progress(tmp_path, monkeypatch):
    from fbv3.report import progress
    run, _, store = make(tmp_path)
    run._fn_rows = [FunctionRow("deflate", "/src/zlib/deflate.c", 10, 90, 3)]
    log = run.ws.path("fuzz/global/fuzzer.log")
    log.parent.mkdir(parents=True, exist_ok=True)
    log.write_text("x" * 100000 + "\n#200 NEW cov: 42 ft: 51 corp: 2/7b exec/s: 19 rss: 40Mb\n")
    corpus = log.parent / "corpus"
    corpus.mkdir(exist_ok=True)
    (corpus / "one").write_bytes(b"one")
    (corpus / "metadata").mkdir()
    try:
        (corpus / "alias").symlink_to(corpus / "one")
    except (OSError, NotImplementedError):
        pass  # Some Windows installations cannot create symbolic links.
    monkeypatch.setattr(run, "_collect_coverage", lambda *a, **k: pytest.fail("status sampling started an LLVM export"))
    run._fill_queue([FN])
    assert progress.snapshot(store.run_dir)["targets"][0]["planned"] == 1
    # A separate process may own the expensive export for minutes.
    with run._coverage_lock:
        run._sample_once()
        run._finder(FN)
    visible = progress.snapshot(store.run_dir)["targets"][0]
    assert visible["analysed"] == visible["planned"] == 1
    assert visible["functions_covered"] == 1
    assert visible["corpus"] == 1 and visible["edges"] == 42 and visible["exec_s"] == 19


def test_a_session_that_cannot_finish_is_not_started(tmp_path):
    """Two live runs lost a breaker at 394s and an fp-seed at 161s this way."""
    run, pool, store = make(tmp_path)
    roles = run.task.agents.roles
    run._deadline = time.monotonic() + 300  # less than a third of most budgets
    assert not run._enough_time("breaker")  # 1800s budget -> needs 600s
    assert not run._enough_time("verifier")
    run._breaker()
    vh = store.create_vh("fuzz", function_name="f")
    run._verify(vh)
    run._fp_seed(vh)
    assert pool.calls == []
    assert store.get_vh(vh)["status"] == "pending_verify"  # left honestly pending
    run._deadline = time.monotonic() + 3600
    assert all(run._enough_time(r) for r in ("breaker", "verifier", "finder", "poc", "fp_seed"))
    assert roles["breaker"].timeout_s / 3 < 3600


def test_the_bar_is_a_third_of_the_role_budget_with_a_floor(tmp_path):
    run, _, _ = make(tmp_path)
    run.task.agents.roles["finder"].timeout_s = 90  # a third would be 30s; the floor is 150s
    run._deadline = time.monotonic() + 140
    assert not run._enough_time("finder")
    run._deadline = time.monotonic() + 200
    assert run._enough_time("finder")
    run.task.agents.roles["finder"].timeout_s = 1800  # a big budget sets its own bar
    assert not run._enough_time("finder")
    run._deadline = time.monotonic() + 700
    assert run._enough_time("finder")


def test_the_summary_says_where_the_function_index_came_from(tmp_path, monkeypatch):
    """A run with no index at all must not look like a normal one."""
    run, _, store = make(tmp_path)
    run._monitor = FakeMonitor()
    monkeypatch.setattr(run, "_prepare", lambda: None)
    monkeypatch.setattr(run, "_collect_coverage", lambda timeout_s=600: ([], "llvm-profdata: not found"))
    monkeypatch.setattr("fbv3.core.loop.symbols.linked_functions",
                        lambda ws, **kw: ([], "no debug info"))
    monkeypatch.setattr(run, "_start_global_fuzzer", lambda: None)
    monkeypatch.setattr(run, "_wait_for_fuzzing", lambda: True)
    monkeypatch.setattr(run, "_sampler", lambda: None)
    monkeypatch.setattr(run, "_seed_agent", lambda: None)
    monkeypatch.setattr(run, "_mapper", lambda: [])
    monkeypatch.setattr(run, "_schedule", lambda: None)
    out = run.run()
    assert out["function_index"] == {"source": "none", "functions": 0, "error": "no debug info"}
    assert "required coverage index" in out["stage_incomplete_reason"]


@pytest.mark.parametrize("extended", [0, 100])
def test_the_last_coverage_keeps_its_time_when_the_deadline_moves(tmp_path, monkeypatch, extended):
    run, _, _ = make(tmp_path)
    (run.ws.path("out/coverage") / "fuzz").write_bytes(b"coverage")
    end = run._hard_deadline = run._deadline = time.monotonic() + 300
    left = []

    def index():
        run.index_source = "coverage"
        return {}

    def finish():
        left.append(run._deadline)
        return {}
    monkeypatch.setattr(run, "_prepare", lambda: None)
    monkeypatch.setattr(run, "_build_function_index", index)
    monkeypatch.setattr(run, "_coverage_plan", lambda: [])
    monkeypatch.setattr(run, "_start_global_fuzzer", lambda: None)
    monkeypatch.setattr(run, "_wait_for_fuzzing", lambda: True)
    monkeypatch.setattr(run, "_sampler", lambda: None)

    def schedule():
        assert end - run._deadline == pytest.approx(20, abs=1)
        if extended:
            assert run.extend_deadline(end + extended)
    monkeypatch.setattr(run, "_schedule", schedule)
    monkeypatch.setattr(run, "_finish", finish)
    run.run()
    assert left == [pytest.approx(end + extended, abs=0.1)]


def test_directed_hunt_does_not_spend_sessions_on_a_symbols_only_index(tmp_path, monkeypatch):
    run, pool, _ = make(tmp_path)
    def index():
        run.index_source, run.index_error = "symbols", "llvm-cov export was OOM-killed"
        return {"functions_covered": 0}
    monkeypatch.setattr(run, "_prepare", lambda: None)
    monkeypatch.setattr(run, "_build_function_index", index)
    monkeypatch.setattr(run, "_start_global_fuzzer", lambda: pytest.fail("a required coverage failure reached fuzzing"))
    monkeypatch.setattr(run, "_finish", lambda: {"coverage_final_error": "export failed"})
    result = run.run()
    assert "OOM-killed" in result["stage_incomplete_reason"] and not pool.calls


def test_coverage_cannot_consume_the_remaining_stage_seconds(tmp_path, monkeypatch):
    run, _, store = make(tmp_path)
    run._deadline = time.monotonic() + 60
    (run.ws.path("out/coverage") / "fuzz").write_bytes(b"coverage")
    calls = []
    monkeypatch.setattr("fbv3.core.loop.coverage.collect_functions",
        lambda ws, **kw: (calls.append(kw["timeout_s"]) or [FunctionRow("f", "/src/f.c", 1, 2, 1)], ""))
    run._build_function_index()
    assert 1 <= calls[0] <= 15
    run._deadline = time.monotonic() - 1
    assert run._collect_coverage() == ([], "stage deadline exhausted")
    assert len(calls) == 1


def test_slow_initial_export_reserves_time_for_measured_final_coverage(tmp_path, monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(time, "monotonic", lambda: now[0])
    run, _, _ = make(tmp_path, mode="normal", duration_seconds=900)
    run._deadline = now[0] + 900
    (run.ws.path("out/coverage") / "fuzz").write_bytes(b"coverage")
    remaining = []

    def collect(timeout_s=600):
        remaining.append(min(timeout_s, run._left()))
        assert remaining[-1] >= 50, "the final report needs the measured export time"
        now[0] += 50
        return [FunctionRow("f", "/src/f.c", 1, 2, 1)], ""

    monkeypatch.setattr(run, "_prepare", lambda: None)
    monkeypatch.setattr(run, "_write_corpus", lambda: "")
    monkeypatch.setattr(run, "_collect_coverage", collect)
    monkeypatch.setattr(run, "_detect_engine", lambda: None)
    monkeypatch.setattr(run, "_start_global_fuzzer", lambda: None)
    monkeypatch.setattr(run, "_wait_for_fuzzing", lambda: True)
    monkeypatch.setattr(run, "_sampler", lambda: None)
    monkeypatch.setattr(run.ws, "stop", lambda: None)
    monkeypatch.setattr(run._fuzzer_failed, "wait", lambda seconds: now.__setitem__(0, now[0] + seconds))
    result = run.run()
    assert len(remaining) == 2 and result["coverage_final"]["functions_covered"] == 1
    assert result["coverage_final_error"] == "" and now[0] <= 1900


def test_crash_retention_leaves_time_to_export_the_grown_corpus(tmp_path, monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(time, "monotonic", lambda: now[0])
    run, _, _ = make(tmp_path, duration_seconds=400)
    run._deadline = now[0] + 400
    (run.ws.path("out/coverage") / "fuzz").write_bytes(b"coverage")
    measurements = []

    def collect(timeout_s=600):
        cost = 2 if not measurements else 5
        measurements.append(min(timeout_s, run._left()))
        assert measurements[-1] >= cost, "crash retention consumed the final export allowance"
        now[0] += cost
        return [FunctionRow("f", "/src/f.c", 1, 2, 1)], ""

    monitor = FakeMonitor()
    monkeypatch.setattr(monitor, "stop", lambda **kwargs: now.__setitem__(0, now[0] + 8))
    run._monitor = monitor
    monkeypatch.setattr(run, "_prepare", lambda: None)
    monkeypatch.setattr(run, "_collect_coverage", collect)
    monkeypatch.setattr(run, "_detect_engine", lambda: None)
    monkeypatch.setattr(run, "_coverage_plan", lambda: [])
    monkeypatch.setattr(run, "_fill_queue", lambda rows: None)
    monkeypatch.setattr(run, "_start_global_fuzzer", lambda: None)
    monkeypatch.setattr(run, "_wait_for_fuzzing", lambda: True)
    monkeypatch.setattr(run, "_sampler", lambda: None)
    monkeypatch.setattr(run, "_schedule", lambda: now.__setitem__(0, run._deadline))
    monkeypatch.setattr(run.ws, "stop", lambda: None)
    result = run.run()
    assert len(measurements) == 2 and result["coverage_final"]["functions_covered"] == 1
    assert result["coverage_final_error"] == "" and now[0] <= 1400


def test_the_summary_counts_functions_a_finder_reached_not_queued(tmp_path):
    """A 900s stage can queue forty functions and reach two; saying 40 is a lie."""
    run, pool, store = make(tmp_path)
    run._monitor = FakeMonitor()
    run._fn_rows = [FunctionRow(f"f{i}", "/src/a.c", i, i + 4, 9 - i) for i in range(5)]
    run._queue_covered()
    assert len(run._queued_fns) == 5
    pool.files["finder"] = {"vhs.jsonl": []}
    run._finder({"name": "f0", "file": "/src/a.c", "start_line": 0, "end_line": 4})
    corpus = run.ws.path("fuzz/global/corpus")
    corpus.mkdir(parents=True, exist_ok=True)
    (corpus / "project-input").write_bytes(b"valid input")
    (corpus / "fuzzer-input").write_bytes(b"another input")
    (corpus / "metadata").mkdir()
    report = run._finish()
    assert report["functions_analysed"] == 1
    assert report["functions_queued"] == 5
    assert report["corpus_inputs"] == 2 and report["seeds"] == 0


def test_a_skipped_finder_is_not_counted_as_analysed(tmp_path):
    run, pool, store = make(tmp_path)
    run._monitor = FakeMonitor()
    pool.status["finder"] = "skipped"
    run._finder({"name": "f0", "file": "/src/a.c", "start_line": 0, "end_line": 4})
    assert run._finish()["functions_analysed"] == 0


@pytest.mark.parametrize("status", ["content_filtered", "timeout", "max_turns", "error"])
def test_incomplete_finders_are_not_reported_as_no_bug(tmp_path, caplog, status):
    run, pool, store = make(tmp_path)
    run._monitor = FakeMonitor()
    pool.status["finder"] = status
    pool.files["finder"] = {"vhs.jsonl": []}
    with caplog.at_level(logging.INFO, logger="fbv3.core.loop"):
        run._finder(dict(FN))
    assert run._finish()["functions_analysed"] == 0
    assert f"incomplete ({status})" in caplog.text and "-> no bug" not in caplog.text
    events = [json.loads(line) for line in store.events.read_text().splitlines()]
    assert any(e["event"] == "finder_incomplete" and e["status"] == status for e in events)


def test_normal_exit_with_a_partial_assessment_is_not_reported_as_no_bug(tmp_path, caplog):
    run, pool, store = make(tmp_path)
    run._monitor = FakeMonitor()
    pool.assessments = False
    pool.final_text = "ASSESSMENT COMPLETE (partial; further callers remain unexamined)."
    with caplog.at_level(logging.INFO, logger="fbv3.core.loop"):
        run._finder(dict(FN))
    assert run._finish()["functions_analysed"] == 0
    assert "incomplete (missing_assessment)" in caplog.text and "-> no bug" not in caplog.text


def test_partial_finder_hypotheses_still_receive_verification(tmp_path):
    run, pool, store = make(tmp_path)
    pool.status["finder"] = "max_turns"
    pool.files["finder"] = {"vhs.jsonl": [VH_ROW]}
    run._finder(dict(FN))
    assert FN["name"] not in run._analysed_fns
    assert store.vhs()[0]["status"] == "pending_verify"


def test_each_role_tells_the_pool_how_much_time_it_needs(tmp_path):
    run, pool, store = make(tmp_path, duration_seconds=7200)
    run._monitor = FakeMonitor()
    pool.files["finder"] = {"vhs.jsonl": []}
    run._finder({"name": "f", "file": "/src/a.c", "start_line": 1, "end_line": 9})
    role, bar = pool.min_runtimes[-1]
    assert role == "finder" and bar == max(150.0, run.task.agents.roles["finder"].timeout_s / 3)


def test_the_breaker_waits_until_the_bug_lane_is_idle(tmp_path, monkeypatch):
    """It exists to open ground for the finders; taking the only slot while they
    queue is what left one run with 200 functions queued and zero analysed."""
    run, pool, store = make(tmp_path, breaker=True)
    run.ws.path("out/coverage").mkdir(parents=True, exist_ok=True)
    (run.ws.path("out/coverage") / "fuzz").write_bytes(b"\x7fELF")  # a coverage build exists
    order = []
    monkeypatch.setattr(run, "_breaker", lambda: order.append("breaker"))
    monkeypatch.setattr(run, "_coverage_refresh", lambda: None)

    def finder(fn):
        order.append("finder:" + fn["name"])
        if len(order) >= 2:
            run.stop_flag.set()  # end the stage once both have run

    monkeypatch.setattr(run, "_finder", finder)
    run._enqueue(1, run._finder, {"name": "a"})
    run._enqueue(1, run._finder, {"name": "b"})
    run._deadline = time.monotonic() + 3600
    run._schedule()
    # every queued finder ran, and the breaker never took the slot from them
    assert sorted(order) == ["finder:a", "finder:b"]


def test_stalled_coverage_gets_a_bounded_turn_without_delaying_a_known_hypothesis(tmp_path, monkeypatch):
    run, pool, store = make(tmp_path, breaker=True, breaker_finder_interval=2, breaker_slice_s=60)
    monkeypatch.setattr(DirectedRun, "_session_capacity", staticmethod(lambda slots, breaker: 1))  # one session at a time
    run.ws.path("out/coverage").mkdir(parents=True, exist_ok=True)
    (run.ws.path("out/coverage") / "fuzz").write_bytes(b"\x7fELF")
    run._analysed_fns.update(("already-a", "already-b"))
    run._last_coverage_gain = time.monotonic() - 600
    run._deadline = time.monotonic() + 1800
    order = []
    monkeypatch.setattr(run, "_coverage_refresh", lambda: None)
    def verify(identifier):
        order.append("verify")
        run._enqueue(0, run._poc, identifier, 0)
    def poc(identifier, attempt):
        order.append("poc")
    def breaker(seconds):
        order.append(("coverage", seconds))
    def finder(function):
        order.append("finder")
        run.stop_flag.set()
    monkeypatch.setattr(run, "_verify", verify)
    monkeypatch.setattr(run, "_poc", poc)
    monkeypatch.setattr(run, "_breaker", breaker)
    monkeypatch.setattr(run, "_finder", finder)
    run._enqueue(0, run._verify, "known-hypothesis")
    run._enqueue(2, run._finder, {"name": "waiting"})
    run._schedule()
    assert order == ["verify", "poc", ("coverage", 60), "finder"]


def test_periodic_exploration_needs_a_plateau_and_time_for_followup(tmp_path):
    run, pool, _ = make(tmp_path, breaker_finder_interval=2, breaker_slice_s=60)
    run._analysed_fns.update(("a", "b"))
    run._deadline = time.monotonic() + 1800
    assert not run._periodic_frontier_ready()
    run._last_coverage_gain = time.monotonic() - 600
    assert run._periodic_frontier_ready()
    run._session("breaker", system="coverage", task="inspect one frontier", time_limit=60)
    assert pool.time_limits[-1] == ("breaker", 60)
    assert pool.min_runtimes[-1][1] <= 60
    run._deadline = time.monotonic() + 65
    assert not run._periodic_frontier_ready()


def test_context_bootstrap_keeps_verification_priority(tmp_path):
    run, _, _ = make(tmp_path, breaker_finder_interval=0, breaker_slice_s=60)
    run._context_guidance = object()
    run._deadline = time.monotonic() + 1800
    assert not run._periodic_frontier_ready()
    run._analysed_fns.add("parse")
    assert run._periodic_frontier_ready()
    run._enqueue(0, run._verify, "pending-vh")
    assert not run._periodic_frontier_ready()
    run._bugq.get_nowait()
    run._context_bootstrapped = True
    assert not run._periodic_frontier_ready()


def test_context_bootstrap_uses_completed_analysis_and_reserves_replay(tmp_path):
    from types import SimpleNamespace
    run, pool, _ = make(tmp_path, breaker_finder_interval=0, breaker_slice_s=120)
    run._context_guidance = SimpleNamespace(store=SimpleNamespace(identity="test-context"))
    run._stage_seconds = 300
    run._analysed_fns.add("parse")
    run._deadline = time.monotonic() + 130
    allowance = run._frontier_allowance()
    assert 95 < allowance <= 100
    assert run._periodic_frontier_ready()
    assert run._dispatch_bar() == 70
    run._session("breaker", system="coverage", task="inspect one blocker", time_limit=allowance)
    assert pool.time_limits[-1] == ("breaker", allowance)
    run._deadline = time.monotonic() + 65
    assert not run._periodic_frontier_ready()


def test_short_context_pass_runs_after_one_analysis(tmp_path, monkeypatch):
    run, _, _ = make(tmp_path, breaker=True, breaker_finder_interval=0, breaker_slice_s=120)
    (run.ws.path("out/coverage") / "fuzz").write_bytes(b"\x7fELF")
    run._context_guidance = object()
    run._stage_seconds = 300
    run._analysed_fns.add("finished")
    run._deadline = time.monotonic() + 90
    order = []
    monkeypatch.setattr(run, "_coverage_refresh", lambda: None)
    def breaker(seconds):
        order.append(("context", seconds))
        run.stop_flag.set()
    monkeypatch.setattr(run, "_breaker", breaker)
    run._enqueue(2, run._finder, {"name": "waiting"})
    run._schedule()
    assert len(order) == 1 and order[0][0] == "context" and 55 < order[0][1] <= 60


def test_context_pass_records_zero_result_and_requests_reusable_output(tmp_path):
    from types import SimpleNamespace
    run, pool, store = make(tmp_path)
    run._context_guidance = SimpleNamespace(store=SimpleNamespace(
        identity="test-context", summary=lambda: {"contexts": 0, "mutators": 0},
        exploration_frontier=lambda limit:{"attempts":[{"attempt_id":"retained-attempt"}]}))
    run._breaker(time_limit=60)
    assert "submit_mutator" in pool.prompts[-1][2] and "missing evidence" in pool.prompts[-1][2]
    assert "retained-attempt" in pool.prompts[-1][2] and "Recheck the live corpus" in pool.prompts[-1][2]
    event = next(json.loads(line) for line in store.events.read_text().splitlines()
                 if json.loads(line)["event"] == "context_generation")
    assert event["contexts_added"] == event["mutators_added"] == 0
    assert event["status"] == "completed"


def test_context_pass_prioritizes_a_saved_code_repair_once(tmp_path):
    from types import SimpleNamespace
    run, pool, store = make(tmp_path)
    candidate = {"mutator_id":"broken-mutator", "context_id":"measured-context", "failures":3,
                 "recent_errors":[{"error":"TypeError: bytes do not support assignment"}]}
    run._context_guidance = SimpleNamespace(store=SimpleNamespace(
        identity="test-context", summary=lambda:{"contexts":1,"mutators":1},
        exploration_frontier=lambda limit:{"attempts":[]},
        repair_candidates=lambda excluded,limit:[] if candidate["mutator_id"] in excluded else [candidate]))
    run._breaker(time_limit=60)
    task = pool.prompts[-1][2]
    assert "broken-mutator" in task and "corrected replacement for the same context" in task
    assert run._context_repair_pending() is None
    event = next(json.loads(line) for line in store.events.read_text().splitlines()
                 if json.loads(line)["event"] == "context_generation")
    assert event["repair_mutator_id"] == "broken-mutator" and event["mutators_added"] == 0
    run._breaker(time_limit=60)
    assert "broken-mutator" not in pool.prompts[-1][2]


@pytest.mark.parametrize("continued", [False, True])
@pytest.mark.parametrize("immediate", [False, True])
def test_failed_context_repair_resumes_paused_frontier_after_verification(tmp_path, monkeypatch, continued, immediate):
    from types import SimpleNamespace
    if immediate:
        from concurrent.futures import Future
        class ImmediateExecutor:
            def __init__(self, **kwargs):
                pass
            def submit(self, fn, *args):
                result = Future()
                try:
                    result.set_result(fn(*args))
                except BaseException as exc:
                    result.set_exception(exc)
                return result
            def shutdown(self, **kwargs):
                pass
        monkeypatch.setattr("fbv3.core.loop.ThreadPoolExecutor", ImmediateExecutor)
    run, _, _ = make(tmp_path, breaker=True, breaker_finder_interval=12, breaker_slice_s=60)
    monkeypatch.setattr(DirectedRun, "_session_capacity", staticmethod(lambda slots, breaker: 1))  # one session at a time
    (run.ws.path("out/coverage") / "fuzz").write_bytes(b"\x7fELF")
    candidate = {"mutator_id":"broken", "context_id":"context", "failures":3}
    run._context_guidance = SimpleNamespace(store=SimpleNamespace(
        repair_candidates=lambda excluded,limit:[] if "broken" in excluded else [candidate]))
    run._context_bootstrapped = True
    (run._previously_analysed_fns if continued else run._analysed_fns).add("finished")
    run._breaker_no_progress = constants.BREAKER_STAGNANT_ROUNDS
    run._deadline = time.monotonic() + 600
    run._exploration_started = True
    assert run._exploration_progress()["context_repair_pending"] == "broken"
    assert run._exploration_progress()["coverage_agent"] == "ready"
    order = []
    monkeypatch.setattr(run,"_coverage_refresh",lambda:None)
    def verify(identifier):
        order.append("verify")
        run._enqueue(0,run._poc,identifier,0)
    def poc(identifier,attempt): order.append("poc")
    def repair(seconds):
        order.append(("repair",seconds))
        run._context_repairs.add("broken")
        run._context_repair_cache = (float("-inf"),None)
    def finder(function):
        order.append("finder")
        run.stop_flag.set()
    monkeypatch.setattr(run,"_verify",verify)
    monkeypatch.setattr(run,"_poc",poc)
    monkeypatch.setattr(run,"_breaker",repair)
    monkeypatch.setattr(run,"_finder",finder)
    run._enqueue(0,run._verify,"known-hypothesis")
    run._enqueue(2,run._finder,{"name":"waiting"})
    run._schedule()
    assert order == ["verify","poc",("repair",60),"finder"]


def test_short_continuation_can_bootstrap_from_verified_prior_analysis(tmp_path, monkeypatch):
    run, _, _ = make(tmp_path, breaker=True, breaker_finder_interval=0, breaker_slice_s=120)
    (run.ws.path("out/coverage") / "fuzz").write_bytes(b"\x7fELF")
    run._context_guidance = object()
    run._stage_seconds = 300
    run._deadline = time.monotonic() + 90
    run._previously_analysed_fns.add("previously-completed")
    assert not run._analysed_fns
    assert run._periodic_frontier_ready()
    assert run._dispatch_bar() == 70
    order = []
    monkeypatch.setattr(run, "_coverage_refresh", lambda: None)
    def breaker(seconds):
        order.append(seconds)
        run.stop_flag.set()
    monkeypatch.setattr(run, "_breaker", breaker)
    run._enqueue(2, run._finder, {"name":"waiting"})
    run._schedule()
    assert len(order) == 1 and 55 < order[0] <= 60


def test_periodic_exploration_releases_agent_before_background_measurement(tmp_path, monkeypatch):
    from dataclasses import replace
    from fbv3.report import progress
    run, pool, store = make(tmp_path, breaker=True)
    run._exploration_started = True
    row = FunctionRow("parse", "/src/parser.c", 1, 90, 10, branches_total=8, branches_covered=3)
    run._accept_coverage([row])
    started_before_seeds = time.monotonic()
    monkeypatch.setattr(run, "_collect_coverage", lambda *a, **k: pytest.fail("periodic exploration blocked the agent slot"))
    run._breaker(60)
    assert not run._frontier_ready()
    run._save_progress()
    assert "measuring the coverage exploration result" in progress.render(progress.snapshot(store.run_dir))
    run._resolve_coverage_push([row], started_before_seeds)
    assert not run._frontier_ready() and run._breaker_no_progress == 0
    improved = [replace(row, branches_covered=4)]
    run._accept_coverage(improved)
    run._resolve_coverage_push(improved, time.monotonic(), 1)
    assert run._frontier_ready() and run._breaker_no_progress == 0
    run._breaker(60)
    run._resolve_coverage_push(improved, time.monotonic())
    assert run._breaker_no_progress == 1
    events = [json.loads(line) for line in store.events.read_text().splitlines()]
    assert [(event["gained"], event["new_functions"]) for event in events
            if event["event"] == "coverage_push"] == [(True, 1), (False, 0)]


def test_single_agent_priority_finishes_verification_and_poc_before_new_finders(tmp_path, monkeypatch):
    run, _, _ = make(tmp_path, breaker=False)
    monkeypatch.setattr(DirectedRun, "_session_capacity", staticmethod(lambda slots, breaker: 1))  # one session at a time
    order = []
    monkeypatch.setattr(run, "_coverage_refresh", lambda: None)
    def verify(identifier):
        order.append("verify")
        time.sleep(0.03)
        run._enqueue(0, run._poc, identifier, 0)
    def poc(identifier, attempt):
        order.append("poc")
    def finder(function):
        order.append("finder")
        run.stop_flag.set()
    monkeypatch.setattr(run, "_verify", verify)
    monkeypatch.setattr(run, "_poc", poc)
    monkeypatch.setattr(run, "_finder", finder)
    run._enqueue(0, run._verify, "pending")
    run._enqueue(1, run._finder, {"name": "new"})
    run._schedule()
    assert order == ["verify", "poc", "finder"]


def test_the_breaker_runs_when_nothing_else_needs_the_slot(tmp_path, monkeypatch):
    run, pool, store = make(tmp_path, breaker=True)
    run.ws.path("out/coverage").mkdir(parents=True, exist_ok=True)
    (run.ws.path("out/coverage") / "fuzz").write_bytes(b"\x7fELF")
    ran = []

    def breaker():
        ran.append("breaker")
        run.stop_flag.set()

    monkeypatch.setattr(run, "_breaker", breaker)
    monkeypatch.setattr(run, "_coverage_refresh", lambda: None)
    run._deadline = time.monotonic() + 3600  # the breaker needs a third of its budget
    run._schedule()
    assert ran == ["breaker"]


def _drain_harness(run, monkeypatch):
    """The pieces _schedule hands the drain, without running the main loop."""
    import threading
    from concurrent.futures import ThreadPoolExecutor

    sem = {r: threading.Semaphore(1) for r in ("finder", "verifier", "poc", "fp_seed")}
    role_of = {run._finder: "finder", run._verify: "verifier", run._poc: "poc",
               run._fp_seed: "fp_seed"}
    return ThreadPoolExecutor(max_workers=4), sem, role_of, set()


def test_the_duration_is_a_ceiling_not_an_opening_bid(tmp_path, monkeypatch):
    """A 30 min stage extended itself twice, by 330s and 430s, to finish work it
    had started. The number the user gave is the number: what does not fit is
    reported, not financed by overrunning it."""
    run, pool_, store = make(tmp_path)
    run._monitor = FakeMonitor()
    verified = []
    monkeypatch.setattr(run, "_verify", lambda vh_id: verified.append(vh_id))
    run._enqueue(0, run._verify, store.create_vh("fuzz", function_name="late", finder_score=0.75))
    deadline = run._deadline = time.monotonic() + 200  # past the 400s verifier bar
    pool, sem, role_of, inflight = _drain_harness(run, monkeypatch)
    run._drain(pool, sem, role_of, inflight)
    assert verified == []
    assert run._deadline == deadline


def test_what_does_not_fit_is_reported_not_dropped(tmp_path, monkeypatch, caplog):
    run, pool_, store = make(tmp_path)
    run._monitor = FakeMonitor()
    seen = []
    monkeypatch.setattr(run, "_verify", lambda vh_id: seen.append(vh_id))
    run._enqueue(0, run._verify, store.create_vh("fuzz", function_name="a"))
    run._deadline = time.monotonic() + 200  # under the verifier's 400s bar
    pool, sem, role_of, inflight = _drain_harness(run, monkeypatch)
    with caplog.at_level("INFO"):
        run._drain(pool, sem, role_of, inflight)
    assert seen == []
    assert "left unfinished, out of time" in caplog.text


def test_the_drain_starts_no_new_finders(tmp_path, monkeypatch):
    run, pool_, store = make(tmp_path)
    run._monitor = FakeMonitor()
    ran = []
    monkeypatch.setattr(run, "_finder", lambda fn: ran.append(fn["name"]))
    for i in range(4):
        run._enqueue(1, run._finder, {"name": f"f{i}"})
    run._deadline = time.monotonic() + 3600
    pool, sem, role_of, inflight = _drain_harness(run, monkeypatch)
    run._drain(pool, sem, role_of, inflight)
    assert ran == []  # closing time is for finishing, not for new analysis


def test_a_task_enqueued_during_the_drain_is_still_taken(tmp_path, monkeypatch):
    run, pool_, store = make(tmp_path)
    run._monitor = FakeMonitor()
    order = []
    vh = store.create_vh("fuzz", function_name="a")

    def verify(vh_id):
        order.append("verify")
        if len(order) == 1:  # the verifier hands over a PoC, as the real one does
            run._enqueue(0, run._poc, vh_id, 0)

    monkeypatch.setattr(run, "_verify", verify)
    monkeypatch.setattr(run, "_poc", lambda vh_id, attempt: order.append("poc"))
    run._enqueue(0, run._verify, vh)
    run._deadline = time.monotonic() + 3600
    pool, sem, role_of, inflight = _drain_harness(run, monkeypatch)
    run._drain(pool, sem, role_of, inflight)
    assert order == ["verify", "poc"]


def _stub_stage(run, monkeypatch, *, afl=False):
    """Everything run() does except the seed/mapper ordering under test."""
    monkeypatch.setattr(run, "_prepare", lambda: None)
    monkeypatch.setattr(run, "_build_function_index", lambda: {})
    monkeypatch.setattr(run, "_detect_engine", lambda: afl)
    monkeypatch.setattr(run, "_start_global_fuzzer", lambda: None)
    monkeypatch.setattr(run, "_wait_for_fuzzing", lambda: True)
    monkeypatch.setattr(run, "_sampler", lambda: None)
    monkeypatch.setattr(run, "_fill_queue", lambda rows: None)
    monkeypatch.setattr(run, "_schedule", lambda: None)
    monkeypatch.setattr(run, "_finish", lambda: {})


@pytest.mark.parametrize("afl", [False, True])
def test_the_seed_agent_and_the_mapper_run_together(tmp_path, monkeypatch, afl):
    """ImageMagick's directed stage analysed one function: 900s of seed agent
    and 390s of mapper ran one after the other before the first finder could
    start. Neither needs the other's output."""
    run, _pool, _store = make(tmp_path)
    _stub_stage(run, monkeypatch, afl=afl)
    log: list[str] = []
    started, done = threading.Event(), threading.Event()

    def seed():
        assert log and log[0] == "fuzzer-start", "the engine was idle while the seed agent worked"
        log.append("seed-start")
        started.set()
        assert done.wait(2.0), "the mapper never ran while the seed agent was working"
        log.append("seed-end")

    def mapper():
        assert started.wait(2.0), "the seed agent did not run alongside the mapper"
        log.append("mapper")
        done.set()
        return []

    monkeypatch.setattr(run, "_seed_agent", seed)
    monkeypatch.setattr(run, "_start_global_fuzzer", lambda: log.append("fuzzer-start"))
    monkeypatch.setattr(run, "_mapper", mapper)
    run.run()
    assert log == ["fuzzer-start", "seed-start", "mapper", "seed-end"]


def test_the_stage_waits_for_the_seed_agent_before_tearing_down(tmp_path, monkeypatch):
    """The seed agent writes into the live corpus through the workspace _finish
    stops, so its thread has to be joined first."""
    run, _pool, _store = make(tmp_path)
    _stub_stage(run, monkeypatch)
    order: list[str] = []
    monkeypatch.setattr(run, "_mapper", lambda: [])
    monkeypatch.setattr(run, "_finish", lambda: order.append("finish") or {})

    def seed():
        time.sleep(0.2)
        order.append("seed")

    monkeypatch.setattr(run, "_seed_agent", seed)
    run.run()
    assert order == ["seed", "finish"]


def test_a_failing_seed_agent_does_not_take_the_stage_down(tmp_path, monkeypatch, caplog):
    run, _pool, _store = make(tmp_path)
    _stub_stage(run, monkeypatch)
    monkeypatch.setattr(run, "_seed_agent", lambda: (_ for _ in ()).throw(RuntimeError("no backend")))
    monkeypatch.setattr(run, "_mapper", lambda: [])
    with caplog.at_level(logging.WARNING):
        run.run()
    assert "the seed agent failed: no backend" in caplog.text


def test_the_stage_length_bounds_each_session_in_it(tmp_path):
    """The timeout of an agent is written for a full-length stage. In a short one the
    mapper alone could spend everything, and no finder would start at all."""
    long_ = make(tmp_path / "a", duration_seconds=7200)[0]
    assert long_._session_seconds("mapper") == 1800  # the configured timeout still stands
    assert long_._bar("finder") == 600

    short = make(tmp_path / "b", duration_seconds=600)[0]
    assert short._session_seconds("mapper") == 240  # 0.4 of the stage
    assert short._bar("mapper") == 150  # so a finder can follow it
    assert short._bar("verifier") == 150  # and a verifier can follow that

    very_short = make(tmp_path / "c", duration_seconds=145)[0]
    assert very_short._session_seconds("mapper") == 58
    assert very_short._bar("mapper") == pytest.approx(145 / 3)
    assert very_short._enough_time("finder")


@pytest.mark.parametrize("already_analysed", [False, True])
def test_short_directed_window_keeps_real_fuzzers_working_when_no_analysis_fits(tmp_path, monkeypatch, already_analysed):
    run, pool, _ = make(tmp_path, duration_seconds=30)
    _stub_stage(run, monkeypatch)
    monkeypatch.setattr(run, "_seed_agent", lambda: None)
    monkeypatch.setattr(run, "_mapper", lambda: [])
    run._global_fuzzer = object()
    if already_analysed:
        run._analysed_fns.add("completed_function")
    left = [30.0]
    waits = []
    monkeypatch.setattr(run, "_left", lambda: left[0])

    def wait(seconds):
        waits.append(seconds)
        left[0] -= seconds

    monkeypatch.setattr(run.stop_flag, "wait", wait)
    run.run()
    assert left[0] == 0 and sum(waits) == 30
    assert pool.calls == []


def test_no_session_may_take_more_than_its_share_of_the_stage(tmp_path):
    """The seed agent ran 900s of a 1800s stage. Nothing gets 40%+ of a stage."""
    run = make(tmp_path, duration_seconds=1800)[0]
    for role in ("seed", "mapper", "finder", "verifier", "poc"):
        assert run._session_seconds(role) <= 1800 * 0.4


def test_short_single_agent_stage_uses_executed_functions_and_saved_seeds(tmp_path, monkeypatch):
    run, pool, store = make(tmp_path, duration_seconds=300)
    _stub_stage(run, monkeypatch)
    corpus = run.ws.path("fuzz/global/corpus")
    corpus.mkdir(parents=True, exist_ok=True)
    (corpus / "valid").write_bytes(b"valid input")
    run.harness.entry_names = ("entry",)
    run._fn_rows = [FunctionRow("covered", "/src/a.c", 1, 5, 50),
                    FunctionRow("entry", "/src/a.c", 6, 9, 3)]
    mapped = []
    monkeypatch.setattr(run, "_mapper", lambda: pytest.fail("model mapper consumed the short window"))
    monkeypatch.setattr(run, "_seed_agent", lambda: pytest.fail("seed agent consumed the short window"))
    monkeypatch.setattr(run, "_fill_queue", lambda rows: mapped.extend(rows))
    run.run()
    assert [row["name"] for row in mapped] == ["entry", "covered"]
    assert "directed_planning" in (store.run_dir / "events.jsonl").read_text()


def test_long_continuation_spends_its_budget_on_unfinished_functions(tmp_path, monkeypatch):
    run, pool, store = make(tmp_path, duration_seconds=1800)
    _stub_stage(run, monkeypatch)
    corpus = run.ws.path("fuzz/global/corpus")
    corpus.mkdir(parents=True, exist_ok=True)
    (corpus / "saved-input").write_bytes(b"valid input")
    # import_pending only supplies these after checking source and binary hashes.
    run._previously_analysed_fns = {"old"}
    run.harness.entry_names = ("entry",)
    run._fn_rows = [FunctionRow("old", "/src/a.c", 1, 5, 50),
                    FunctionRow("entry", "/src/a.c", 6, 9, 3)]
    monkeypatch.setattr(run, "_mapper", lambda: pytest.fail("continuation repeated model setup"))
    monkeypatch.setattr(run, "_seed_agent", lambda: pytest.fail("continuation repeated seed setup"))
    mapped = []
    monkeypatch.setattr(run, "_fill_queue", lambda rows: mapped.extend(rows))
    run.run()
    assert mapped[0]["name"] == "entry" and not pool.calls
    assert '"source": "coverage"' in (store.run_dir / "events.jsonl").read_text()


@pytest.mark.parametrize("missing", ["prior_analysis", "saved_input", "executed_function", "automatic_mode"])
def test_continuation_planning_requires_saved_work_and_fresh_execution_evidence(tmp_path, missing):
    run, _, _ = make(tmp_path, duration_seconds=1800)
    run._previously_analysed_fns = {"old"} if missing != "prior_analysis" else set()
    corpus = run.ws.path("fuzz/global/corpus")
    corpus.mkdir(parents=True, exist_ok=True)
    if missing != "saved_input":
        (corpus / "saved-input").write_bytes(b"valid input")
    run._fn_rows = [FunctionRow("entry", "/src/a.c", 1, 5, 0 if missing == "executed_function" else 3)]
    if missing == "automatic_mode":
        constants.PLANNING_MODE = "model"
    assert run._coverage_plan() is None


def test_coverage_planning_is_optional_and_needs_real_index_evidence(tmp_path):
    run, _, _ = make(tmp_path, duration_seconds=300)
    run._fn_rows = [FunctionRow("entry", "/src/a.c", 1, 5, 0)]
    assert run._coverage_plan() is None
    constants.PLANNING_MODE = "coverage"
    run.harness.entry_names = ("entry",)
    assert run._coverage_plan()[0]["name"] == "entry"
    constants.PLANNING_MODE = "model"
    assert run._coverage_plan() is None


@pytest.mark.parametrize("profile", ["standard", "small"])
def test_only_global_fuzzer_and_monitor_start(tmp_path, monkeypatch, profile):
    from types import SimpleNamespace
    from fbv3.core import loop
    monkeypatch.setenv("FBV3_RESOURCE_PROFILE", profile)
    run, pool, store = make(tmp_path)
    started, watched = [], []
    def fuzzer(spec, **kwargs):
        return SimpleNamespace(spec=spec, start=lambda: started.append(spec))
    monkeypatch.setattr(loop, "Fuzzer", fuzzer)
    def monitor(**kwargs):
        assert kwargs["deadline"] == run._deadline
        return SimpleNamespace(watch=lambda name, path: watched.append(name), start=lambda: None)
    monkeypatch.setattr(loop, "CrashMonitor", monitor)
    run._start_global_fuzzer()
    assert len(started) == 1 and watched == ["global"]
    assert "poc_corpus" not in run._ctx()
    assert started[0].corpus == Path(run._ctx()["seed_corpus"])
    if profile == "small":
        assert started[0].memory_mb == 768 and started[0].rss_limit_mb == 512


def test_the_budget_reaches_the_pool_not_just_the_bar(tmp_path, monkeypatch):
    monkeypatch.setattr(time, "monotonic", lambda: 3739.693274062431)
    run, pool, _store = make(tmp_path, duration_seconds=600)
    monkeypatch.setattr(run, "_prompt", lambda role, **kw: ("s", "t"))
    run._session("finder", system="s", task="t")
    assert pool.time_limits == [("finder", 240.0)]


def test_short_cpu_model_hunt_can_finish_one_analysis(tmp_path):
    run, pool, _ = make(tmp_path, duration_seconds=261)
    run.task.agents.roles["finder"].backend = "local"
    run._session("finder", system="s", task="t")
    budget = pool.time_limits[0][1]
    assert 180 <= budget < 261
    run.task.agents.roles["finder"].timeout_s = 90
    assert run._session_seconds("finder") == 90


# -- the bar a role has to clear ---------------------------------------------------------------


def test_the_bar_is_a_guess_until_the_role_has_run(tmp_path):
    run, pool, _ = make(tmp_path, duration_seconds=600)
    # 600s stage -> 240s session budget -> a 150s bar, the configured guess.
    assert run._bar("finder") == 150.0


def test_a_role_that_proves_it_is_fast_stops_being_charged_for_slow(tmp_path):
    """On libyaml every finder finished in 9-29s and the flat 150s bar shut the
    hunt down at 450s of a 600s stage. Two measurements are enough to stop
    paying 150s of wall-clock to protect twenty seconds of tokens."""
    run, pool, _ = make(tmp_path, duration_seconds=600)
    pool.durations["finder"] = 20.0
    run._finder(dict(FN))
    assert run._bar("finder") == 150.0, "one session is an anecdote"
    run._finder(dict(FN, name="inflate"))
    assert run._bar("finder") == 40.0, "20s * 1.5 = 30, floored at BAR_FLOOR"
    pool.durations["finder"] = 120.0
    run._finder(dict(FN, name="crc32"))
    run._finder(dict(FN, name="adler32"))
    # 120s * 1.5 = 180 > the 150s guess, so the bar goes back to the guess and
    # no further: the measurement is allowed to earn time, not to demand it.
    assert run._bar("finder") == 150.0


def test_measurement_can_lower_the_bar_but_never_raise_it(tmp_path):
    run, pool, _ = make(tmp_path, duration_seconds=600)
    pool.durations["finder"] = 9000.0  # a role far slower than its own budget
    for name in ("a", "b", "c"):
        run._finder(dict(FN, name=name))
    assert run._bar("finder") == 150.0, "a slow role keeps the guess, it does not exceed it"


def test_only_a_session_that_ran_to_its_own_end_measures_the_role(tmp_path):
    """A session the stage cut off measures the stage, not the role."""
    run, pool, _ = make(tmp_path, duration_seconds=600)
    pool.durations["finder"] = 20.0
    pool.status["finder"] = "timeout"
    run._finder(dict(FN))
    run._finder(dict(FN, name="inflate"))
    assert run._bar("finder") == 150.0
    assert run._cost.get("finder") is None


def test_the_work_loop_keeps_dispatching_while_any_role_can_start(tmp_path):
    run, pool, _ = make(tmp_path, duration_seconds=600)
    assert run._dispatch_bar() == 150.0
    pool.durations["finder"] = 20.0
    run._finder(dict(FN))
    run._finder(dict(FN, name="inflate"))
    # The cheapest role sets the floor: the loop stays open 110s longer.
    assert run._dispatch_bar() == 40.0


# -- what the run tells the person watching it -------------------------------------------------


def test_every_function_the_finder_judged_reaches_the_log(tmp_path, caplog):
    """Thirteen minutes of work printed six lines, four of them in the first
    minute. The per-function verdict is the stage's output, so it is its log."""
    run, pool, _ = make(tmp_path)
    pool.durations["finder"], pool.turns["finder"] = 17.0, 7
    run._queued_fns = {"deflate", "inflate", "crc32"}
    with caplog.at_level(logging.INFO, logger="fbv3.core.loop"):
        run._finder(dict(FN))
        pool.files["finder"] = {"vhs.jsonl": [VH_ROW]}
        run._finder(dict(FN, name="inflate"))
    text = caplog.text
    assert "finder deflate -> no bug  (17s, 7 turns, 1/3 functions)" in text
    assert "finder inflate -> 1 hypothesis(es) at 0.75  (17s, 7 turns, 2/3 functions)" in text


def test_the_verifier_and_the_poc_agent_say_what_they_concluded(tmp_path, caplog):
    run, pool, store = make(tmp_path)
    pool.durations["verifier"], pool.turns["verifier"] = 78.0, 12
    vh = store.create_vh("fuzz", **VH_ROW)
    pool.files["verifier"] = {"verdict.json": {"score": 0.9, "verification_notes": "n"}}
    with caplog.at_level(logging.INFO, logger="fbv3.core.loop"):
        run._verify(vh)
    assert "verifier deflate -> score 0.90, PoC next  (78s, 12 turns)" in caplog.text


def test_a_rejected_hypothesis_says_so_in_the_log(tmp_path, caplog):
    run, pool, store = make(tmp_path)
    vh = store.create_vh("fuzz", **VH_ROW)
    pool.files["verifier"] = {"verdict.json": {"score": 0.3}}
    with caplog.at_level(logging.INFO, logger="fbv3.core.loop"):
        run._verify(vh)
    assert "verifier deflate -> score 0.30, rejected" in caplog.text


def test_the_heartbeat_says_where_the_stage_is(tmp_path, caplog, monkeypatch):
    monkeypatch.setattr(time, "monotonic", lambda: 5.0)
    run, pool, store = make(tmp_path)
    store.create_vh("fuzz", **VH_ROW)
    run._analysed_fns = {"deflate"}
    run._queued_fns = {"deflate", "inflate", "crc32"}
    run._deadline = time.monotonic() + 185
    with caplog.at_level(logging.INFO, logger="fbv3.core.loop"):
        run._progress()
        run._progress()  # once a minute, not once a sample
    assert caplog.text.count("1/3 functions, 1 VH (1 open), 0 PoC, 0 crash, 3m0") == 1


def test_whole_run_deadline_bounds_the_stage_and_each_session(tmp_path):
    previous, pool, store = make(tmp_path)
    pool.deadline = time.monotonic() + 600
    run = DirectedRun(previous.task, previous.harness, store, pool, run_id="r1",
        run_root=tmp_path / "bounded", src_dir=tmp_path / "src")
    assert 590 < run._left() <= 600
    assert 230 < run._session_seconds("mapper") <= 240
    assert run._deadline == pool.deadline


def test_explicit_target_deadline_is_a_hard_ceiling(tmp_path):
    previous, pool, store = make(tmp_path, duration_seconds=300)
    now = time.monotonic()
    pool.deadline = now + 1200
    run = DirectedRun(previous.task, previous.harness, store, pool, run_id="r1",
        run_root=tmp_path / "reserved", src_dir=tmp_path / "src",
        deadline=now + 90)
    assert run._hard_deadline == now + 90
    assert run._deadline == now + 90
    longer = DirectedRun(previous.task, previous.harness, store, pool, run_id="r1",
        run_root=tmp_path / "short-duration", src_dir=tmp_path / "src",
        deadline=now + 900)
    assert 299 < longer._left() <= 300


def test_poc_seeds_count_for_coverage_even_when_attempt_fails(tmp_path):
    run, pool, store = make(tmp_path, max_poc_attempts=1)
    vh = store.create_vh("fuzz", function_name="deflate")
    store.move_vh(vh, "pending_poc")
    pool.files["poc"] = {"poc_result.json": {"status": "failed"},
                         "seeds.jsonl": [{"sha1": "abcd", "size": 4, "corpus": "poc-abcd"}]}
    run._monitor = FakeMonitor()
    run._poc(vh, attempt=0)
    assert store.seed_count("fuzz") == 1
    assert run.breakthroughs.inputs["poc-abcd"][1:] == ("poc", "abcd")
    assert store.get_vh(vh)["status"] == "poc_failed"


def plateau_lg(tmp_path):
    run, _, store = make(tmp_path)
    run._reserve_successor = lambda: True
    run._flat_sample = time.monotonic()
    run._last_coverage_gain = run._flat_sample - constants.STAGNATION_S
    run._breaker_no_progress = constants.BREAKER_STAGNANT_ROUNDS
    run._queued_fns = {"parse"}
    run._seen_reachable = {("parse", "parse.c")}
    run._analysed_fns = {"parse"}
    return run, store


@pytest.mark.parametrize("reason", ["queue", "no_successor", "pending_measurement", "new_function",
                                    "assessment", "pending_verify", "recent", "breaker", "stale",
                                    "disabled", "seeding", "no_sample"])
def test_plateau_handoff_is_conservative(tmp_path, reason):
    run, store = plateau_lg(tmp_path)
    if reason == "queue":
        run._enqueue(1, run._finder, {"name": "later"})
    elif reason == "no_successor":
        run._reserve_successor = lambda: False
    elif reason == "pending_measurement":
        run._pending_coverage_push = ("x", (), time.monotonic())
    elif reason == "new_function":
        run._seen_reachable.add(("other", "parse.c"))
    elif reason == "assessment":
        run._queued_fns.add("incomplete")
    elif reason == "pending_verify":
        store.create_vh("fuzz", function_name="parse")
    elif reason == "recent":
        run._last_coverage_gain += 1
    elif reason == "breaker":
        run._breaker_no_progress -= 1
    elif reason == "stale":
        run._flat_sample -= 600
        run._last_coverage_gain -= 600
    elif reason == "disabled":
        constants.STAGNATION_S = 0
    elif reason == "seeding":
        run._seed_thread = threading.current_thread()
    elif reason == "no_sample":
        run._flat_sample = None
    assert not run._try_handoff()
    assert not run._handoff


@pytest.mark.parametrize("complete,expected", [(True, True), (False, False)])
def test_handoff_needs_fresh_complete_replay(tmp_path, monkeypatch, complete, expected):
    run, store = plateau_lg(tmp_path)
    row = FunctionRow("parse", "/src/parse.c", 1, 10, 1)
    run._accept_coverage([row])
    run._last_coverage_gain = time.monotonic() - 905
    run._breaker_no_progress = 2
    constants.COVERAGE_INTERVAL_S = 0
    def refresh():
        run._stop_threads.set()
        run._coverage_measurement = {"selected": 1, "available": 1, "replay_complete": complete}
        return [row], ""
    monkeypatch.setattr(run, "_has_coverage", lambda: True)
    monkeypatch.setattr(run, "_collect_coverage", refresh)
    run._coverage_refresh()
    assert run._try_handoff() is expected
    if expected:
        assert run._handoff["completed_functions"] == 1
        assert "harness_plateau" in store.events.read_text()


def test_handoff_finishes_without_waiting_or_signalling_other_groups(tmp_path, monkeypatch):
    run, store = plateau_lg(tmp_path)
    schedule = run._schedule
    _stub_stage(run, monkeypatch)
    monkeypatch.setattr(run, "_mapper", lambda: [])
    monkeypatch.setattr(run, "_seed_agent", lambda: None)
    monkeypatch.setattr(run, "_coverage_plan", lambda: [])
    def idle():
        run._last_coverage_gain = time.monotonic() - 1000
        run._flat_sample = time.monotonic()
        schedule()
    monkeypatch.setattr(run, "_schedule", idle)
    monkeypatch.setattr(run.stop_flag, "wait", lambda *_: pytest.fail("idle wait after handoff"))
    run._global_fuzzer = object()
    result = run.run()
    assert result["handoff"]["reason"] == "coverage_plateau"
    assert not run.stop_flag.is_set()


def test_a_refused_poc_is_not_attempted_again(tmp_path):
    run, pool, store = make(tmp_path)
    run._monitor = FakeMonitor()
    vh = store.create_vh(run.harness.name, function_name="f", function_file="a.c", description="d", finder_score=.9)
    store.move_vh(vh, "pending_poc")
    pool.status["poc"] = "content_filtered"
    run._poc(vh, 0)
    assert not queued(run) and store.get_vh(vh)["status"] == "poc_failed"


def test_a_refused_breaker_is_not_started_again(tmp_path):
    run, pool, store = make(tmp_path)
    run._last_push_at = float("-inf")
    assert run._frontier_ready()
    pool.status["breaker"] = "content_filtered"
    run._session("breaker", system="s", task="t")
    assert not run._frontier_ready() and run._breaker_no_progress >= constants.BREAKER_STAGNANT_ROUNDS


def test_a_refused_function_and_hypothesis_do_not_keep_the_harness_from_its_handoff(tmp_path):
    run, pool, store = make(tmp_path)
    run._monitor = FakeMonitor()
    pool.status.update(finder="content_filtered", verifier="content_filtered")
    run._finder(dict(FN))
    vh = store.create_vh(run.harness.name, function_name="f", function_file="a.c", description="d", finder_score=.9)
    run._verify(vh)
    assert run._refused >= {vh} and len(run._refused) == 2 and store.get_vh(vh)["status"] == "pending_verify"
