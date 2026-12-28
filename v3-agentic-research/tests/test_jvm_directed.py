"""The directed stage of one Java harness, with scripted sessions and no containers."""

from __future__ import annotations

import json
import threading
import time
from types import SimpleNamespace

import pytest

from flow_helpers import fixed
from fbv3.common.config import Task
from fbv3.harness.model import Harness, LogicGroup
from fbv3.core.jvm import directed
from fbv3.core.jvm.directed import JavaDirectedRun
from fbv3.core.jvm.evidence import digest, fault, save
from fbv3.core.jvm.poc_evidence import PROBE_FORMAT
from fbv3.agent.session import SessionResult
from fbv3.common.store import Store

CFG = {"recipe": {"target_class": "Fuzz_parse", "harness_path": "Fuzz_parse.java", "harness_code": "class Fuzz_parse {}"},
       "runtime_sha256": "a" * 64, "image": "sha256:image", "detectors": {}}
ASSESSED = {"status": "complete", "evidence": "reviewed", "citations": ["Parser.java:2"], "remaining": ""}


def method(name, line=1):
    return {"name": f"p.Parser.{name}()V", "file": "Parser.java", "line": line, "covered": True}


class Stop(threading.Event):
    """Waiting costs no time; ``on_wait`` is what happens meanwhile."""

    def __init__(self, on_wait=lambda n: None):
        super().__init__()
        self.waits, self.on_wait = [], on_wait

    def wait(self, timeout=None):
        self.waits.append(timeout)
        self.on_wait(len(self.waits))
        time.sleep(.001)
        return self.is_set()


@pytest.fixture
def java(tmp_path, monkeypatch):
    opened = []

    def make(sessions, methods=(), *, stop=None, seconds=3000, fuzzing=False, reserve=None, **cfg):
        """``sessions(role, subject, out, kwargs)`` returns the session's status."""
        root = tmp_path / "run"
        task = Task.from_dict({"name": "t", "project": "p", "language": "jvm", "backend": "claude,codex", "stages": [],
                               "directed": {"duration_seconds": 7200, **fixed({"context_guidance": False, **cfg})}})
        store = Store(root)
        opened.append(store)
        store.start_run("t", task.to_dict())
        source = tmp_path / "src"
        source.mkdir()
        harness = Harness("parse", lg=LogicGroup("parse", entry_functions=("p.Parser.first()V",)))
        harness.add_version(binary="fuzz_parse", path="Fuzz_parse.java", source_path=str(source / "Fuzz_parse.java"), qualified=True,
                            builds={"address": str(tmp_path / "out")})
        calls = []

        def run(role, **kw):
            assert kw["scope"] == "directed" and kw["ctx"]["language"] == "jvm"
            subject = kw["subject"].removeprefix("parse/")
            sid = f"{len(calls) + 1:032x}"
            out = tmp_path / "sessions" / sid / "out"
            out.mkdir(parents=True)
            calls.append((role, subject))
            status = sessions(role, subject, out, {**kw, "sid": sid}) or "completed"
            return SessionResult(sid, role, "local", status, error="scripted", session_dir=str(out.parent))

        subject = JavaDirectedRun(task, harness, store, SimpleNamespace(run=run, deadline=None, agents_over=threading.Event()), run_id="r",
                                  run_root=root / "harnesses/parse", src_dir=source,
                                  deadline=time.monotonic() + seconds + directed.FINISH_RESERVE_S, stop=stop or Stop(),
                                  reserve_successor=reserve)
        reached = [*methods]
        recorded = []

        def prepare():
            subject.ws.layout()
            subject.campaign = subject.ws.path("fuzz/global")
            (subject.campaign / "corpus").mkdir(parents=True, exist_ok=True)
            subject.identity, subject.ws.container = {}, "box"
            subject.runtime = SimpleNamespace(recipe=CFG["recipe"], identity=CFG["runtime_sha256"], coverage=lambda c, label: {
                "methods": list(reached), "lines": {}, "detectors": {},
                "counters": {k: {"covered": len(reached), "total": 9} for k in ("METHOD", "LINE", "BRANCH", "INSTRUCTION")}})
            def handle(source, path, vh_id=None):
                recorded.append((source, path.read_bytes(), vh_id))
                text = (path.parent / "execution.log").read_text()
                found = fault(text, "Fuzz_parse")
                return {"signature": found["signature_short"], "describe": found["class"], "artifact": str(path), "crash_id": "c1"}
            subject.monitor = SimpleNamespace(start=lambda: None, stop=lambda drain: None, handle=handle, skipped={})
        monkeypatch.setattr(subject, "_prepare", prepare)
        monkeypatch.setattr(subject, "_context", lambda: subject.ctx.update(
            jvm={**CFG, "campaign": str(subject.campaign)}))
        monkeypatch.setattr(subject.ws, "stop", lambda: None)
        ended = threading.Event()
        monkeypatch.setattr(subject, "_fuzz", lambda: ended.wait(30) if fuzzing else None)
        subject.calls, subject.reached, subject.fuzzer_ended, subject.recorded = calls, reached, ended, recorded
        return subject
    yield make
    for store in opened:
        store.close()


def lead(out, score, text="a lead"):
    (out / "vhs.jsonl").write_text(json.dumps({"local_id": "b" * 12, "description": text, "finder_score": score}) + "\n")


@pytest.mark.parametrize("failure", ["max_turns", "completed", "timeout"])
def test_a_finder_without_an_assessment_keeps_its_leads_and_the_queue_goes_on(java, failure):
    def sessions(role, subject, out, kw):
        if role == "finder" and subject == "p.Parser.first()V":
            lead(out, .1)
            return failure
        if role == "finder":
            save(out / "finder_assessment.json", ASSESSED)
    run = java(sessions, [method("first"), method("second", 2), method("third", 3)])
    summary = run.run()
    assert [s for r, s in run.calls if r == "finder"] == ["p.Parser.first()V", "p.Parser.second()V", "p.Parser.third()V"]
    assert (summary["functions_analysed"], summary["functions_queued"]) == (2, 3)
    assert summary["vhs_by_status"] == {"rejected": 1}
    assert summary["exploration"]["session_failures"][0]["function"] == "p.Parser.first()V"


def test_three_finders_in_a_row_without_a_result_end_the_exploration(java):
    run = java(lambda role, *_: "max_turns" if role == "finder" else None, [method(f"m{i}", i) for i in range(8)])
    summary = run.run()
    assert sum(r == "finder" for r, _ in run.calls) == 3
    assert summary["exploration"]["status"] == "incomplete" and "finder" in summary["stage_incomplete_reason"]


def test_an_assessment_resets_the_failure_count(java):
    seen = []
    def sessions(role, subject, out, kw):
        if role == "finder":
            seen.append(subject)
            if len(seen) in (3, 6):
                save(out / "finder_assessment.json", ASSESSED)
            return "max_turns"  # a used-up session with an accepted assessment still counts
    summary = java(sessions, [method(f"m{i}", i) for i in range(6)]).run()
    assert len(seen) == 6 and summary["functions_analysed"] == 2
    assert len(summary["exploration"]["session_failures"]) == 4


@pytest.mark.parametrize("failure", ["rate_limited", "auth_error", "error", "skipped", "cancelled"])
def test_a_backend_failure_stops_the_queue_and_keeps_the_leads(java, failure):
    def sessions(role, subject, out, kw):
        if role == "finder":
            lead(out, .9)
            return failure
    run = java(sessions, [method("first"), method("second", 2)])
    summary = run.run()
    assert [r for r, _ in run.calls] == ["seed", "finder"]
    assert summary["vhs_by_status"] == {"pending_verify": 1}
    assert summary["exploration"]["status"] == "incomplete"


def test_stopping_the_run_stops_the_queue(java):
    stop = Stop()
    def sessions(role, *_):
        if role == "finder":
            stop.set()
            return "timeout"
    run = java(sessions, [method("first"), method("second", 2)], stop=stop)
    summary = run.run()
    assert [r for r, _ in run.calls] == ["seed", "finder"] and summary["exploration"]["status"] == "incomplete"


def test_a_session_cut_off_by_the_deadline_is_not_a_failed_stage(java, monkeypatch):
    def sessions(role, subject, out, kw):
        if role == "finder":
            lead(out, .9)
            run.deadline = time.monotonic() + 1
            return "timeout"
    run = java(sessions, [method("first")])
    summary = run.run()
    assert summary["exploration"]["status"] == "time_limit_reached" and "stage_incomplete_reason" not in summary
    assert summary["vhs_by_status"] == {"pending_verify": 1}


def test_a_lead_is_verified_before_the_next_method(java):
    def sessions(role, subject, out, kw):
        if role == "finder" and subject == "p.Parser.first()V":
            lead(out, .9)
        if role == "finder":
            save(out / "finder_assessment.json", ASSESSED)
        if role == "verifier":
            save(out / "verdict.json", {"score": .1, "evidence": "independent rejection"})
    run = java(sessions, [method("first"), method("second", 2)])
    run.run()
    assert [r for r, _ in run.calls] == ["seed", "finder", "verifier", "finder"]
    vh, = run.store.vhs("parse")
    assert vh["status"] == "rejected" and vh["evidence"] == "independent rejection"


def probe(run, kw, kind):
    """What jvm_probe leaves behind for an input that failed."""
    root = run.campaign / "probes" / kw["sid"]
    root.mkdir(parents=True)
    (root / "input").write_bytes(kind.encode())
    output = f"== Java Exception: {kind}: observed\n\tat library.Parser.parse(Parser.java:20)\n"
    (root / "execution.log").write_text(output)
    save(root / "witness.json", {
        "format": PROBE_FORMAT, "vh_id": kw["ctx"]["vh_id"], "session_id": kw["sid"], "role": "poc",
        "runtime_sha256": CFG["runtime_sha256"], "image": CFG["image"], "input_sha256": digest(root / "input"),
        "log_sha256": digest(root / "execution.log"), "execution_complete": True, "exit_code": 77,
        "fault": fault(output, "Fuzz_parse")})


SECURITY = "com.code_intelligence.jazzer.api.FuzzerSecurityIssueHigh"


@pytest.mark.parametrize("kinds,status,sessions_needed", [
    (["java.lang.ClassCastException", SECURITY], "poc_generated", 2),
    (["java.lang.ClassCastException"] * 3, "poc_failed", 3)])
def test_only_an_input_that_shows_the_hypothesis_is_a_poc(java, kinds, status, sessions_needed):
    tasks = []
    def sessions(role, subject, out, kw):
        if role == "finder":
            lead(out, .9)
            save(out / "finder_assessment.json", ASSESSED)
        if role == "verifier":
            save(out / "verdict.json", {"score": .9, "poc_signature": ""})
        if role == "poc":
            tasks.append(kw["task"])
            probe(run, kw, kinds[len(tasks) - 1])
            (out / "report.md").write_text("report of attempt " + str(len(tasks)))
    run = java(sessions, [method("first")], max_poc_attempts=3)
    summary = run.run()
    vh, = run.store.vhs("parse")
    assert vh["status"] == status and len(tasks) == sessions_needed
    assert "report of attempt 1" in tasks[1] and "report of attempt" not in tasks[0]
    assert summary["pocs"] == (status == "poc_generated")
    if status == "poc_generated":
        assert run.recorded == [("poc_agent", SECURITY.encode(), vh["id"])] and vh["crash_id"] == "c1"


def test_little_time_leaves_a_hypothesis_pending(java):
    run = java(lambda *_: None)
    vid = run.store.create_vh("parse", function_name="p.Parser.first()V", finder_score=.9)
    run.deadline = time.monotonic() + 20
    run._verify(vid, {"finder_score": .9}, {})
    assert not run.calls and run.store.get_vh(vid)["status"] == "pending_verify"


def test_methods_the_fuzzer_reaches_later_are_analysed(java):
    def on_wait(n):
        if n == 1:
            run.reached.append(method("second", 2))
        if n == 3:
            run.fuzzer_ended.set()
    def sessions(role, subject, out, kw):
        if role == "finder":
            save(out / "finder_assessment.json", ASSESSED)
    run = java(sessions, [method("first")], stop=Stop(on_wait), fuzzing=True, coverage_interval_s=180)
    summary = run.run()
    assert [s for r, s in run.calls if r == "finder"] == ["p.Parser.first()V", "p.Parser.second()V"]
    assert run.stop_flag.waits[:3] == [180, 180, 180]
    assert summary["functions_queued"] == 2 and summary["exploration"]["status"] == "completed"
    assert (summary["coverage_initial"]["functions_covered"], summary["coverage_final"]["functions_covered"]) == (1, 2)


@pytest.mark.parametrize("free,handed", [(True, True), (False, False)])
def test_a_flat_harness_hands_its_slot_to_a_waiting_one(java, free, handed):
    def on_wait(n):
        run.gained_at = time.monotonic() - 1000
        if n == 20:
            run.fuzzer_ended.set()
    def sessions(role, subject, out, kw):
        if role == "finder":
            save(out / "finder_assessment.json", ASSESSED)
    run = java(sessions, [method("first")], stop=Stop(on_wait), fuzzing=True, reserve=lambda: free,
               stagnation_s=600, breaker_stagnant_rounds=2)
    threading.Timer(5, run.fuzzer_ended.set).start()
    assert ("handoff" in run.run()) == handed


def test_functions_of_an_earlier_run_are_not_analysed_again(java):
    def sessions(role, subject, out, kw):
        if role == "finder":
            save(out / "finder_assessment.json", ASSESSED)
    run = java(sessions, [method("first"), method("second", 2)])
    save(run.ws.root.parent.parent / "results/continuation.json", {"completed_functions": {"parse": ["p.Parser.first()V"]}})
    summary = run.run()
    assert [s for r, s in run.calls if r == "finder"] == ["p.Parser.second()V"] and summary["functions_reused"] == 1


def writes_corpus(out):
    seeds = out.parent / "work/seeds"
    seeds.mkdir(parents=True)
    (seeds / "one").write_bytes(b"first")


def test_normal_mode_writes_the_corpus_then_only_fuzzes(java, monkeypatch):
    tools = []
    def sessions(role, subject, out, kw):
        tools.append(kw["tools"])
        writes_corpus(out)
    run = java(sessions, [method("first")], mode="normal")
    started_with = []
    monkeypatch.setattr(run, "_fuzz", lambda: started_with.extend(p.read_bytes() for p in (run.campaign / "corpus").iterdir()))
    summary = run.run()
    assert run.calls == [("corpus", "corpus")] and tools == [("exec", "create_seed")]
    assert started_with == [b"first"] and summary["seeds"] == 1 and "stage_incomplete_reason" not in summary


def test_a_corpus_agent_that_writes_nothing_is_reported(java):
    run = java(lambda *_: "error", [method("first")], mode="normal")
    summary = run.run()
    assert "the corpus agent wrote no inputs" in summary["stage_incomplete_reason"]
    assert summary["exploration"]["status"] == "completed"


def test_directed_mode_runs_breaker_once_the_queue_is_done(java):
    def sessions(role, subject, out, kw):
        if role == "finder":
            save(out / "finder_assessment.json", ASSESSED)
        if role == "breaker":
            assert "create_seed" in kw["tools"]
            run.stop_flag.set()
            run.fuzzer_ended.set()
    run = java(sessions, [method("first")], fuzzing=True, breaker=True)
    run.run()
    assert [role for role, _ in run.calls] == ["seed", "finder", "breaker"]


@pytest.mark.parametrize("flat,turns", [(True, 2), (False, 0)])
def test_a_long_queue_gives_breaker_a_turn_only_when_coverage_is_flat(java, monkeypatch, flat, turns):
    def sessions(role, subject, out, kw):
        if role == "finder":
            save(out / "finder_assessment.json", ASSESSED)
    run = java(sessions, [method(f"m{i}", i) for i in range(5)], breaker=True, breaker_finder_interval=2)
    real = run._measure

    def measure(label):
        measured = real(label)
        run.gained_at = time.monotonic() - (1000 if flat else 0)
        return measured
    monkeypatch.setattr(run, "_measure", measure)
    run.run()
    roles = [role for role, _ in run.calls]
    assert roles.count("finder") == 5 and roles.count("breaker") == turns
    if flat:
        assert roles == ["seed", "finder", "finder", "breaker", "finder", "finder", "breaker", "finder"]


def test_medium_mode_runs_only_breaker_after_the_corpus(java):
    prompts = []
    def sessions(role, subject, out, kw):
        if role == "corpus":
            writes_corpus(out)
        else:
            prompts.append((kw["task"], kw["tools"]))
            if len(prompts) == 2:
                run.stop_flag.set()
    run = java(sessions, [method("first")], mode="medium", fuzzing=True, breaker=True)
    real_stop = run.stop_flag.set
    run.stop_flag.set = lambda: (real_stop(), run.fuzzer_ended.set())
    summary = run.run()
    assert [role for role, _ in run.calls] == ["corpus", "breaker", "breaker"]
    assert all("create_seed" in tools and "create_seed as soon as" in task for task, tools in prompts)
    assert summary["functions_queued"] == 0


def test_time_nobody_waits_for_extends_the_run(java):
    run = java(lambda *_: None, seconds=600)
    before, end = run.deadline, run.ceiling + 300
    assert run.extend_deadline(end) and run.deadline == pytest.approx(before + 300)
    assert not run.extend_deadline(end)


@pytest.mark.parametrize("while_preparing", [False, True])
def test_extended_time_reaches_jazzer_and_the_crash_monitor(java, tmp_path, monkeypatch, while_preparing):
    """Jazzer once stopped at the old end, and the last coverage was lost with it."""
    run = java(lambda *_: None, seconds=600)
    end = run.ceiling + 300

    def extend():
        return run.extend_deadline(end)

    class Runtime:
        def __init__(self, *args, deadline, **kw):
            self.deadline = deadline
            if while_preparing:
                assert extend()

        def campaign(self, path):
            (path / "corpus").mkdir(parents=True)
            return path

        def ensure_input(self, campaign):
            pass

    monkeypatch.setattr(directed, "JavaRuntime", Runtime)
    monkeypatch.setattr(directed, "copy_runtime_bundle", lambda *args: None)
    monkeypatch.setattr(directed, "manifest", lambda out: {})
    monkeypatch.setattr("fbv3.harness.build.sources.copy_sources", lambda *args: None)
    monkeypatch.setattr("fbv3.core.fuzz.runtime_identity.record", lambda *args, **kw: {})
    monkeypatch.setattr(run.ws, "start", lambda *args, **kw: None)
    directed.JavaDirectedRun._prepare(run)
    if not while_preparing:
        assert extend()
    assert run.runtime.deadline == run.monitor.deadline == run.ws.deadline == end


def test_a_condition_waits_for_enough_time(java, tmp_path):
    from fbv3.core.conditions import ConditionQueue
    queue = ConditionQueue(tmp_path / "evidence.sqlite3", "a" * 64).initialize()
    key = queue.add(queue.definition(context_id="b" * 64, root_context_id="b" * 64,
        function={"name": "p.Api.parse()V", "file": "Api.java", "line": 1, "end_line": 4},
        necessary_condition="length == 4", seed_sha256="c" * 64))
    def sessions(role, subject, out, kw):
        assert kw["min_runtime"] == 40
        queue.finish(key, kw["ctx"]["condition_lease_token"], {"kind": "analysis", "paths": [{"kind": "skip"}]})
    run = java(sessions)
    run.ledger, run.ctx = SimpleNamespace(path=queue.path, identity=queue.identity, get=lambda *a: {}), {"jvm": CFG}
    run.ws.container = "box"
    assert not run._condition(time.monotonic() + 31)
    assert queue.get(key)["state"] == "pending" and queue.get(key)["attempts"] == 0 and not run.calls
    assert run._condition(time.monotonic() + 61) and queue.get(key)["state"] == "complete"


@pytest.mark.parametrize("role,status", [("finder", None), ("verifier", "pending_verify"), ("poc", "poc_failed")])
def test_refused_work_is_left_out_and_the_queue_goes_on(java, role, status):
    def sessions(asked, subject, out, kw):
        if asked == "finder":
            if subject == "p.Parser.m0()V" and role != "finder":
                lead(out, .9)
            save(out / "finder_assessment.json", ASSESSED)
        if asked == "verifier":
            save(out / "verdict.json", {"score": .9})
        if asked == role and (role != "finder" or subject != "p.Parser.m4()V"):
            return "content_filtered"
    run = java(sessions, [method(f"m{i}", i + 1) for i in range(5)])
    summary = run.run()
    assert [s for r, s in run.calls if r == "finder"] == [f"p.Parser.m{i}()V" for i in range(5)]
    assert "stage_incomplete_reason" not in summary
    if status:
        assert sum(r == role for r, _ in run.calls) == 1 and summary["vhs_by_status"] == {status: 1}
