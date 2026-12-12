import json
import os
from pathlib import Path
from threading import Event
from types import SimpleNamespace

import pytest

from fbv3.config import Task
from fbv3.jvm import runner
from fbv3.jvm.evidence import save
from fbv3.runtime.session import SessionResult


def campaign(tmp_path, monkeypatch, methods, run, *, stopped=None):
    monkeypatch.setattr(runner.time, "monotonic", lambda: 1000.0)
    task = Task.from_dict({"name": "finder-recovery", "project": "p", "language": "jvm", "stages": [],
                          "targets": [{"function": methods[0]["name"]}]})
    subject = runner.Campaign(task, tmp_path, "recorded-image", 3000)
    subject.source.mkdir()
    save(tmp_path / "lg/jvm/jvm-runtime.json", {"files": {}})
    build, work = tmp_path / "build", tmp_path / "campaign"
    (build / "harness").mkdir(parents=True)
    (work / "corpus").mkdir(parents=True)
    subject.pool = SimpleNamespace(run=run, stopped=stopped if stopped is not None else Event())
    try:
        subject.explore({"target_class": "fuzz.Recorded", "harness_path": "fuzz/Recorded.java", "harness_code": ""}, build, work,
                        {"methods": methods}, 2000)
        return json.loads((tmp_path / "results/jvm-analysis.json").read_text()), subject.store.vhs("jvm")
    finally:
        subject.store.close()


@pytest.mark.parametrize("failure", ["max_turns", "completed", "timeout"])
def test_missing_assessment_retains_hypotheses_and_continues_the_method_queue(tmp_path, monkeypatch, failure):
    methods = [{"name": "p.Parser." + name + "()V", "file": "Parser.java", "line": line, "covered": True}
               for line, name in enumerate(("first", "second", "third"), 1)]
    calls = []
    def run(role, **kwargs):
        path = tmp_path / "sessions" / (role + str(len(calls)))
        out = path / "out"
        out.mkdir(parents=True)
        if role == "finder":
            name = kwargs["ctx"]["function"]["name"]
            calls.append(name)
            if len(calls) == 1:
                (out / "vhs.jsonl").write_text(json.dumps({"description": "accepted low-score lead",
                    "finder_score": .1}) + "\n")
                return SessionResult("failed", role, "local", failure, session_dir=str(path))
            save(out / "finder_assessment.json", {"status": "complete", "evidence": "retained assessment",
                                                   "citations": ["p/Parser.java:2"], "remaining": ""})
        return SessionResult(role, role, "local", "completed", session_dir=str(path))
    state, hypotheses = campaign(tmp_path, monkeypatch, methods, run)
    assert calls == [row["name"] for row in methods]
    assert state["status"] == "incomplete"
    assert len(state["assessments"]) == 2
    assert state["session_failures"][0]["status"] == failure
    assert len(hypotheses) == 1 and hypotheses[0]["status"] == "rejected"
    assert state["session_failures"][0]["retained_hypotheses"] == [hypotheses[0]["id"]]


def test_consecutive_missing_assessments_have_a_bounded_stop(tmp_path, monkeypatch):
    methods = [{"name": f"p.Parser.read{i}()V", "file": "Parser.java", "line": i, "covered": True}
               for i in range(8)]
    calls = []
    def run(role, **kwargs):
        path = tmp_path / "sessions" / (role + str(len(calls)))
        (path / "out").mkdir(parents=True)
        if role == "finder":
            calls.append(kwargs["subject"])
        return SessionResult(role + str(len(calls)), role, "local",
                             "max_turns" if role == "finder" else "completed", session_dir=str(path))
    state, _ = campaign(tmp_path, monkeypatch, methods, run)
    assert len(calls) == 3
    assert len(state["session_failures"]) == len(calls)
    assert state["status"] == "incomplete" and not state["assessments"]


def test_retained_hypothesis_is_verified_before_the_next_method(tmp_path, monkeypatch):
    methods = [{"name": f"p.Parser.read{i}()V", "file": "Parser.java", "line": i, "covered": True}
               for i in range(2)]
    calls = []
    def run(role, **kwargs):
        path = tmp_path / "sessions" / (role + str(len(calls)))
        out = path / "out"
        out.mkdir(parents=True)
        calls.append((role, kwargs["subject"]))
        if role == "finder" and kwargs["subject"] == methods[0]["name"]:
            (out / "vhs.jsonl").write_text(json.dumps({"description": "accepted concrete lead",
                "finder_score": .9}) + "\n")
            return SessionResult("partial", role, "local", "max_turns", session_dir=str(path))
        if role == "finder":
            save(out / "finder_assessment.json", {"status": "complete", "evidence": "reviewed",
                                                   "citations": ["p/Parser.java:2"], "remaining": ""})
        if role == "verifier":
            save(out / "verdict.json", {"score": .1, "evidence": "independent rejection"})
        return SessionResult(role, role, "local", "completed", session_dir=str(path))
    state, hypotheses = campaign(tmp_path, monkeypatch, methods, run)
    assert [role for role, _ in calls] == ["seed", "finder", "verifier", "finder"]
    assert len(hypotheses) == 1 and hypotheses[0]["status"] == "rejected"
    assert hypotheses[0]["evidence"] == "independent rejection"
    assert state["session_failures"][0]["retained_hypotheses"] == [hypotheses[0]["id"]]
    assert state["status"] == "incomplete"


def test_accepted_assessment_resets_consecutive_failure_limit(tmp_path, monkeypatch):
    methods = [{"name": f"p.Parser.read{i}()V", "file": "Parser.java", "line": i, "covered": True}
               for i in range(6)]
    calls = []
    def run(role, **kwargs):
        path = tmp_path / "sessions" / (role + str(len(calls)))
        out = path / "out"
        out.mkdir(parents=True)
        if role == "finder":
            calls.append(kwargs["subject"])
            if len(calls) in (3, 6):
                save(out / "finder_assessment.json", {"status": "complete", "evidence": "reviewed",
                                                       "citations": ["p/Parser.java:2"], "remaining": ""})
            return SessionResult(str(len(calls)), role, "local", "max_turns", session_dir=str(path))
        return SessionResult(role, role, "local", "completed", session_dir=str(path))
    state, _ = campaign(tmp_path, monkeypatch, methods, run)
    assert calls == [row["name"] for row in methods]
    assert len(state["session_failures"]) == 4
    assert [row["function"]["name"] for row in state["assessments"]] == [methods[2]["name"], methods[5]["name"]]
    assert state["status"] == "incomplete"


@pytest.mark.parametrize("failure", ["rate_limited", "content_filtered", "auth_error", "error", "skipped", "cancelled"])
def test_nonrecoverable_session_stops_the_queue_and_retains_hypotheses(tmp_path, monkeypatch, failure):
    methods = [{"name": f"p.Parser.read{i}()V", "file": "Parser.java", "line": i, "covered": True}
               for i in range(2)]
    calls = []
    def run(role, **kwargs):
        path = tmp_path / "sessions" / role
        out = path / "out"
        out.mkdir(parents=True)
        calls.append(role)
        if role == "finder":
            (out / "vhs.jsonl").write_text(json.dumps({"description": "retained lead",
                "finder_score": .9}) + "\n")
        return SessionResult(role, role, "local", failure if role == "finder" else "completed", session_dir=str(path))
    state, hypotheses = campaign(tmp_path, monkeypatch, methods, run)
    assert calls == ["seed", "finder"]
    assert state["status"] == "incomplete" and not state["assessments"]
    assert state["session_failures"][0]["status"] == failure
    assert len(hypotheses) == 1 and hypotheses[0]["status"] == "pending_verify"


@pytest.mark.parametrize("failure", ["completed", "max_turns", "timeout"])
def test_stop_signal_prevents_recoverable_finder_from_continuing(tmp_path, monkeypatch, failure):
    methods = [{"name": f"p.Parser.read{i}()V", "file": "Parser.java", "line": i, "covered": True}
               for i in range(2)]
    calls, stopped = [], Event()
    def run(role, **kwargs):
        path = tmp_path / "sessions" / role
        (path / "out").mkdir(parents=True)
        calls.append(role)
        if role == "finder":
            stopped.set()
        return SessionResult(role, role, "local", failure if role == "finder" else "completed", session_dir=str(path))
    state, _ = campaign(tmp_path, monkeypatch, methods, run, stopped=stopped)
    assert calls == ["seed", "finder"]
    assert state["status"] == "incomplete" and not state["assessments"]


@pytest.mark.docker
def test_recorded_commons_compress_turn_limit_does_not_abort_later_recorded_analysis(tmp_path, monkeypatch):
    root = os.environ.get("FBV3_TEST_JVM_FINDER_RECOVERY_RUNS")
    if not root:
        pytest.skip("set the directory containing the two original Commons Compress runs")
    root = Path(root)
    failed = root / "jvm-commons-compress-qwen-120-v1/shared/sessions/finder-0dcba854d75f"
    finished = root / "jvm-commons-compress-qwen-120-v2/shared/sessions/finder-775e0e62e3bf"
    sources = [json.loads((root / name / "results/source.json").read_text())
               for name in ("jvm-commons-compress-qwen-120-v1", "jvm-commons-compress-qwen-120-v2")]
    assert sources[0]["source_content_sha256"] == sources[1]["source_content_sha256"]
    assert not (failed / "out/finder_assessment.json").exists()
    saved = [json.loads((path / "result.json").read_text()) for path in (failed, finished)]
    assert saved[0]["status"] == "max_turns" and saved[0]["turns"] == 40
    assert saved[1]["status"] == "completed"
    methods = [json.loads((path / "ctx.json").read_text())["function"] for path in (failed, finished)]
    for method in methods:
        method["file"] = method["file"].removeprefix("commons-compress/")
    calls = []
    def run(role, **kwargs):
        if role != "finder":
            return SessionResult("seed", role, "local", "completed", session_dir=str(tmp_path / "seed"))
        calls.append(kwargs["subject"])
        index = len(calls) - 1
        original = saved[index]
        return SessionResult(original["session_id"], role, original["backend"], original["status"],
                             turns=original["turns"], session_dir=str((failed, finished)[index]))
    state, _ = campaign(tmp_path / "replay", monkeypatch, methods, run)
    assert calls == [row["name"] for row in methods]
    assert state["status"] == "incomplete"
    assert state["assessments"][0]["function"]["name"] == methods[1]["name"]
    assert state["assessments"][0]["status"] == "complete"
    save(tmp_path / "control.json", {"source": sources[0], "recorded_failure": saved[0],
         "recorded_success": saved[1], "scheduled_methods": calls,
         "session_failures": state["session_failures"], "status": state["status"],
         "scope": "Scheduler replay of two genuine retained model sessions; no new model-discovery claim."})
