import subprocess
import json
import os
import shutil
import time
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace

import pytest

from fbv3 import budget
from fbv3.jvm import replay as replay_module
from fbv3.jvm.runner import Campaign
from fbv3.jvm.evidence import digest, save, fault_format, unclassified_exception


def test_security_hint_gets_stable_replay_before_budget_and_resume_preserves_it(tmp_path, monkeypatch):
    campaign = tmp_path / "campaign"
    (campaign / "crashes").mkdir(parents=True)
    (campaign / "crashes/crash-a").write_bytes(b"ordinary")
    (campaign / "crashes/crash-z").write_bytes(b"security")
    (campaign / "fuzzer.log").write_text("""== Java Exception: java.lang.NumberFormatException: bad
artifact_prefix='/campaign/crashes/'; Test unit written to /campaign/crashes/crash-a
== Java Exception: com.code_intelligence.jazzer.api.FuzzerSecurityIssueHigh: unsafe
artifact_prefix='/campaign/crashes/'; Test unit written to /campaign/crashes/crash-z
""")
    clock, calls, registered = [100.0], [], []
    timer = SimpleNamespace(monotonic=lambda: clock[0])
    monkeypatch.setattr(replay_module, "time", timer)
    monkeypatch.setattr(budget, "time", timer)
    class Store:
        def add_crash(self, *args, **kwargs):
            registered.append(kwargs["crash_class"])
            return len(registered), True
    def execute(args, name, timeout):
        calls.append((args[-1], timeout))
        kind = ("com.code_intelligence.jazzer.api.FuzzerSecurityIssueHigh" if args[-1].endswith("crash-z")
                else "java.lang.NumberFormatException")
        output = f"== Java Exception: {kind}: observed\n\tat library.Parser.parse(Parser.java:20)\n".encode()
        (campaign / name).write_bytes(output)
        clock[0] += 4
        return subprocess.CompletedProcess(args, 77, output, b"")
    runner = object.__new__(Campaign)
    runner.root, runner.deadline, runner.store = tmp_path, 130.0, Store()
    runner.pool = SimpleNamespace(stopped=None)
    runner.task = SimpleNamespace(directed=SimpleNamespace(per_input_timeout_s=25, rss_limit_mb=512),
                                  triage=SimpleNamespace(replay_attempts=3, reproduce_timeout_s=600))
    runner.execute = lambda recipe, build, directory, args, name, timeout: execute(args, name, timeout)
    result = runner.replay({"target_class": "fuzz.Target"}, None, campaign, deadline=110.0)
    assert result["pending"] == 1 and result["replayed"] == 1
    assert registered == ["com.code_intelligence.jazzer.api.FuzzerSecurityIssueHigh"]
    assert calls == [("/campaign/crashes/crash-z", 10), ("/campaign/crashes/crash-z", 6),
                     ("/campaign/crashes/crash-z", 2)]
    first = list(calls)
    clock[0] = 100
    resumed = replay_module.replay(tmp_path, campaign, {"target_class": "fuzz.Target"}, runner.store, execute,
        attempts=3, timeout_s=60, deadline=130, retry_all=False)
    assert resumed["pending"] == 0 and resumed["replayed"] == 1
    assert calls[:3] == first and all(name.endswith("crash-a") for name, _ in calls[3:])
    assert registered[-1] == "java.lang.NumberFormatException"


def test_engine_hint_never_becomes_fault_evidence(tmp_path):
    campaign = tmp_path / "campaign"
    (campaign / "crashes").mkdir(parents=True)
    (campaign / "crashes/crash-a").write_bytes(b"input")
    (campaign / "fuzzer.log").write_text("== Java Exception: com.code_intelligence.jazzer.api.FuzzerSecurityIssueCritical\n"
        "Test unit written to /campaign/crashes/crash-a\n")
    def execute(args, name, timeout):
        (campaign / name).write_bytes(b"successful ordinary exit\n")
        return subprocess.CompletedProcess(args, 0, b"successful ordinary exit\n", b"")
    result = replay_module.replay(tmp_path, campaign, {"target_class": "fuzz.Target"}, None, execute,
                                  attempts=2, timeout_s=30)
    assert result["pending"] == 0
    assert result["records"][0]["status"] == "not_reproduced"
    assert result["records"][0]["fault"] is None


def test_stackless_exception_is_retained_without_a_fabricated_signature(tmp_path):
    campaign = tmp_path / "campaign"
    (campaign / "crashes").mkdir(parents=True)
    (campaign / "crashes/crash-a").write_bytes(b"input")
    output = b"== Java Exception: library.StacklessException\n\tat library.Parser.parse(Unknown Source)\n"
    calls = []
    def execute(args, name, timeout):
        calls.append(name)
        (campaign / name).write_bytes(output)
        return subprocess.CompletedProcess(args, 77, output, b"")
    result = replay_module.replay(tmp_path, campaign, {"target_class": "fuzz.Target"}, None, execute,
                                 attempts=3, timeout_s=30)
    item = result["records"][0]
    assert result["pending"] == 0 and item["status"] == "unclassified_fault"
    assert item["fault"] is None and not item["stable_replay"] and not item["reportable"]
    assert [row["class"] for row in item["unclassified_exceptions"]] == ["library.StacklessException"] * 3
    assert replay_module.complete(item, campaign, 3)
    old = {k: v for k, v in item.items() if k != "unclassified_exceptions"}
    old["status"] = "not_reproduced"
    old["replays"] = [{k: v for k, v in row.items() if k != "unclassified_exception"} for row in old["replays"]]
    save(campaign / "findings.json", [old])
    upgraded = replay_module.replay(tmp_path, campaign, {"target_class": "fuzz.Target"}, None, execute,
                                    attempts=3, timeout_s=30, retry_all=False)
    assert len(calls) == 3 and upgraded["records"][0] == item
    assert unclassified_exception(output.decode(), 0) is None
    assert unclassified_exception(output.decode(), 124) is None
    item["replays"][0]["unclassified_exception"]["class"] = "invented"
    assert not replay_module.complete(item, campaign, 3)


@pytest.mark.docker
def test_real_netty_stackless_replays_are_reclassified_from_intact_logs(tmp_path):
    selected = os.environ.get("FBV3_TEST_JVM_STACKLESS_RUN")
    if not selected:
        pytest.skip("set a retained Netty run containing stackless Java exceptions")
    from fbv3.jvm.recovery import accepted_campaign
    previous = Path(selected).resolve()
    old, runtime, identity = accepted_campaign(previous)
    task = json.loads((previous / "task.json").read_text())
    candidates = [item for item in replay_module.records(old) if item["status"] == "not_reproduced"
        and all(unclassified_exception((old / row["path"]).read_text(errors="replace"), row["exit_code"])
                for row in item["replays"])]
    assert candidates
    campaign = tmp_path / "campaign"
    (campaign / "crashes").mkdir(parents=True)
    inputs = replay_module.artifacts(old)
    copied = []
    for item in candidates:
        source = inputs[item["input_sha256"]]
        destination = campaign / "crashes" / source.name
        shutil.copy2(source, destination)
        assert digest(destination) == item["input_sha256"]
        for row in item["replays"]:
            shutil.copy2(old / row["path"], campaign / row["path"])
            assert digest(campaign / row["path"]) == row["sha256"]
        copied.append({**item, "input": str(destination.relative_to(tmp_path))})
    save(campaign / "findings.json", copied)
    result = replay_module.replay(tmp_path, campaign, runtime["recipe"], None,
        lambda *args: pytest.fail("intact completed logs were unnecessarily executed again"),
        attempts=task["triage"]["replay_attempts"], timeout_s=120, retry_all=False)
    assert result["pending"] == 0 and len(result["records"]) == len(candidates)
    assert all(row["status"] == "unclassified_fault" and not row["stable_replay"] for row in result["records"])
    assert all(replay_module.complete(row, campaign, task["triage"]["replay_attempts"],
        runtime["recipe"]["target_class"], fault_format(runtime["recipe"])) for row in result["records"])
    save(tmp_path / "control.json", {"source": json.loads((previous / "results/source.json").read_text()),
        "runtime_sha256": identity, "previous_status": "not_reproduced", "reclassified": result})


def test_repeated_engine_resource_limit_is_retained_without_crash_promotion(tmp_path):
    campaign = tmp_path / "campaign"
    (campaign / "crashes").mkdir(parents=True)
    (campaign / "crashes/timeout-a").write_bytes(b"input")
    def execute(args, name, timeout):
        output = b"SUMMARY: libFuzzer: timeout\n"
        (campaign / name).write_bytes(output)
        return subprocess.CompletedProcess(args, 70, output, b"")
    result = replay_module.replay(tmp_path, campaign, {"target_class": "fuzz.Target"}, None, execute,
                                  attempts=2, timeout_s=30)
    item = result["records"][0]
    assert result["pending"] == 0 and result["replayed"] == 1
    assert item["status"] == "resource_limit" and item["resource_verdict"] == "timeout"
    assert item["fault"] is None and not item["stable_replay"] and not item["reportable"]
    item["resource_verdict"] = "out-of-memory"
    assert not replay_module.complete(item, campaign, 2)


def test_saved_input_does_not_hide_a_later_engine_start_failure(tmp_path):
    (tmp_path / "crashes").mkdir()
    old = tmp_path / "crashes/timeout-abc"
    old.write_bytes(b"old input")
    assert replay_module.recorded_artifact(tmp_path, "ERROR: could not load target class\n") is None
    assert replay_module.recorded_artifact(tmp_path, "Test unit written to /campaign/crashes/timeout-abc\n") == old
    assert replay_module.recorded_artifact(tmp_path, "Test unit written to /campaign/crashes/timeout-missing\n") is None


def test_partial_replay_reuses_only_intact_distinct_completed_logs(tmp_path):
    campaign = tmp_path / "campaign"
    (campaign / "crashes").mkdir(parents=True)
    artifact = campaign / "crashes/timeout-a"
    artifact.write_bytes(b"original resource input")
    sha = digest(artifact)
    calls = []
    def execute(args, name, timeout):
        calls.append(name)
        code = 124 if len(calls) == 2 else 70
        output = b"execution interrupted\n" if code == 124 else b"SUMMARY: libFuzzer: timeout\n"
        (campaign / name).write_bytes(output)
        return subprocess.CompletedProcess(args, code, output, b"")
    first = replay_module.replay(tmp_path, campaign, {"target_class": "fuzz.Target"}, None, execute,
        attempts=3, timeout_s=60)
    original = {row["path"]: (campaign / row["path"]).read_bytes() for row in first["records"][0]["replays"]}
    assert first["pending"] == 1 and len(calls) == 2
    second = replay_module.replay(tmp_path, campaign, {"target_class": "fuzz.Target"}, None, execute,
        attempts=3, timeout_s=60, retry_all=False)
    assert second["pending"] == 0 and len(calls) == 4
    assert second["records"][0]["status"] == "resource_limit"
    assert second["records"][0]["replays"][0] == first["records"][0]["replays"][0]
    assert calls[2] == f"replay-{sha}-1-retry-1.log"
    assert all((campaign / name).read_bytes() == data for name, data in original.items())
    saved = second["records"][0]
    saved["replays"][1] = dict(saved["replays"][0])
    (campaign / "findings.json").write_text(json.dumps([saved]))
    assert not replay_module.complete(saved, campaign, 3, "fuzz.Target")
    third = replay_module.replay(tmp_path, campaign, {"target_class": "fuzz.Target"}, None, execute,
        attempts=3, timeout_s=60, retry_all=False)
    assert third["pending"] == 0 and len(calls) == 6
    assert len({row["path"] for row in third["records"][0]["replays"]}) == 3
    # A changed first log invalidates the entire completed prefix.
    (campaign / third["records"][0]["replays"][0]["path"]).write_bytes(b"changed bytes")
    fourth = replay_module.replay(tmp_path, campaign, {"target_class": "fuzz.Target"}, None, execute,
        attempts=3, timeout_s=60, retry_all=False)
    assert fourth["pending"] == 0 and len(calls) == 9


def test_unused_review_reserve_finishes_replays_until_first_stable_crash(monkeypatch):
    from fbv3.jvm import runner as runner_module
    monkeypatch.setattr(runner_module.time, "monotonic", lambda: 100)
    calls, events, crashes = [], [], []
    runner = object.__new__(Campaign)
    runner.deadline = 400
    runner.task = SimpleNamespace(triage=SimpleNamespace(reuse_completed_replays=True))
    runner.store = SimpleNamespace(crashes=lambda group: crashes,
                                   emit=lambda event, **kw: events.append((event, kw)))
    def invoke(recipe, build, campaign, **kw):
        calls.append(kw)
        if len(calls) == 1:
            return {"pending": 2, "attempted": 3, "replayed": 1, "records": []}
        assert not kw["stop_when"]()
        crashes.append("stable")
        assert kw["stop_when"]()
        return {"pending": 1, "attempted": 1, "replayed": 1, "records": ["retained"]}
    runner.replay = invoke
    result = runner.collect_replays({}, None, None, 180)
    assert calls[0] == {"deadline": 220, "retry_all": False}
    assert calls[1]["deadline"] == 370 and calls[1]["retry_all"] is False
    assert result == {"pending": 1, "attempted": 4, "replayed": 2, "records": ["retained"]}
    assert events == [("jvm_replay_reserve_reclaimed", {"pending": 2})]
    calls.clear()
    runner.collect_replays({}, None, None, 180)
    assert len(calls) == 1


def test_completed_triage_returns_unused_time_and_reviews_only_new_groups(monkeypatch):
    from fbv3.jvm import runner as runner_module
    monkeypatch.setattr(runner_module.time, "monotonic", lambda: 100)
    calls, reviews, events = [], [], []
    crashes = [{"signature": "previous"}]
    runner = object.__new__(Campaign)
    runner.deadline = 400
    runner.pool = SimpleNamespace(stopped=SimpleNamespace(is_set=lambda: False))
    runner.store = SimpleNamespace(crashes=lambda group: crashes,
        emit=lambda event, **kw: events.append((event, kw)), working=lambda *args, **kw: nullcontext())
    def invoke(recipe, build, campaign, **kw):
        calls.append(kw)
        assert kw["deadline"] == 370 and kw["retry_all"] is False and not kw["stop_when"]()
        if len(calls) == 1:
            crashes.append({"signature": "new"})
            assert kw["stop_when"]()
            return {"pending": 1, "attempted": 1, "replayed": 1, "records": ["old", "new"]}
        return {"pending": 0, "attempted": 1, "replayed": 1, "records": ["old", "new", "last"]}
    runner.replay = invoke
    def review():
        reviews.append(list(crashes))
        return True
    result = runner.reclaim_replay_reserve({}, None, None,
        {"pending": 2, "attempted": 10, "replayed": 9, "records": ["old"]}, review)
    assert result == {"pending": 0, "attempted": 12, "replayed": 11, "records": ["old", "new", "last"]}
    assert len(calls) == 2 and len(reviews) == 1 and len(events) == 2


def test_unused_triage_time_does_not_spin_on_uncompleted_replays(monkeypatch):
    from fbv3.jvm import runner as runner_module
    monkeypatch.setattr(runner_module.time, "monotonic", lambda: 100)
    calls = []
    runner = object.__new__(Campaign)
    runner.deadline = 400
    runner.pool = SimpleNamespace(stopped=SimpleNamespace(is_set=lambda: False))
    runner.store = SimpleNamespace(crashes=lambda group: [], emit=lambda *args, **kw: None,
                                   working=lambda *args, **kw: nullcontext())
    def invoke(*args, **kwargs):
        calls.append(kwargs)
        return {"pending": 1, "attempted": 1, "replayed": 0, "records": []}
    runner.replay = invoke
    result = runner.reclaim_replay_reserve({}, None, None,
        {"pending": 1, "attempted": 1, "replayed": 0, "records": []}, lambda: pytest.fail("no new group"))
    assert len(calls) == 1 and result["pending"] == 1
    runner.deadline = 130
    assert runner.reclaim_replay_reserve({}, None, None, result) is result
    assert len(calls) == 1


@pytest.mark.docker
def test_real_netty_unused_review_time_finishes_retained_replays(tmp_path):
    selected = os.environ.get("FBV3_TEST_JVM_REPLAY_RESERVE_RUN")
    if not selected:
        pytest.skip("set the completed Netty scan with deferred replay inputs")
    from fbv3.config import Task
    from fbv3.jvm.evidence import bundle_manifest
    from fbv3.jvm.recovery import accepted_campaign
    previous = Path(selected).resolve()
    old, runtime, identity = accepted_campaign(previous)
    prior = json.loads((previous / "results/jvm.json").read_text())["replay_summary"]
    assert prior["pending"] > 0
    data = json.loads((previous / "task.json").read_text())
    data.update(name="retained-replay-reserve-control", output=str(tmp_path), parent_run_id="", parent_run_dir="")
    subject = Campaign(Task.from_dict(data), tmp_path, runtime["image"], time.monotonic() + 180)
    campaign = subject.ws.path("fuzz/jvm/1")
    (campaign / "crashes").mkdir(parents=True)
    save(tmp_path / "lg/jvm/jvm-runtime.json", runtime)
    build = previous / "builds/1"
    assert bundle_manifest(build / "out") == runtime["files"]
    for sha, path in replay_module.artifacts(old).items():
        destination = campaign / "crashes" / path.name
        shutil.copy2(path, destination)
        assert digest(destination) == sha
    copied = []
    for item in replay_module.records(old):
        for row in item["replays"]:
            shutil.copy2(old / row["path"], campaign / row["path"])
            assert digest(campaign / row["path"]) == row["sha256"]
        source = replay_module.artifacts(campaign)[item["input_sha256"]]
        copied.append({**item, "input": str(source.relative_to(tmp_path))})
    save(campaign / "findings.json", copied)
    actual_execute, calls = subject.execute, []
    def execute(*args, **kwargs):
        calls.append(args[4])
        return actual_execute(*args, **kwargs)
    subject.execute = execute
    try:
        initial = subject.replay(runtime["recipe"], build, campaign,
                                 deadline=time.monotonic() - 1, retry_all=False)
        assert not calls and initial["pending"] >= prior["pending"]
        started = time.monotonic()
        result = subject.reclaim_replay_reserve(runtime["recipe"], build, campaign, initial,
            lambda: pytest.fail("a new crash group requires a separate real triage"))
        assert result["pending"] == 0 and calls
        assert len(subject.store.crashes("jvm")) == 1
        save(tmp_path / "control.json", {"source": json.loads((previous / "results/source.json").read_text()),
            "runtime_sha256": identity, "original_replay_summary": prior,
            "initial_pending_after_log_revalidation": initial["pending"],
            "new_executions": len(calls), "seconds": time.monotonic() - started,
            "result": result, "crash_groups": len(subject.store.crashes("jvm"))})
    finally:
        subject.store.close()
