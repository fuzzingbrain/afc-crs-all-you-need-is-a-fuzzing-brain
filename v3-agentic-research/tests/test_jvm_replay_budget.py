import subprocess
from types import SimpleNamespace

from fbv3 import budget
from fbv3.jvm import replay as replay_module
from fbv3.jvm.runner import Campaign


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
