import json
import csv
import subprocess
from pathlib import Path

import pytest

from fbv3 import cli
from fbv3.triage import minimize, triage
from fbv3.common.config import ConfigError
from test_replay import TRACE, saved_report


def runner(monkeypatch, *, candidate=b"x", fail_replay=False):
    calls = []
    monkeypatch.setattr(triage, "resolve_image", lambda *a, **k: {"reference": "image-id"})
    monkeypatch.setattr(minimize.docker, "kill_run_containers", lambda value: 0)
    def replay(**kw):
        calls.append(kw["artifact"])
        trace = TRACE.replace(":42:3", ":43:3") if fail_replay and len(calls) > 1 else TRACE
        return trace, 1
    def execute(argv, **kwargs):
        assert "-minimize_crash=1" in argv and "--network" in argv
        mount = next(arg for arg in argv if arg.endswith(",target=/minimized"))
        fields = dict(field.split("=", 1) for field in next(csv.reader([mount])) if "=" in field)
        (Path(fields["source"]) / "candidate.bin").write_bytes(candidate)
        return subprocess.CompletedProcess(argv, 0, b"", b"minimized")
    monkeypatch.setattr(minimize, "reproduce", replay)
    monkeypatch.setattr(minimize.docker, "run_container", execute)
    return calls


def test_minimizer_preserves_original_and_requires_three_matching_replays(tmp_path, monkeypatch, capsys):
    root, finding, _ = saved_report(tmp_path)
    calls = runner(monkeypatch)
    output = tmp_path / "smaller"
    assert cli.main(["minimize", str(root), "--timeout", "10s", "-o", str(output), "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["reduced"] and result["matched"] and not result["production_verified"]
    assert len(calls) == 4
    assert (output / "original.bin").read_bytes() == (finding / "crash_input.bin").read_bytes() == b"input"
    assert (output / "minimized.bin").read_bytes() == b"x"
    assert (output / "candidate-replay-3.log").is_file()
    with pytest.raises(ConfigError, match="already exists"):
        minimize.minimize_report(root, output=output)


def test_minimizer_retains_but_does_not_accept_a_different_fault(tmp_path, monkeypatch):
    root, _, _ = saved_report(tmp_path)
    runner(monkeypatch, fail_replay=True)
    result = minimize.minimize_report(root, output=tmp_path / "smaller")
    assert not result["matched"] and not result["reduced"]
    assert (tmp_path / "smaller/candidate.bin").read_bytes() == b"x"
    assert not (tmp_path / "smaller/minimized.bin").exists()


def test_no_smaller_input_is_reported_without_claiming_reproduction(tmp_path, monkeypatch):
    root, _, _ = saved_report(tmp_path)
    calls = runner(monkeypatch, candidate=b"input")
    result = minimize.minimize_report(root, output=tmp_path / "smaller")
    assert not result["reduced"] and len(calls) == 1
    assert "No smaller" in result["reason"]


@pytest.mark.parametrize("failed_attempt", [1, 2])
def test_incomplete_replays_keep_inputs_and_explain_the_interruption(tmp_path, monkeypatch, failed_attempt):
    root, _, _ = saved_report(tmp_path)
    runner(monkeypatch)
    calls = []
    def replay(**kw):
        calls.append(kw["artifact"])
        return ("Killed", 137) if len(calls) == failed_attempt else (TRACE, 1)
    monkeypatch.setattr(minimize, "reproduce", replay)
    out = tmp_path / "smaller"
    result = minimize.minimize_report(root, output=out)
    assert not result["reduced"] and "did not complete" in result["reason"]
    assert "resource limit" in result["incomplete_reason"]
    assert (out / "original.bin").read_bytes() == b"input"
    assert (out / "candidate.bin").is_file() == (failed_attempt > 1)


def test_minimized_replays_must_keep_identical_top_frames(tmp_path, monkeypatch):
    root, _, _ = saved_report(tmp_path)
    runner(monkeypatch)
    counter = 0
    def replay(**kw):
        nonlocal counter
        counter += 1
        caller = "first" if counter < 3 else "second"
        return TRACE + f"    #1 0x456 in {caller} /src/caller.c:15:1\n", 1
    monkeypatch.setattr(minimize, "reproduce", replay)
    result = minimize.minimize_report(root, output=tmp_path / "smaller")
    assert not result["reduced"] and len(result["attempts"]) == 2
    assert result["attempts"][0]["matched"] and not result["attempts"][1]["matched"]


def test_whole_budget_keeps_unverified_candidate_and_stops_before_more_replays(tmp_path, monkeypatch):
    from fbv3.common import time_limit
    root, _, _ = saved_report(tmp_path)
    runner(monkeypatch)
    clock = [0.0]
    monkeypatch.setattr(time_limit.time, "monotonic", lambda: clock[0])
    execute = minimize.docker.run_container
    def replay(**kw):
        assert kw["timeout_s"] <= 6
        clock[0] += 2
        return TRACE, 1
    def bounded(argv, **kwargs):
        assert kwargs["timeout"] == 4 and "-max_total_time=4" in argv
        result = execute(argv, **kwargs)
        clock[0] += 4
        return result
    monkeypatch.setattr(minimize, "reproduce", replay)
    monkeypatch.setattr(minimize.docker, "run_container", bounded)
    out = tmp_path / "expired"
    with pytest.raises(time_limit.TimeLimitReached):
        minimize.minimize_report(root, time_limit_s=6, output=out)
    result = json.loads((out / "minimization.json").read_text())
    assert not result["reduced"] and result["attempts"] == [] and "time limit" in result["error"]
    assert (out / "candidate.bin").read_bytes() == b"x"
    assert not (out / "minimized.bin").exists()
