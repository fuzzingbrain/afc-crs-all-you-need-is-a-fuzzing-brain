import json
import hashlib
import subprocess
import time

import pytest

from fbv3.config import ConfigError
from fbv3.jvm.fuzzing import MAX_INPUT, input_limit, run


def test_jvm_input_limit_honors_explicit_choice_and_large_initial_seed():
    assert input_limit(0, 12) == 4096
    assert input_limit(0, 9000) == 9000
    assert input_limit(1024, 9000) == 1024
    with pytest.raises(ConfigError, match="input-size"):
        input_limit(0, MAX_INPUT + 1)


def test_later_seed_restarts_only_owned_execution_and_keeps_dedup_tokens(tmp_path):
    (tmp_path / "corpus").mkdir()
    (tmp_path / "corpus/ordinary").write_bytes(b"a")
    calls = []
    def execute(args, name, timeout, stopped):
        calls.append(args)
        if len(calls) == 1:
            (tmp_path / "corpus/late").write_bytes(b"x" * 9000)
            while not stopped.is_set():
                time.sleep(.01)
            code, output = 124, b"DEDUP_TOKEN: 0123456789abcdef\n[stopped or timed out]\n"
        else:
            code, output = 0, b"completed second execution\n"
        (tmp_path / name).write_bytes(output)
        return subprocess.CompletedProcess(args, code, output, b"")
    events = []
    result = run(tmp_path, execute, ["--keep_going=2"], duration=30, configured_max_len=0, max_crashes=2,
                 on_event=lambda **value: events.append(value))
    assert result.returncode == 0 and len(calls) == 2
    assert "-max_len=4096" in calls[0] and "-max_len=9000" in calls[1]
    assert "--ignore=0123456789abcdef" in calls[1]
    assert events[0]["previous_limit"] == 4096 and events[0]["input_limit"] == 9000
    receipt = json.loads((tmp_path / "fuzzer-segments.json").read_text())
    assert [item["exit_code"] for item in receipt["segments"]] == [124, 0]
    assert (tmp_path / "fuzzer.log").read_bytes().endswith(b"completed second execution\n")


def test_resource_restart_keeps_the_original_seed_and_does_not_loop_on_it(tmp_path):
    (tmp_path / "corpus").mkdir()
    (tmp_path / "crashes").mkdir()
    (tmp_path / "corpus/good").write_bytes(b"abc")
    (tmp_path / "corpus/fatal").write_bytes(b"fatal")
    artifact = tmp_path / "crashes/timeout-abc"
    artifact.write_bytes(b"fatal")
    calls = []
    def execute(args, name, timeout, stopped):
        calls.append(args)
        if len(calls) == 2:
            assert "/campaign/fuzzer-inputs" in args
            assert {p.read_bytes() for p in (tmp_path / "fuzzer-inputs").iterdir()} == {b"abc"}
            (tmp_path / "fuzzer-inputs/discovered").write_bytes(b"new")
        output = b"Test unit written to /campaign/crashes/timeout-abc\nSUMMARY: libFuzzer: timeout\n"
        (tmp_path / name).write_bytes(output)
        return subprocess.CompletedProcess(args, 70, output, b"")
    events = []
    result = run(tmp_path, execute, ["/campaign/corpus"], duration=60,
                 configured_max_len=0, max_crashes=20, on_resource=lambda **value: events.append(value))
    assert result.returncode == 70 and len(calls) == 2 and len(events) == 1
    assert (tmp_path / "corpus/fatal").read_bytes() == b"fatal"
    assert b"new" in [p.read_bytes() for p in (tmp_path / "corpus").iterdir()]
    receipt = json.loads((tmp_path / "fuzzer-segments.json").read_text())
    assert receipt["segments"][0]["restart_reason"] == "fatal resource input"
    assert receipt["segments"][0]["input_sha256"] == hashlib.sha256(b"fatal").hexdigest()
    assert receipt["segments"][1]["restart_reason"] == ""


def test_resource_restarts_share_the_distinct_failure_limit(tmp_path):
    (tmp_path / "corpus").mkdir()
    (tmp_path / "corpus/ordinary").write_bytes(b"abc")
    (tmp_path / "crashes").mkdir()
    calls = []
    def execute(args, name, timeout, stopped):
        calls.append(args)
        (tmp_path / "crashes" / ("timeout-" + str(len(calls)))).write_bytes(str(len(calls)).encode())
        output = f"Test unit written to /campaign/crashes/timeout-{len(calls)}\nSUMMARY: libFuzzer: timeout\n".encode()
        (tmp_path / name).write_bytes(output)
        return subprocess.CompletedProcess(args, 70, output, b"")
    run(tmp_path, execute, ["--keep_going=2", "/campaign/corpus"], duration=60,
        configured_max_len=0, max_crashes=2)
    assert len(calls) == 2
    assert "--keep_going=2" in calls[0] and "--keep_going=1" in calls[1]


@pytest.mark.parametrize("code,output", [(125, b"SUMMARY: libFuzzer: timeout\n"),
    (70, b"SUMMARY: libFuzzer: timeout\n"), (137, b"Test unit written to /campaign/crashes/timeout-abc\nSUMMARY: libFuzzer: timeout\n")])
def test_unidentified_or_interrupted_execution_does_not_restart(tmp_path, code, output):
    (tmp_path / "corpus").mkdir()
    (tmp_path / "crashes").mkdir()
    (tmp_path / "crashes/timeout-abc").write_bytes(b"old")
    calls = []
    def execute(args, name, timeout, stopped):
        calls.append(args)
        (tmp_path / name).write_bytes(output)
        return subprocess.CompletedProcess(args, code, output, b"")
    assert run(tmp_path, execute, ["/campaign/corpus"], duration=60,
               configured_max_len=0, max_crashes=20).returncode == code
    assert len(calls) == 1 and not (tmp_path / "fuzzer-inputs").exists()
