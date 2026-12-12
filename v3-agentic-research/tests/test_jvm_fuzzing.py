import json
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
