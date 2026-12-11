import subprocess
import threading
import sys
import time
import os
from pathlib import Path

import pytest

from fbv3 import budget
from fbv3.sandbox import workspace


def test_stopping_a_subprocess_removes_its_isolated_children(tmp_path):
    if os.name == "nt" or not Path("/proc").is_dir():
        pytest.skip("Linux process-group ownership check")
    child_pid = tmp_path / "child.pid"
    stopped = threading.Event()
    code = ("import subprocess,sys,time; from pathlib import Path; "
            "p=subprocess.Popen([sys.executable,'-c','import time; time.sleep(30)']); "
            "Path(sys.argv[1]).write_text(str(p.pid)); time.sleep(30)")
    timer = threading.Timer(0.5, stopped.set)
    timer.start()
    try:
        with pytest.raises(budget.BudgetExpired):
            budget.run_process([sys.executable, "-c", code, str(child_pid)], timeout=5, stopped=stopped)
    finally:
        timer.cancel()
        timer.join()
    pid = int(child_pid.read_text())
    status = Path(f"/proc/{pid}/stat")
    for _ in range(20):
        try:
            state = status.read_text().rsplit(")", 1)[1].split()[0]
        except (FileNotFoundError, ProcessLookupError):
            break
        if state == "Z":
            break
        time.sleep(0.05)
    else:
        pytest.fail("cancelled process left its child running")


def test_remaining_budget_keeps_a_positive_subsecond_window(monkeypatch):
    monkeypatch.setattr(budget.time, "monotonic", lambda: 100.5)
    assert budget.remaining_timeout(30, 101) == 1
    assert budget.remaining_timeout(30, 110.5) == 10
    stopped = threading.Event()
    stopped.set()
    with pytest.raises(budget.BudgetExpired):
        budget.remaining_timeout(30, 110.5, stopped)
    with pytest.raises(budget.BudgetExpired):
        budget.remaining_timeout(30, 100)


@pytest.mark.parametrize("cancel", [False, True])
def test_interrupted_subprocess_retains_complete_partial_output(cancel):
    stopped = threading.Event()
    timer = threading.Timer(0.5, stopped.set)
    if cancel:
        timer.start()
    try:
        with pytest.raises(budget.BudgetExpired if cancel else subprocess.TimeoutExpired) as caught:
            budget.run_process([sys.executable, "-u", "-c",
                "import sys,time; print('started'); print('diagnostic',file=sys.stderr); time.sleep(30)"],
                timeout=5 if cancel else 0.5, stopped=stopped)
        assert caught.value.stdout == b"started\n" and caught.value.stderr == b"diagnostic\n"
    finally:
        if cancel:
            timer.cancel()
            timer.join()


def test_llvm_extraction_stops_and_cleans_its_labeled_container(tmp_path, monkeypatch):
    clock, calls = [100.0], []
    monkeypatch.setattr(budget.time, "monotonic", lambda: clock[0])
    def invoke(argv, **kwargs):
        calls.append((argv, kwargs["timeout"]))
        if argv[1] == "create":
            return subprocess.CompletedProcess(argv, 0, b"owned\n", b"")
        if argv[1] == "cp":
            clock[0] = 106
        return subprocess.CompletedProcess(argv, 0, b"", b"")
    monkeypatch.setattr(workspace.docker, "run", invoke)
    ws = workspace.Workspace(tmp_path / "ws", run_id="run1", deadline=105).layout()
    with pytest.raises(budget.BudgetExpired):
        ws.extract_llvm_tools("image")
    assert [call[0][1] for call in calls] == ["create", "cp", "rm"]
    assert "fbv3.run=run1" in calls[0][0] and "fbv3.kind=tools" in calls[0][0]
    assert calls[0][1] == calls[1][1] == 5
    assert calls[-1][0] == ["docker", "rm", "-f", "-v", "owned"]


def test_interrupted_image_source_copy_never_publishes_partial_source(tmp_path, monkeypatch):
    clock, calls = [100.0], []
    monkeypatch.setattr(budget.time, "monotonic", lambda: clock[0])
    def invoke(argv, **kwargs):
        calls.append(argv)
        if argv[1] == "create":
            return subprocess.CompletedProcess(argv, 0, b"owned\n", b"")
        if argv[1] == "cp":
            from pathlib import Path
            (Path(argv[-1]) / "partial.c").write_text("partial")
            clock[0] = 106
        return subprocess.CompletedProcess(argv, 0, b"", b"")
    monkeypatch.setattr(workspace.docker, "run", invoke)
    ws = workspace.Workspace(tmp_path / "ws", run_id="run1", deadline=105).layout()
    with pytest.raises(budget.BudgetExpired):
        ws.extract_source("image")
    assert not list(ws.path("src").iterdir())
    assert not list(ws.root.glob(".source-image-*"))
    assert calls[-1] == ["docker", "rm", "-f", "-v", "owned"]


def test_missing_matching_llvm_tool_does_not_publish_a_partial_toolset(tmp_path, monkeypatch):
    calls = []
    def invoke(argv, **kwargs):
        calls.append(argv)
        if argv[1] == "create":
            return subprocess.CompletedProcess(argv, 0, b"owned\n", b"")
        if argv[1] == "cp":
            if argv[-2].endswith("llvm-profdata"):
                return subprocess.CompletedProcess(argv, 1, b"", b"file not found")
            Path(argv[-1]).write_bytes(b"complete tool")
        return subprocess.CompletedProcess(argv, 0, b"", b"")
    monkeypatch.setattr(workspace.docker, "run", invoke)
    ws = workspace.Workspace(tmp_path / "ws", run_id="run1").layout()
    with pytest.raises(RuntimeError, match="llvm-profdata.*file not found"):
        ws.extract_llvm_tools("selected-builder")
    assert not list(ws.path("out/llvm").iterdir())
    assert not list(ws.path("out").glob(".llvm-*"))
    assert calls[-1] == ["docker", "rm", "-f", "-v", "owned"]
