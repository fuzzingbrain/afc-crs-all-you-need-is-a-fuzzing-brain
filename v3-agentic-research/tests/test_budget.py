import subprocess
import threading

import pytest

from fbv3 import budget
from fbv3.sandbox import workspace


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
    assert calls[-1][0] == ["docker", "rm", "-f", "owned"]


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
    assert calls[-1] == ["docker", "rm", "-f", "owned"]
