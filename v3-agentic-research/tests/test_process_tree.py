import os
import json
from pathlib import Path
import subprocess
import sys
import signal
import threading
import time

import pytest

from fbv3.common import time_limit


def alive(pid):
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes
        api = ctypes.WinDLL("kernel32", use_last_error=True)
        api.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
        api.OpenProcess.restype = wintypes.HANDLE
        api.WaitForSingleObject.argtypes = (wintypes.HANDLE, wintypes.DWORD)
        api.WaitForSingleObject.restype = wintypes.DWORD
        api.CloseHandle.argtypes = (wintypes.HANDLE,)
        handle = api.OpenProcess(0x00100000, False, pid)  # SYNCHRONIZE
        if not handle:
            return False
        try:
            return api.WaitForSingleObject(handle, 0) == 258  # WAIT_TIMEOUT
        finally:
            api.CloseHandle(handle)
    try:
        stat = Path(f"/proc/{pid}/stat")
        if stat.exists() and stat.read_text().rsplit(")", 1)[1].split()[0] == "Z":
            return False
        if not Path("/proc").is_dir():
            state = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True, timeout=3)
            if not state.stdout.strip() or state.stdout.strip().startswith("Z"):
                return False
        os.kill(pid, 0)
        return True
    except (FileNotFoundError, ProcessLookupError):
        return False


@pytest.mark.parametrize("orphan", [False, True])
def test_cancellation_reaps_descendants_even_after_the_parent_exits(tmp_path, orphan):
    child_pid = tmp_path / "child.pid"
    parent_pid = tmp_path / "parent.pid"
    stopped = threading.Event()
    cancelled = []
    code = ("import os,subprocess,sys,time; from pathlib import Path; "
            "p=subprocess.Popen([sys.executable,'-c','import time; time.sleep(5)']); "
            "print('started',flush=True); print('diagnostic',file=sys.stderr,flush=True); "
            "Path(sys.argv[2]).write_text(str(os.getpid())); Path(sys.argv[1]).write_text(str(p.pid)); "
            + ("" if orphan else "time.sleep(5)"))
    def cancel_after_start():
        deadline = time.monotonic() + 6
        while not child_pid.exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        if orphan and parent_pid.exists():
            pid = int(parent_pid.read_text())
            while alive(pid) and time.monotonic() < deadline:
                time.sleep(0.01)
        cancelled.append(time.monotonic())
        stopped.set()
    thread = threading.Thread(target=cancel_after_start)
    thread.start()
    try:
        with pytest.raises(time_limit.TimeLimitReached) as caught:
            time_limit.run_process([sys.executable, "-u", "-c", code, str(child_pid), str(parent_pid)], timeout=8, stopped=stopped)
        assert time.monotonic() - cancelled[0] < 2.5
        assert caught.value.stdout.splitlines() == [b"started"]
        assert caught.value.stderr.splitlines() == [b"diagnostic"]
    finally:
        thread.join(timeout=7)
    pid = int(child_pid.read_text())
    deadline = time.monotonic() + 2
    while alive(pid) and time.monotonic() < deadline:
        time.sleep(0.02)
    assert not alive(pid), "cancelled operation left its child running"


def test_completed_process_preserves_arguments_text_and_exit_status():
    argv = [sys.executable, "-c", "import sys; print(sys.argv[1]); sys.exit(7)", "space and \"quote\""]
    result = time_limit.run_process(argv, timeout=10, text=True)
    assert result.args == argv and result.returncode == 7
    assert result.stdout.splitlines() == ['space and "quote"'] and not result.stderr


@pytest.mark.skipif(os.name == "nt", reason="POSIX interruption of the independent acceptance runner")
def test_interrupting_an_acceptance_command_stops_its_real_process_group(tmp_path):
    marker = tmp_path / "owned.json"
    child = ("import json,os,subprocess,sys,time; from pathlib import Path; "
             "p=subprocess.Popen([sys.executable,'-c','import time; time.sleep(20)']); "
             "Path(sys.argv[1]).write_text(json.dumps([os.getpid(),p.pid])); time.sleep(20)")
    driver = '''import os,signal,sys,threading,time
from pathlib import Path
sys.path.insert(0,sys.argv[1])
from business_helpers import run_cli
def interrupt():
    deadline=time.monotonic()+10
    while not Path(sys.argv[2]).exists() and time.monotonic()<deadline:
        time.sleep(0.01)
    os.kill(os.getpid(),signal.SIGINT)
threading.Thread(target=interrupt,daemon=True).start()
try:
    run_cli('-u','-c',sys.argv[3],sys.argv[2],prefix=[sys.executable],timeout=30)
except KeyboardInterrupt:
    pass
'''
    other = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(20)"])
    owned = []
    try:
        result = subprocess.run([sys.executable, "-c", driver, str(Path(__file__).parent), str(marker), child],
                                capture_output=True, text=True, timeout=15)
        assert result.returncode == 0, result.stderr
        owned = json.loads(marker.read_text())
        deadline = time.monotonic() + 2
        while any(alive(pid) for pid in owned) and time.monotonic() < deadline:
            time.sleep(0.02)
        assert not any(alive(pid) for pid in owned), "interrupted acceptance left a CLI process running"
        assert other.poll() is None
    finally:
        if marker.is_file():
            owned = json.loads(marker.read_text())
        if owned:
            try:
                os.killpg(owned[0], signal.SIGKILL)
            except ProcessLookupError:
                pass
        other.kill()
        other.wait(timeout=5)


@pytest.mark.skipif(os.name != "nt", reason="Windows Job Object ownership")
def test_windows_job_does_not_stop_an_unrelated_process():
    other = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(10)"])
    try:
        with pytest.raises(subprocess.TimeoutExpired):
            time_limit.run_process([sys.executable, "-c", "import time; time.sleep(10)"], timeout=0.5)
        assert other.poll() is None
    finally:
        other.kill()
        other.wait(timeout=5)


@pytest.mark.skipif(os.name != "nt", reason="Windows Job Object startup ordering")
def test_windows_target_cannot_start_before_job_assignment(tmp_path, monkeypatch):
    from fbv3.common import windows_job
    marker = tmp_path / "started"
    assign = windows_job.Job.assign
    def checked_assign(self, pid):
        time.sleep(0.1)
        assert not marker.exists()
        assign(self, pid)
    monkeypatch.setattr(windows_job.Job, "assign", checked_assign)
    result = time_limit.run_process([sys.executable, "-c",
        "import sys; from pathlib import Path; Path(sys.argv[1]).write_text('started')", str(marker)], timeout=10)
    assert result.returncode == 0 and marker.read_text() == "started"
