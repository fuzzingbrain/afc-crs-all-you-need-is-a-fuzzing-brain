import os
import subprocess
import sys
from pathlib import Path

import pytest

from fbv3.common.config import ConfigError
from fbv3.common.locks import file_lock, run_lock, lock_held


def test_second_process_cannot_edit_the_same_run_and_exit_releases_lock(tmp_path):
    lock = tmp_path / "edit.lock"
    code = ("import sys,time; from pathlib import Path; from fbv3.common.locks import file_lock; "
            "ctx=file_lock(Path(sys.argv[1]), 'worker'); ctx.__enter__(); "
            "print('locked', flush=True); time.sleep(15)")
    env = {**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1])}
    process = subprocess.Popen([sys.executable, "-c", code, str(lock)],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
    try:
        assert process.stdout.readline().strip() == "locked"
        before = lock.read_bytes()
        assert lock_held(lock) is True
        assert lock.read_bytes() == before
        with pytest.raises(ConfigError, match="another operation"):
            with file_lock(lock, "second editor"):
                pytest.fail("overlapping writer acquired the lock")
    finally:
        process.terminate()
        process.communicate(timeout=10)
    with file_lock(lock, "after crash"):
        assert lock.is_file()
    assert lock.is_file()
    assert lock_held(lock) is False


def test_run_lock_does_not_create_an_unknown_run(tmp_path):
    assert lock_held(tmp_path / "absent" / "edit.lock") is False
    with pytest.raises(ConfigError, match="no run found"):
        with run_lock(tmp_path / "absent", "triage"):
            pass
    assert not (tmp_path / "absent").exists()


def test_recovery_can_wait_for_the_actual_owner_to_release_its_lock(tmp_path):
    (tmp_path / "fbv3.sqlite").touch()
    lock = tmp_path / ".fbv3-edit.lock"
    code = ("import sys,time; from pathlib import Path; from fbv3.common.locks import file_lock; "
            "ctx=file_lock(Path(sys.argv[1]), 'worker'); ctx.__enter__(); "
            "print('locked', flush=True); sys.stdin.readline(); time.sleep(.1); ctx.__exit__(None,None,None)")
    env = {**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1])}
    process = subprocess.Popen([sys.executable, "-c", code, str(lock)], stdin=subprocess.PIPE,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
    try:
        assert process.stdout.readline().strip() == "locked"
        with pytest.raises(ConfigError, match="another operation"):
            with run_lock(tmp_path, "recover", wait_s=.05):
                pytest.fail("recovery overlapped the active writer")
        process.stdin.write("release\n")
        process.stdin.flush()
        with run_lock(tmp_path, "recover", wait_s=2):
            assert lock_held(lock) is True
        assert process.wait(timeout=5) == 0
    finally:
        if process.poll() is None:
            process.terminate()
        process.communicate(timeout=10)
