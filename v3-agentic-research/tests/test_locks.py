import os
import subprocess
import sys
from pathlib import Path

import pytest

from fbv3.config import ConfigError
from fbv3.locks import file_lock, run_lock


def test_second_process_cannot_edit_the_same_run_and_exit_releases_lock(tmp_path):
    lock = tmp_path / "edit.lock"
    code = ("import sys,time; from pathlib import Path; from fbv3.locks import file_lock; "
            "ctx=file_lock(Path(sys.argv[1]), 'worker'); ctx.__enter__(); "
            "print('locked', flush=True); time.sleep(15)")
    env = {**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1])}
    process = subprocess.Popen([sys.executable, "-c", code, str(lock)],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
    try:
        assert process.stdout.readline().strip() == "locked"
        with pytest.raises(ConfigError, match="another operation"):
            with file_lock(lock, "second editor"):
                pytest.fail("overlapping writer acquired the lock")
    finally:
        process.terminate()
        process.communicate(timeout=10)
    with file_lock(lock, "after crash"):
        assert lock.is_file()
    assert lock.is_file()


def test_run_lock_does_not_create_an_unknown_run(tmp_path):
    with pytest.raises(ConfigError, match="no run found"):
        with run_lock(tmp_path / "absent", "triage"):
            pass
    assert not (tmp_path / "absent").exists()
