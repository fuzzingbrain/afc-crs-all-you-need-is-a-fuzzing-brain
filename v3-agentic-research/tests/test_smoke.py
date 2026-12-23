"""The mandatory smoke run, executed as the real shell script against a scripted fuzzer."""

import os
import shutil
import subprocess

import pytest

from fbv3.harness.adversarial_probing import smoke

pytestmark = pytest.mark.skipif(not shutil.which("bash") or not shutil.which("timeout") or os.name == "nt",
                                reason="requires a POSIX shell and timeout")
LINES = "#2 INITED cov: 21 ft: 22 exec/s: 0\n#512 NEW cov: 118 ft: 140 exec/s 25600 rss: 35Mb\n"


def fuzzer(path, body):
    path.write_text("#!/bin/sh\n" + body)
    path.chmod(0o755)
    return path


def run(script, timeout):
    done = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=timeout)
    return done.returncode, done.stdout + done.stderr


def smoked(tmp_path, body, name="fuzz", seeds=None, seconds=5):
    seeds = seeds or tmp_path / "seeds"
    seeds.mkdir(exist_ok=True)
    return smoke.smoke(run, binary=str(fuzzer(tmp_path / name, body)), work_dir=str(tmp_path), seconds=seconds,
                       seeds=str(seeds), rss_limit_mb=512)


def test_counters_are_read_with_and_without_a_colon(tmp_path):
    result = smoked(tmp_path, f"printf '%s' '{LINES}'")
    assert (result["edges"], result["features"], result["exec_s"]) == (118, 140, 25600)
    assert result["infra"] == ""


def test_the_run_keeps_going_after_a_crash_and_keeps_its_input(tmp_path):
    result = smoked(tmp_path, 'for a in "$@"; do case $a in -artifact_prefix=*) printf x > "${a#*=}crash-1";; esac; done\n'
                              'printf "%s\\n" "$@"\nexit 1')
    assert "-ignore_crashes=1" in result["output_tail"] and "-max_total_time=5" in result["output_tail"]
    assert result["infra"] == ""  # a crash is the harness's own result, not a failed run
    assert os.listdir(result["crash_dir"]) == ["crash-1"]


@pytest.mark.parametrize("body,reason", [("exit 137", "killed"), ("exit 124", "killed")])
def test_a_killed_fuzzer_is_an_environment_failure(tmp_path, body, reason):
    assert reason in smoked(tmp_path, body)["infra"]


def test_a_failing_container_is_an_environment_failure():
    for text in ("Error: No such container: fbv3-ws-abc", "Cannot connect to the Docker daemon", "cut off"):
        result = smoke.smoke(lambda *a: (125, text), binary="/f", work_dir="/ws", seconds=5, seeds="/s", rss_limit_mb=1)
        assert result["infra"]


def test_seeds_are_copied_bounded_and_paths_survive_the_shell(tmp_path):
    seeds = tmp_path / "seeds '$(touch INJECTED)'"
    seeds.mkdir()
    (seeds / "valid").write_bytes(b"{}")
    (seeds / "link").symlink_to(seeds / "valid")
    with (seeds / "large").open("wb") as stream:
        stream.truncate(smoke.MAX_SEED_BYTES + 1)
    result = smoked(tmp_path, f"printf '%s' '{LINES}'", name="fuzz '$(touch INJECTED)' 中文", seeds=seeds)
    assert result["edges"] == 118 and os.listdir(result["corpus_dir"]) == ["valid"]
    assert not (tmp_path / "INJECTED").exists()
    assert (seeds / "large").stat().st_size == smoke.MAX_SEED_BYTES + 1
