"""A dead Docker client must not leave its foreground container running."""

import shutil
import subprocess
import csv
import os
import hashlib
import json
from pathlib import Path

import pytest

from fbv3.common.sandbox import docker


def test_sanitizer_profile_retains_the_pinned_moby_syscall_policy():
    # Independently recorded from Moby seccomp v0.3.0, commit
    # 4b8214fc4971e06172938a1f1554ccff6647ee80. The runtime may add only
    # ADDR_NO_RANDOMIZE to Linux/Linux32 and their ADDR_COMPAT_LAYOUT modes.
    profile = json.loads(Path(docker.__file__).with_name("msan-seccomp.json").read_text())
    extra = profile["syscalls"][-4:]
    assert extra == [{"names": ["personality"], "action": "SCMP_ACT_ALLOW",
                      "comment": "FBv3 modification: allow sanitizer ADDR_NO_RANDOMIZE initialization.",
                      "args": [{"index": 0, "value": value, "op": "SCMP_CMP_EQ"}]}
                     for value in (0x40000, 0x40008, 0x60000, 0x60008)]
    profile["syscalls"] = profile["syscalls"][:-4]
    original = json.dumps(profile, sort_keys=True, separators=(",", ":")).encode()
    assert hashlib.sha256(original).hexdigest() == "a894b5730caa168d88da7fffe8ace974ad05fb84547e1766fa879d75d3ac6ba2"


def test_bind_mount_preserves_csv_metacharacters_and_colons(tmp_path):
    source = tmp_path / 'drive:part, "quoted" 中文\nline'
    flag, argument = docker.bind_mount(source, "/target", "ro")
    assert flag == "--mount"
    assert next(csv.reader([argument])) == ["type=bind", "source=" + str(source), "target=/target", "readonly"]
    if os.name != "nt":
        result = subprocess.run(["bash", "-c", docker.BASH_BIND_MOUNT + 'fbv3_mount "$1" /target ro', "mount", str(source)],
                                check=True, capture_output=True, text=True)
        assert next(csv.reader([result.stdout])) == next(csv.reader([argument]))


@pytest.mark.parametrize("failure", ["timeout", "interrupted", "error"])
def test_an_interrupted_container_is_removed_by_its_own_name(monkeypatch, failure):
    calls = []

    def invoke(argv, **kwargs):
        calls.append(argv)
        if argv[:2] == ["docker", "run"]:
            if failure == "timeout":
                raise subprocess.TimeoutExpired(argv, kwargs["timeout"], output=b"partial")
            if failure == "interrupted":
                raise KeyboardInterrupt
            raise OSError("client disappeared")
        return subprocess.CompletedProcess(argv, 0, b"", b"")

    monkeypatch.setattr(docker.subprocess, "run", invoke)
    command = ["docker", "run", "--rm", *docker.label_args("run1", "build"), "image", "compile"]
    if failure == "timeout":
        result = docker.run_container(command, timeout=1)
        assert result.returncode == 124 and result.stdout == b"partial"
    else:
        with pytest.raises(KeyboardInterrupt if failure == "interrupted" else OSError):
            docker.run_container(command, timeout=1)
    assert len(calls) == 2
    name = calls[0][calls[0].index("--name") + 1]
    assert name.startswith("fbv3-once-")
    assert calls[1] == ["docker", "rm", "-f", "-v", name]
    assert "--name" not in command


def test_normal_container_exits_need_no_extra_removal(monkeypatch):
    calls = []

    def invoke(argv, **kwargs):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 1, b"", b"compiler error")

    monkeypatch.setattr(docker.subprocess, "run", invoke)
    result = docker.run_container(["docker", "run", "--rm", "image"], timeout=1)
    assert result.returncode == 1 and len(calls) == 1


def test_cancelled_foreground_container_removes_only_its_generated_name(monkeypatch):
    import threading
    from fbv3.common import time_limit
    calls = []
    def interrupted(argv, **kwargs):
        calls.append(argv)
        assert kwargs["stopped"].is_set()
        raise time_limit.TimeLimitReached("cancelled")
    def cleanup(argv, **kwargs):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, b"", b"")
    monkeypatch.setattr(time_limit, "run_process", interrupted)
    monkeypatch.setattr(docker, "run", cleanup)
    stopped = threading.Event()
    stopped.set()
    result = docker.run_container(["docker", "run", "--rm", "image"], timeout=120, stopped=stopped)
    assert result.returncode == 124
    name = calls[0][calls[0].index("--name") + 1]
    assert calls[1] == ["docker", "rm", "-f", "-v", name]


def test_session_cleanup_requires_both_identity_labels(monkeypatch):
    calls = []
    def invoke(argv, **kwargs):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, b"owned-container\n" if argv[1] == "ps" else b"", b"")
    monkeypatch.setattr(docker, "run", invoke)
    assert docker.kill_session_containers("", "s1") == 0
    assert docker.kill_session_containers("r1", "") == 0
    assert docker.kill_session_containers("r1", "s1") == 1
    assert calls == [["docker", "ps", "-aq", "--filter", "label=fbv3.run=r1", "--filter", "label=fbv3.session=s1"],
                     ["docker", "rm", "-f", "-v", "owned-container"]]


def test_clean_keeps_the_images_of_saved_runs(tmp_path, monkeypatch, capsys):
    from fbv3 import cli
    from fbv3.common import provenance
    from fbv3.triage import triage
    users = tmp_path / "image_users.jsonl"
    monkeypatch.setattr(provenance, "_image_users", lambda: users)
    monkeypatch.setattr(triage, "_image_ref", lambda name, **kw: {"id": "sha256:" + name})
    for run, image in (("kept", "a"), ("deleted", "b"), ("deleted", "a")):
        (tmp_path / run).mkdir(exist_ok=True)
        provenance.record_image(tmp_path / run, image)
    shutil.rmtree(tmp_path / "deleted")
    removed = []

    def run(argv, **kw):
        if argv[1:3] == ["image", "ls"]:
            return subprocess.CompletedProcess(argv, 0, b"fbv3-project:one sha256:a\nfbv3-project:two sha256:b\n", b"")
        removed.append(argv[-1])
        return subprocess.CompletedProcess(argv, 0, b"", b"")
    monkeypatch.setattr(docker, "run", run)
    assert cli.main(["clean"]) == 0
    assert removed == ["fbv3-project:two"] and "removed 1 project image(s)" in capsys.readouterr().out
    assert "deleted" not in users.read_text()
