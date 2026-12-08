"""Exercise the actual Bash/PowerShell launchers without starting a daemon."""

import json
import base64
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture()
def fake_docker(tmp_path):
    commands = tmp_path / "commands.jsonl"
    program = tmp_path / "fake_docker.py"
    program.write_text('''import json, os, sys
a = sys.argv[1:]
with open(os.environ["FBV3_TEST_COMMANDS"], "a") as f:
    f.write(json.dumps(a) + "\\n")
if a[:2] == ["compose", "version"]:
    print("Docker Compose version v2.test")
elif "ps" in a and "-aq" in a:
    print(os.environ.get("FBV3_TEST_EXISTING", ""))
elif a and a[0] == "inspect":
    print(os.environ.get("FBV3_TEST_MOUNTED", ""))
elif "exec" in a:
    sys.exit(int(os.environ.get("FBV3_TEST_EXIT", "0")))
''')
    if os.name == "nt":
        wrapper = tmp_path / "docker.cmd"
        wrapper.write_text(f'@"{sys.executable}" "{program}" %*\r\n')
    else:
        wrapper = tmp_path / "docker"
        wrapper.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{program}" "$@"\n')
        wrapper.chmod(0o755)
    workspace = tmp_path / "workspace with spaces"
    workspace.mkdir()
    env = {**os.environ, "PATH": str(tmp_path) + os.pathsep + os.environ.get("PATH", ""),
           "FBV3_TEST_COMMANDS": str(commands), "XDG_CACHE_HOME": str(tmp_path / "cache"),
           "XDG_CONFIG_HOME": str(tmp_path / "config"), "XDG_DATA_HOME": str(tmp_path / "data")}
    env.pop("FBV3_WORKSPACE", None)
    return workspace, commands, env


@pytest.mark.parametrize("launcher", ["bash", "powershell"])
def test_launchers_preserve_paths_arguments_and_exit_codes(fake_docker, launcher):
    workspace, commands, env = fake_docker
    if launcher == "bash":
        executable = shutil.which("bash") if os.name != "nt" else None
        prefix = [executable, str(ROOT / "fbv3.sh")] if executable else []
    else:
        executable = shutil.which("pwsh") or shutil.which("powershell")
        prefix = [executable, "-NoProfile", "-File", str(ROOT / "fbv3.ps1")] if executable else []
    if not prefix:
        pytest.skip(f"{launcher} is unavailable")
    env["FBV3_TEST_EXIT"] = "7"
    env["GH_TOKEN"] = "test-secret-not-for-argv"
    p = subprocess.run([*prefix, "--workspace", str(workspace), "--instance", "portable-test",
        "scan", "target with spaces", "--describe", 'a "quoted" value\nsecond line', "--dry-run"],
        env=env, capture_output=True, text=True, timeout=30)
    assert p.returncode == 7, p.stdout + p.stderr
    calls = [json.loads(line) for line in commands.read_text().splitlines()]
    invocation = next(a for a in calls if "fbv3-container" in a)
    forwarded = invocation[invocation.index("fbv3-container") + 1:]
    if launcher == "powershell":
        assert forwarded[0] == "--encoded-argv"
        forwarded = json.loads(base64.b64decode(forwarded[1]))
    assert forwarded == ["scan", "target with spaces", "--describe", 'a "quoted" value\nsecond line', "--dry-run"]
    assert any("up" in a and "--no-build" in a for a in calls)
    assert invocation[invocation.index("--env") + 1] == "GH_TOKEN"
    assert "test-secret-not-for-argv" not in commands.read_text()


def test_shell_launcher_refuses_to_reassign_an_existing_workspace(fake_docker):
    if os.name == "nt" or not shutil.which("bash"):
        pytest.skip("Bash is unavailable")
    workspace, commands, env = fake_docker
    env.update(FBV3_TEST_EXISTING="container-id", FBV3_TEST_MOUNTED="/another/workspace")
    p = subprocess.run(["bash", str(ROOT / "fbv3.sh"), "--workspace", str(workspace), "scan", "target"],
                       env=env, capture_output=True, text=True, timeout=30)
    assert p.returncode == 2 and "belongs to" in p.stderr
    assert not any("up" in json.loads(line) for line in commands.read_text().splitlines())
