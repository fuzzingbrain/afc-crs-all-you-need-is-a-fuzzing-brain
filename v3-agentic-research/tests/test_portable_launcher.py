"""Exercise the actual Bash/PowerShell launchers without starting a daemon."""

import json
import base64
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def powershell():
    selected = os.environ.get("FBV3_TEST_POWERSHELL")
    if selected:
        executable = shutil.which(selected)
        if not executable:
            pytest.fail(f"required PowerShell is unavailable: {selected}")
        return executable
    return shutil.which("pwsh") or shutil.which("powershell")


def bash():
    selected = os.environ.get("FBV3_TEST_BASH")
    if selected:
        executable = shutil.which(selected)
        if not executable:
            pytest.fail(f"required Bash is unavailable: {selected}")
        return executable
    return shutil.which("bash") if os.name != "nt" else None


@pytest.fixture()
def fake_docker(tmp_path):
    commands = tmp_path / "commands.jsonl"
    program = tmp_path / "fake_docker.py"
    program.write_text('''import json, os, sys
a = sys.argv[1:]
with open(os.environ["FBV3_TEST_COMMANDS"], "a") as f:
    f.write(json.dumps(a) + "\\n")
if "up" in a and os.environ.get("FBV3_TEST_RESOURCE_LOG"):
    with open(os.environ["FBV3_TEST_RESOURCE_LOG"], "w") as f:
        json.dump({key: os.environ.get(key) for key in ("FBV3_RESOURCE_PROFILE", "FBV3_MEMORY", "FBV3_CPUS", "FBV3_DOCKER_MEMORY_MB", "FBV3_DOCKER_CPUS")}, f)
if a[:2] == ["compose", "version"]:
    print("Docker Compose version v2.test")
elif a[:2] == ["info", "--format"]:
    print(os.environ.get("FBV3_TEST_CAPACITY", "68719476736 32") if "MemTotal" in a[-1] else os.environ.get("FBV3_TEST_ENGINE_OS", "linux"))
elif a[:3] == ["buildx", "build", "--help"]:
    print("--resource" if os.environ.get("FBV3_TEST_BUILDX_RESOURCE") else "")
elif "ps" in a and "-aq" in a:
    print(os.environ.get("FBV3_TEST_EXISTING", ""))
elif a[:2] == ["image", "inspect"] and "{{.Id}}" in a:
    print(os.environ.get("FBV3_TEST_IMAGE_ID", "sha256:current"))
elif a and a[0] == "inspect":
    if "{{.Image}}" in a:
        print(os.environ.get("FBV3_TEST_CONTAINER_IMAGE", "sha256:current"))
    elif "{{json .Config.Labels}}" in a:
        print(json.dumps({"org.fuzzingbrain.workspace": os.environ.get("FBV3_TEST_MOUNTED", ""), "org.fuzzingbrain.resource-profile": os.environ.get("FBV3_TEST_PROFILE", "standard")}))
    elif "resource-profile" in " ".join(a):
        print(os.environ.get("FBV3_TEST_PROFILE", "standard"))
    else:
        print(os.environ.get("FBV3_TEST_RUNNING", "false") if "{{.State.Running}}" in a else os.environ.get("FBV3_TEST_MOUNTED", ""))
elif a[:1] == ["exec"] and "label=fbv3.run" in a:
    print(os.environ.get("FBV3_TEST_ACTIVE", ""))
elif a[:1] == ["exec"] and "active-jobs" in a:
    print(os.environ.get("FBV3_TEST_COMMAND_ACTIVE", ""))
elif "exec" in a:
    if "fbv3-container" in a and os.environ.get("FBV3_TEST_COMMAND_CONTEXT_LOG"):
        with open(os.environ["FBV3_TEST_COMMAND_CONTEXT_LOG"], "w") as f:
            json.dump({key: os.environ.get(key) for key in ("FBV3_COMMAND_LAUNCHER", "FBV3_COMMAND_INSTANCE", "FBV3_COMMAND_PROFILE")}, f)
    if "import-login" in a and os.environ.get("FBV3_TEST_STDIN"):
        with open(os.environ["FBV3_TEST_STDIN"], "wb") as f:
            f.write(sys.stdin.buffer.read())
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
    for key in ("FBV3_RESOURCE_PROFILE", "FBV3_MEMORY", "FBV3_CPUS", "FBV3_DOCKER_MEMORY_MB", "FBV3_DOCKER_CPUS", "FBV3_SETUP_MEMORY_MB"):
        env.pop(key, None)
    return workspace, commands, env


@pytest.mark.parametrize("launcher", ["bash", "powershell"])
@pytest.mark.parametrize("capacity,asked,profile,memory,nested,cpus", [
    ("2147483648 1", "auto", "small", "1536m", "512", "1"),
    ("4294967296 2", "auto", "small", "3072m", "1024", "1"),
    ("17179869184 8", "auto", "standard", "8192m", "4096", "2"),
    ("68719476736 32", "auto", "standard", "8192m", "4096", "2"),
    ("68719476736 32", "large", "large", "49152m", "8192", "24"),
    ("8589934592 2", "large", "large", "7168m", "6656", "2"),
])
def test_launchers_adapt_to_docker_capacity(fake_docker, launcher, capacity, asked, profile, memory, nested, cpus):
    workspace, commands, env = fake_docker
    executable = bash() if launcher == "bash" else powershell()
    if not executable:
        pytest.skip(f"{launcher} is unavailable")
    prefix = [executable, str(ROOT / "fbv3.sh")] if launcher == "bash" else [executable, "-NoProfile", "-File", str(ROOT / "fbv3.ps1")]
    env["FBV3_TEST_CAPACITY"] = capacity
    env["FBV3_TEST_RESOURCE_LOG"] = str(workspace / "resources.json")
    result = subprocess.run([*prefix, "--workspace", str(workspace), "--profile", asked, "start"], env=env, capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stdout + result.stderr
    actual = json.loads((workspace / "resources.json").read_text())
    assert actual == {"FBV3_RESOURCE_PROFILE": profile, "FBV3_MEMORY": memory, "FBV3_CPUS": cpus,
        "FBV3_DOCKER_MEMORY_MB": nested, "FBV3_DOCKER_CPUS": cpus}


@pytest.mark.parametrize("launcher", ["bash", "powershell"])
@pytest.mark.parametrize("modern", [False, True])
def test_small_setup_caps_the_image_build(fake_docker, launcher, modern):
    workspace, commands, env = fake_docker
    executable = bash() if launcher == "bash" else powershell()
    if not executable:
        pytest.skip(f"{launcher} is unavailable")
    prefix = [executable, str(ROOT / "fbv3.sh")] if launcher == "bash" else [executable, "-NoProfile", "-File", str(ROOT / "fbv3.ps1")]
    if modern:
        env["FBV3_TEST_BUILDX_RESOURCE"] = "1"
    result = subprocess.run([*prefix, "--workspace", str(workspace), "--profile", "small", "setup"], env=env, capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stdout + result.stderr
    calls = [json.loads(line) for line in commands.read_text().splitlines()]
    built = next(call for call in calls if "build" in call and "--target" in call)
    assert "toolbox" in built
    assert ("cpu-quota=100000" in built) if modern else ("100000" in built)
    assert ("memory=1024m" in built and "--load" in built) if modern else ("--memory" in built and "1024m" in built)


@pytest.mark.parametrize("launcher", ["bash", "powershell"])
def test_launchers_preserve_paths_arguments_and_exit_codes(fake_docker, launcher):
    workspace, commands, env = fake_docker
    if launcher == "bash":
        executable = bash()
        prefix = [executable, str(ROOT / "fbv3.sh")] if executable else []
    else:
        executable = powershell()
        prefix = [executable, "-NoProfile", "-File", str(ROOT / "fbv3.ps1")] if executable else []
    if not prefix:
        pytest.skip(f"{launcher} is unavailable")
    env["FBV3_TEST_EXIT"] = "7"
    env["GH_TOKEN"] = "test-secret-not-for-argv"
    env["FBV3_TEST_COMMAND_CONTEXT_LOG"] = str(workspace / "command-context.json")
    p = subprocess.run([*prefix, "--workspace", str(workspace), "--instance", "portable-test",
        "scan", "target with spaces", "--describe", 'a "quoted" value\nsecond line', "--check-only"],
        env=env, capture_output=True, text=True, timeout=30)
    assert p.returncode == 7, p.stdout + p.stderr
    calls = [json.loads(line) for line in commands.read_text().splitlines()]
    invocation = next(a for a in calls if "fbv3-container" in a)
    forwarded = invocation[invocation.index("fbv3-container") + 1:]
    if launcher == "powershell":
        assert forwarded[0] == "--encoded-argv"
        forwarded = json.loads(base64.b64decode(forwarded[1]))
        assert "FBV3_COMMAND_SHELL=powershell" in invocation
    assert forwarded == ["scan", "target with spaces", "--describe", 'a "quoted" value\nsecond line', "--check-only"]
    assert any("up" in a and "--no-build" in a and "--no-recreate" in a for a in calls)
    assert invocation[invocation.index("--env") + 1] == "GH_TOKEN"
    assert "test-secret-not-for-argv" not in commands.read_text()
    context = json.loads((workspace / "command-context.json").read_text())
    assert Path(context["FBV3_COMMAND_LAUNCHER"]).resolve() == (ROOT / ("fbv3.sh" if launcher == "bash" else "fbv3.ps1")).resolve()
    assert context["FBV3_COMMAND_INSTANCE"] == "portable-test"
    assert context["FBV3_COMMAND_PROFILE"] == "standard"
    assert all(variable in invocation for variable in context)


def test_shell_launcher_refuses_to_reassign_an_existing_workspace(fake_docker):
    executable = bash()
    if not executable:
        pytest.skip("Bash is unavailable")
    workspace, commands, env = fake_docker
    env.update(FBV3_TEST_EXISTING="container-id", FBV3_TEST_MOUNTED="/another/workspace")
    p = subprocess.run([executable, str(ROOT / "fbv3.sh"), "--workspace", str(workspace), "scan", "target"],
                       env=env, capture_output=True, text=True, timeout=30)
    assert p.returncode == 2 and "belongs to" in p.stderr
    assert not any("up" in json.loads(line) for line in commands.read_text().splitlines())


@pytest.mark.parametrize("action", ["version", "setup"])
def test_shell_launcher_accepts_empty_optional_argument_arrays(fake_docker, action):
    executable = bash()
    if not executable:
        pytest.skip("Bash is unavailable")
    workspace, commands, env = fake_docker
    env.pop("GH_TOKEN", None)
    env.pop("GITHUB_TOKEN", None)
    result = subprocess.run([executable, str(ROOT / "fbv3.sh"), "--workspace", str(workspace), action],
                            env=env, capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stdout + result.stderr
    calls = [json.loads(line) for line in commands.read_text().splitlines()]
    invocation = next(call for call in calls if "fbv3-container" in call)
    assert invocation[-1] == action and not {"GH_TOKEN", "GITHUB_TOKEN"}.intersection(invocation)
    up = next(call for call in calls if "up" in call)
    assert ("--no-recreate" in up) == (action != "setup")


@pytest.mark.skipif(os.name == "nt", reason="POSIX pseudo-terminal required")
def test_shell_launcher_accepts_an_interactive_terminal_without_optional_flags(fake_docker):
    import pty
    executable = bash()
    if not executable:
        pytest.skip("Bash is unavailable")
    workspace, commands, env = fake_docker
    env.pop("GH_TOKEN", None)
    env.pop("GITHUB_TOKEN", None)
    master, slave = pty.openpty()
    try:
        result = subprocess.run([executable, str(ROOT / "fbv3.sh"), "--workspace", str(workspace), "version"],
                                env=env, stdin=slave, stdout=slave, stderr=subprocess.PIPE, text=True, timeout=30)
        assert result.returncode == 0, result.stderr
    finally:
        os.close(slave)
        os.close(master)
    calls = [json.loads(line) for line in commands.read_text().splitlines()]
    invocation = next(call for call in calls if "fbv3-container" in call)
    assert "-T" not in invocation and not {"GH_TOKEN", "GITHUB_TOKEN"}.intersection(invocation)


def test_powershell_legacy_argument_mode_reads_existing_workspace_labels(fake_docker):
    executable = shutil.which("pwsh")
    if not executable:
        pytest.skip("PowerShell 7 legacy argument mode is unavailable")
    workspace, commands, env = fake_docker
    workspace = workspace.rename(workspace.with_name("workspace with spaces 中文"))
    bootstrap = workspace.parent / "legacy.ps1"
    script = str(ROOT / "fbv3.ps1").replace("'", "''")
    bootstrap.write_text("$PSNativeCommandArgumentPassing = 'Legacy'\n& '" + script + "' @args\nexit $LASTEXITCODE\n", encoding="utf-8")
    env.update(FBV3_TEST_EXISTING="container-id", FBV3_TEST_MOUNTED=str(workspace))
    expected = ["scan", "target with spaces", "--describe", 'a "quoted" value', "--check-only"]
    result = subprocess.run([executable, "-NoProfile", "-File", str(bootstrap), "--workspace", str(workspace), *expected],
                            env=env, capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stdout + result.stderr
    calls = [json.loads(line) for line in commands.read_text().splitlines()]
    assert any("{{json .Config.Labels}}" in call for call in calls)
    invocation = next(call for call in calls if "--encoded-argv" in call)
    assert json.loads(base64.b64decode(invocation[-1])) == expected


@pytest.mark.parametrize("launcher", ["bash", "powershell"])
def test_setup_does_not_replace_an_instance_with_active_jobs(fake_docker, launcher):
    workspace, commands, env = fake_docker
    executable = bash() if launcher == "bash" else powershell()
    if not executable:
        pytest.skip(f"{launcher} is unavailable")
    prefix = [executable, str(ROOT / "fbv3.sh")] if launcher == "bash" else [executable, "-NoProfile", "-File", str(ROOT / "fbv3.ps1")]
    env.update(FBV3_TEST_EXISTING="container-id", FBV3_TEST_MOUNTED=str(workspace), FBV3_TEST_RUNNING="true", FBV3_TEST_ACTIVE="job-id")
    result = subprocess.run([*prefix, "--workspace", str(workspace), "setup"], env=env,
                            capture_output=True, text=True, timeout=30)
    assert result.returncode != 0 and "active FBv3 jobs" in result.stdout + result.stderr
    calls = [json.loads(line) for line in commands.read_text().splitlines()]
    assert not any("build" in call or "up" in call for call in calls)


@pytest.mark.parametrize("launcher", ["bash", "powershell"])
def test_setup_preserves_analysis_without_a_running_nested_container(fake_docker, launcher):
    workspace, commands, env = fake_docker
    executable = bash() if launcher == "bash" else powershell()
    if not executable:
        pytest.skip(f"{launcher} is unavailable")
    prefix = [executable, str(ROOT / "fbv3.sh")] if launcher == "bash" else [executable, "-NoProfile", "-File", str(ROOT / "fbv3.ps1")]
    env.update(FBV3_TEST_EXISTING="container-id", FBV3_TEST_MOUNTED=str(workspace), FBV3_TEST_RUNNING="true", FBV3_TEST_COMMAND_ACTIVE="policy (pid 42, 10s)")
    result = subprocess.run([*prefix, "--workspace", str(workspace), "setup"], env=env, capture_output=True, text=True, timeout=30)
    assert result.returncode != 0 and "active FBv3 jobs" in result.stdout + result.stderr
    assert not any("build" in call or "up" in call for call in map(json.loads, commands.read_text().splitlines()))


@pytest.mark.parametrize("launcher", ["bash", "powershell"])
@pytest.mark.parametrize("different", [False, True])
def test_rebuilt_image_is_reported_without_replacing_a_live_instance(fake_docker, launcher, different):
    workspace, commands, env = fake_docker
    executable = bash() if launcher == "bash" else powershell()
    if not executable:
        pytest.skip(f"{launcher} is unavailable")
    prefix = [executable, str(ROOT / "fbv3.sh")] if launcher == "bash" else [executable, "-NoProfile", "-File", str(ROOT / "fbv3.ps1")]
    env.update(FBV3_TEST_EXISTING="container-id", FBV3_TEST_MOUNTED=str(workspace),
               FBV3_TEST_CONTAINER_IMAGE="sha256:old" if different else "sha256:current")
    result = subprocess.run([*prefix, "--workspace", str(workspace), "start"], env=env,
                            capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stdout + result.stderr
    assert ("still uses an older toolbox image" in result.stderr) == different
    calls = [json.loads(line) for line in commands.read_text().splitlines()]
    assert any("up" in call and "--no-recreate" in call for call in calls)


@pytest.mark.parametrize("launcher", ["bash", "powershell"])
def test_launcher_help_does_not_contact_docker(fake_docker, launcher):
    workspace, commands, env = fake_docker
    executable = bash() if launcher == "bash" else powershell()
    if not executable:
        pytest.skip(f"{launcher} is unavailable")
    prefix = [executable, str(ROOT / "fbv3.sh")] if launcher == "bash" else [executable, "-NoProfile", "-File", str(ROOT / "fbv3.ps1")]
    result = subprocess.run([*prefix, "--help"], env=env, capture_output=True, text=True, timeout=30)
    assert result.returncode == 0 and "scan SOURCE" in result.stdout
    assert not commands.exists()


@pytest.mark.parametrize("launcher", ["bash", "powershell"])
@pytest.mark.parametrize("action", ["info", "install", "pull", "serve", "status"])
def test_model_management_commands_stop_before_any_docker_work(fake_docker, launcher, action):
    _, commands, env = fake_docker
    executable = bash() if launcher == "bash" else powershell()
    if not executable:
        pytest.skip(f"{launcher} is unavailable")
    prefix = [executable, str(ROOT / "fbv3.sh")] if launcher == "bash" else [executable, "-NoProfile", "-File", str(ROOT / "fbv3.ps1")]
    result = subprocess.run([*prefix, "model", action], env=env, capture_output=True, text=True, timeout=30)
    assert result.returncode == 2
    assert "existing model service" in result.stderr and "--local-url" in result.stderr
    assert not commands.exists()


@pytest.mark.parametrize("launcher", ["bash", "powershell"])
def test_the_model_credential_reaches_the_toolbox(fake_docker, launcher):
    _, commands, env = fake_docker
    executable = bash() if launcher == "bash" else powershell()
    if not executable:
        pytest.skip(f"{launcher} is unavailable")
    prefix = [executable, str(ROOT / "fbv3.sh")] if launcher == "bash" else [executable, "-NoProfile", "-File", str(ROOT / "fbv3.ps1")]
    env.update(FBV3_API_KEY="private-test-credential")
    args = ["doctor", "--backend", "local", "--local-family", "kimi", "--local-reasoning-format", "kimi-k3"]
    result = subprocess.run([*prefix, *args], env=env, capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stdout + result.stderr
    calls = [json.loads(line) for line in commands.read_text().splitlines()]
    invocation = next(a for a in calls if "fbv3-container" in a)
    assert "FBV3_API_KEY" in invocation
    assert not any("private-test-credential" in arg for arg in invocation)
    forwarded = invocation[invocation.index("fbv3-container") + 1:]
    if launcher == "powershell":
        assert forwarded[0] == "--encoded-argv"
        forwarded = json.loads(base64.b64decode(forwarded[1]))
    assert forwarded == args


@pytest.mark.parametrize("launcher", ["bash", "powershell"])
def test_opening_saved_pages_resolves_host_paths_without_contacting_docker(fake_docker, launcher):
    workspace, commands, env = fake_docker
    executable = bash() if launcher == "bash" else powershell()
    if not executable:
        pytest.skip(f"{launcher} is unavailable")
    root = workspace / "runs" / "parser [one]"
    root.mkdir(parents=True)
    for name in ("live.html", "summary.html", "report.html"):
        (root / name).write_text("<!doctype html><title>Saved page</title>")
    prefix = [executable, str(ROOT / "fbv3.sh")] if launcher == "bash" else [executable, "-NoProfile", "-File", str(ROOT / "fbv3.ps1")]
    for flags, name in (([], "summary.html"), (["--live"], "live.html"), (["--report"], "report.html")):
        result = subprocess.run([*prefix, "--workspace", str(workspace), "open", "runs/parser [one]", *flags, "--print"],
                                env=env, capture_output=True, text=True, timeout=30)
        assert result.returncode == 0, result.stdout + result.stderr
        assert Path(result.stdout.strip()) == root / name
    (root / "live.html").unlink()
    missing = subprocess.run([*prefix, "--workspace", str(workspace), "open", str(root), "--live", "--print"],
                             env=env, capture_output=True, text=True, timeout=30)
    assert missing.returncode != 0 and "No requested HTML page" in missing.stderr
    assert not commands.exists()


@pytest.mark.parametrize("launcher", ["bash", "powershell"])
def test_launchers_explain_windows_container_mode_before_building(fake_docker, launcher):
    workspace, commands, env = fake_docker
    executable = bash() if launcher == "bash" else powershell()
    if not executable:
        pytest.skip(f"{launcher} is unavailable")
    prefix = [executable, str(ROOT / "fbv3.sh")] if launcher == "bash" else [executable, "-NoProfile", "-File", str(ROOT / "fbv3.ps1")]
    env["FBV3_TEST_ENGINE_OS"] = "windows"
    result = subprocess.run([*prefix, "--workspace", str(workspace), "setup"], env=env, capture_output=True, text=True, timeout=30)
    assert result.returncode != 0 and "requires Linux containers" in result.stdout + result.stderr
    assert not any("build" in call or "up" in call for call in map(json.loads, commands.read_text().splitlines()))


@pytest.mark.parametrize("launcher", ["bash", "powershell"])
def test_import_login_reads_selected_unicode_file_through_stdin(fake_docker, launcher):
    workspace, commands, env = fake_docker
    executable = bash() if launcher == "bash" else powershell()
    if not executable:
        pytest.skip(f"{launcher} is unavailable")
    prefix = [executable, str(ROOT / "fbv3.sh")] if launcher == "bash" else [executable, "-NoProfile", "-File", str(ROOT / "fbv3.ps1")]
    credential = workspace / "登录 文件.json"
    payload = '{"token":"fake-only-秘密"}'
    credential.write_text(payload, encoding="utf-8")
    captured = workspace / "stdin.bin"
    env["FBV3_TEST_STDIN"] = str(captured)
    result = subprocess.run([*prefix, "--workspace", str(workspace), "import-login", "codex", "--from", str(credential)], env=env, capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stdout + result.stderr
    transferred = captured.read_bytes()
    if launcher == "powershell":
        transferred = base64.b64decode(transferred.removeprefix(b"\xef\xbb\xbf").rstrip(b"\r\n"), validate=True)
    assert transferred.decode("utf-8").rstrip("\r\n") == payload
    assert "fake-only-" not in commands.read_text() + result.stdout + result.stderr
    calls = [json.loads(line) for line in commands.read_text().splitlines()]
    expected = ["import-login", "codex"] + (["--encoded-stdin"] if launcher == "powershell" else [])
    assert next(a for a in calls if "fbv3-container" in a)[-len(expected):] == expected
    assert base64.b64encode(payload.encode()).decode() not in commands.read_text()


@pytest.mark.parametrize("script,assign", [("fbv3.sh", r"export [^\n]*\b{}="), ("fbv3.ps1", r"\$env:{}\s*=")])
def test_every_toolbox_command_gives_compose_the_variables_it_needs(script, assign):
    """`stop`, `down`, `status` and `logs` run before the sizes are worked out."""
    root = Path(__file__).parents[1]
    needed = set(re.findall(r"\$\{(FBV3_[A-Z_]+)(?:\}|:\?)", (root / "compose.yaml").read_text()))
    text = (root / script).read_text()
    before = text[:re.search(r"(?m)^\s*(stop\)|'stop' \{)", text).start()]
    assert needed and [name for name in sorted(needed) if not re.search(assign.format(name), before)] == []
