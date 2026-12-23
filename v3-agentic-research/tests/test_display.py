import json
import os
import shlex
import shutil
import subprocess

import pytest

from fbv3.common.display import cli_command


def test_slow_startup_stays_visible_until_the_check_finishes(caplog):
    import logging
    import threading
    from fbv3.common.display import console_activity
    observed = threading.Event()
    class Watch(logging.Handler):
        def emit(self, record):
            if "elapsed" in record.getMessage():
                observed.set()
    logger = logging.getLogger("fbv3.prepare")
    handler = Watch()
    logger.addHandler(handler)
    try:
        with caplog.at_level(logging.INFO, logger="fbv3.prepare"):
            with pytest.raises(RuntimeError, match="check failed"):
                with console_activity("Checking workspace image", interval=0.01):
                    assert observed.wait(1), "a slow startup operation produced no progress"
                    raise RuntimeError("check failed")
        assert "Checking workspace image" in caplog.text
        assert not any(t.name == "fbv3-prepare-progress" for t in threading.enumerate())
    finally:
        logger.removeHandler(handler)


def test_reproduction_commands_display_host_paths(monkeypatch, capsys):
    from fbv3 import cli
    from fbv3.triage import replay, minimize, verify_fix
    monkeypatch.setenv("FBV3_HOST_WORKSPACE", r"C:\Users\Owner\FBv3")
    location = "/workspace/reports/attempt one"
    monkeypatch.setattr(replay, "replay_report", lambda *a, **k:
        {"matched": True, "finding_id": "finding", "output": location})
    monkeypatch.setattr(minimize, "minimize_report", lambda *a, **k:
        {"reduced": True, "finding_id": "finding", "reason": "verified", "output": location})
    monkeypatch.setattr(verify_fix, "verify_fix", lambda *a, **k:
        {"candidate_passes": True, "reason": "verified", "output": location})
    for args in (["reproduce", "report"], ["minimize", "report"], ["verify-fix", "report", "--patch", "fix.diff"]):
        assert cli.main(args) == 0
        output = capsys.readouterr().out
        assert r"C:\Users\Owner\FBv3\reports\attempt one" in output
        assert "/workspace/" not in output


def test_posix_command_hints_preserve_literal_arguments(monkeypatch):
    if os.name == "nt":
        pytest.skip("native Windows uses PowerShell command hints")
    monkeypatch.delenv("FBV3_HOST_WORKSPACE", raising=False)
    monkeypatch.delenv("FBV3_COMMAND_SHELL", raising=False)
    arguments = ["triage", "/tmp/reports with 'quotes' 中文/$(touch unwanted)", "--finding", "id\nnext"]
    assert shlex.split(cli_command(*arguments)) == ["fbv3", *arguments]


def test_portable_posix_hints_reuse_the_actual_launcher_and_workspace(monkeypatch):
    monkeypatch.setenv("FBV3_COMMAND_SHELL", "bash")
    monkeypatch.setenv("FBV3_COMMAND_LAUNCHER", "/tools/owner's tools/fbv3.sh")
    monkeypatch.setenv("FBV3_HOST_WORKSPACE", "/work/target $(false)")
    monkeypatch.setenv("FBV3_COMMAND_INSTANCE", "customer-one")
    monkeypatch.setenv("FBV3_COMMAND_PROFILE", "small")
    assert shlex.split(cli_command("watch", "/work/target $(false)/run", "--live")) == [
        "/tools/owner's tools/fbv3.sh", "--workspace", "/work/target $(false)",
        "--instance", "customer-one", "--profile", "small", "watch", "/work/target $(false)/run", "--live"]


def test_portable_powershell_hint_invokes_a_quoted_script_path(tmp_path, monkeypatch):
    selected = os.environ.get("FBV3_TEST_POWERSHELL")
    shell = shutil.which(selected or "pwsh") or (None if selected else shutil.which("powershell"))
    if not shell:
        pytest.skip("PowerShell is not installed")
    launcher = tmp_path / "owner's tools" / "fbv3.ps1"
    launcher.parent.mkdir()
    launcher.write_text("ConvertTo-Json -InputObject @($args) -Compress\n")
    monkeypatch.setenv("FBV3_COMMAND_SHELL", "powershell")
    monkeypatch.setenv("FBV3_COMMAND_LAUNCHER", str(launcher))
    monkeypatch.setenv("FBV3_HOST_WORKSPACE", r"C:\work with 'quotes'\$(throw 'unexpected')")
    monkeypatch.setenv("FBV3_COMMAND_INSTANCE", "customer-one")
    monkeypatch.setenv("FBV3_COMMAND_PROFILE", "small")
    result = subprocess.run([shell, "-NoLogo", "-NoProfile", "-Command", cli_command("summary", "run one")],
                            capture_output=True, encoding="utf-8", check=True, timeout=30)
    assert json.loads(result.stdout) == ["--workspace", r"C:\work with 'quotes'\$(throw 'unexpected')",
        "--instance", "customer-one", "--profile", "small", "summary", "run one"]


@pytest.mark.parametrize("host,selected_shell", [(r"C:\work", ""), ("/tmp/work", "powershell")])
def test_windows_command_hints_round_trip_through_powershell(monkeypatch, host, selected_shell):
    selected = os.environ.get("FBV3_TEST_POWERSHELL")
    shell = shutil.which(selected or "pwsh") or (None if selected else shutil.which("powershell"))
    if not shell:
        pytest.skip("PowerShell is not installed")
    monkeypatch.setenv("FBV3_HOST_WORKSPACE", host)
    monkeypatch.setenv("FBV3_COMMAND_SHELL", selected_shell)
    arguments = ["verify-bundle", "/workspace/reports with 'quotes' 中文/$(throw 'unexpected').tar.gz", ""]
    script = ("[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); "
              "function fbv3 { ConvertTo-Json -InputObject @($args) -Compress }; " + cli_command(*arguments))
    result = subprocess.run([shell, "-NoLogo", "-NoProfile", "-Command", script],
                            capture_output=True, encoding="utf-8", check=True, timeout=30)
    assert json.loads(result.stdout) == arguments
