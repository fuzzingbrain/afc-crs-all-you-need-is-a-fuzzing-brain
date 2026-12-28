"""The screen at the end of setup: a tick only for what was checked, and never ready without a model."""

import io
import sys
import urllib.error
from types import SimpleNamespace

import pytest

from fbv3 import welcome
from fbv3.llm import routing
from fbv3.llm.access import SubscriptionError


@pytest.fixture
def screen(monkeypatch):
    """Show the screen for these working models, on this terminal."""
    monkeypatch.delenv("FBV3_HOST_WORKSPACE", raising=False)
    monkeypatch.delenv("FBV3_COMMAND_LAUNCHER", raising=False)
    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.setattr("fbv3.common.sandbox.docker.engine_info", lambda: {"memory_bytes": 16 << 30, "cpus": 8})

    def show(*working, terminal=False, encoding="utf-8", free=100 << 30, local_error=urllib.error.URLError("refused")):
        def check(name, answer, error):
            def run(*_, **__):
                if name not in working:
                    raise error
                return answer
            return run
        monkeypatch.setattr(routing.BACKENDS["local"], "check", check("local", "qwen at http://x/v1; details", local_error))
        monkeypatch.setattr(routing.BACKENDS["claude"], "check", check("claude", "claude: max plan", SubscriptionError("claude is not logged in")))
        monkeypatch.setattr(routing.BACKENDS["codex"], "check", check("codex", "codex: ChatGPT", SubscriptionError("no plan: 'API key sk-proj-secret'")))
        monkeypatch.setattr(welcome.shutil, "disk_usage", lambda _: SimpleNamespace(free=free))
        raw = io.BytesIO()
        out = io.TextIOWrapper(raw, encoding=encoding)
        out.isatty = lambda: terminal
        with monkeypatch.context() as patch:
            patch.setattr(sys, "stdout", out)
            welcome.show()
            out.flush()
        return raw.getvalue().decode(encoding)
    return show


@pytest.mark.parametrize("working,backend", [(("local",), True), (("claude",), False), (("local", "codex"), False)])
def test_one_model_is_enough_and_the_command_uses_it(screen, working, backend):
    text = screen(*working)
    assert "Ready to go!" in text and "jsmn.git --language c " in text and "█" in text and "not ready" not in text
    assert text.count("✓") == 3 + len(working) and "✗" not in text
    assert ("--backend local" in text) is backend


def test_without_a_model_it_is_not_ready_and_says_what_to_run(screen):
    text = screen()
    assert "Ready to go" not in text and "✗ Model" in text and text.count("✓") == 3
    assert "claude auth login" in text and "codex login" in text and "--local-url" in text
    assert "no server at" in text and "sk-proj" not in text


def test_the_toolbox_looks_for_the_local_model_beside_it(screen, monkeypatch):
    asked = []
    screen()  # replaces the checks
    monkeypatch.setattr(routing.BACKENDS["local"], "check", lambda agents, timeout: asked.append(agents.chat.base_url) or "qwen at x; details")
    monkeypatch.setenv("FBV3_HOST_WORKSPACE", "/work")
    assert welcome._models()["local"] == (True, "qwen at x")
    assert asked == ["http://host.docker.internal:8080/v1"]


def test_the_toolbox_shows_its_own_login_command(screen, monkeypatch):
    monkeypatch.setenv("FBV3_HOST_WORKSPACE", "/home/me/work")
    monkeypatch.setenv("FBV3_COMMAND_LAUNCHER", "/opt/fbv3.sh")
    monkeypatch.setenv("FBV3_COMMAND_SHELL", "bash")
    assert "/opt/fbv3.sh --workspace /home/me/work login claude" in screen()


def test_a_server_that_cannot_be_used_says_why(screen):
    assert "increase the server --ctx-size" in screen(local_error=RuntimeError("increase the server --ctx-size"))


def test_a_full_disk_is_not_ready(screen):
    text = screen("claude", free=1 << 30)
    assert "✗ Disk" in text and "Ready to go" not in text and "Connect one model" not in text


def test_colour_is_only_for_terminals(screen, monkeypatch):
    assert "\033[" not in screen("local")
    assert "\033[32m✓\033[0m" in screen("local", terminal=True) and "\033[38;5;202m" in screen("local", terminal=True)
    monkeypatch.setenv("NO_COLOR", "1")
    assert "\033[" not in screen("local", terminal=True)


def test_a_terminal_without_these_characters_gets_plain_text(screen):
    text = screen("local", encoding="cp1252")
    assert "[ok] Docker" in text and "FuzzingBrain" in text and "Ready to go!" in text
