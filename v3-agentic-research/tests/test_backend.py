"""The rule about money: the model the user names is the only one that is ever used."""

from __future__ import annotations

import json
import urllib.error

import pytest

from fbv3 import cli
from fbv3.llm import local, routing
from fbv3.llm.backend import ModelError
from fbv3.cli import build_parser, task_from_args
from fbv3.common.config import BACKEND_CHOICES, ChatModelConfig, ConfigError, LOCAL_MODEL_URL, Task

URL = "http://127.0.0.1:9999/v1"


def scan(*argv, source=("--project", "p", "--image", "i", "--language", "c")):
    return task_from_args(build_parser().parse_args(["scan", *source, *argv]))


def test_a_scan_does_not_start_without_a_named_model():
    with pytest.raises(ConfigError, match="the model to use is missing: add --backend claude"):
        scan()


def test_a_saved_task_without_a_model_is_refused():
    with pytest.raises(ConfigError, match="the model to use is missing"):
         Task.from_dict({"name": "t", "project": "p", "language": "c", "stages": ["directed"], "directed": {"mode": "normal"},
                           "prebuilt": [{"name": "f", "binary": "f", "asan_out": "/o"}]})


@pytest.mark.parametrize("backend", BACKEND_CHOICES)
def test_every_agent_runs_on_what_was_named(backend):
    task = scan("--backend", backend, *(["--api-model", "claude-m"] if backend == "api" else []))
    assert {role.backend for role in task.agents.roles.values()} == task.backends_used() == set(backend.split(","))


def test_claude_code_with_the_local_model_never_meets_the_subscription(tmp_path, monkeypatch):
    from fbv3.llm.session import Session
    task = scan("--backend", "claude-local", "--local-url", URL, "--local-model", "qwen")
    assert task.backends_used() == {"claude-local"} and task.agents.chat.base_url == URL and task.agents.max_agents == 1
    monkeypatch.setenv("ANTHROPIC_API_KEY", "mine")
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", "/home/me/.claude")
    chat = {"base_url": URL, "model": "qwen", "context_tokens": 131072, "max_output_tokens": 8192}
    env = routing.BACKENDS["claude-local"].env(chat, tmp_path / "home")
    assert env["ANTHROPIC_BASE_URL"] == URL.removesuffix("/v1") and env["CLAUDE_CONFIG_DIR"] == str(tmp_path / "home")
    assert env["ENABLE_TOOL_SEARCH"] == "false"
    assert "ANTHROPIC_API_KEY" not in env and env["ANTHROPIC_AUTH_TOKEN"] == "local"
    assert {value for name, value in env.items() if name.startswith("ANTHROPIC_") and "MODEL" in name} == {"qwen"}
    session = Session("finder", "claude-local", tmp_path, "s", "t", (), {}, tmp_path, chat_config=chat)
    argv = session.route.argv(session, tmp_path / "ctx.json", tmp_path / "mcp.json")
    assert argv[argv.index("--model") + 1] == "qwen"
    # The subscription's own sessions are not touched by any of this.
    assert "ANTHROPIC_BASE_URL" not in routing.BACKENDS["claude"].env({}, tmp_path)


def test_both_subscriptions_can_be_written_in_any_order():
    assert scan("--backend", "codex, claude").backend == "claude,codex"


@pytest.mark.parametrize("argv", [("--local-url", URL), ("--local-model", "qwen"), ("--local-url", URL, "--backend", "local")])
def test_naming_a_local_model_means_only_the_local_model(argv):
    assert scan(*argv).backends_used() == {"local"}


@pytest.mark.parametrize("backend", ["claude", "codex", "claude,codex"])
@pytest.mark.parametrize("local", [("--local-url", URL), ("--local-model", "qwen")])
def test_a_local_model_next_to_a_subscription_is_refused(backend, local):
    with pytest.raises(ConfigError, match="contradicts"):
        scan("--backend", backend, *local)


@pytest.mark.parametrize("backend", ["claude,local", "codex,local", "gemini", ""])
def test_unknown_or_mixed_choices_are_refused(backend, capsys):
    with pytest.raises(SystemExit):
        scan("--backend", backend)


def test_daybreak_is_refused_where_openai_is_not_asked():
    assert scan("--backend", "codex", "--daybreak").agents.codex_daybreak
    task = scan("--api-model", "gpt-x", "--daybreak")
    assert task.agents.chat.daybreak and not task.agents.codex_daybreak
    assert not scan("--api-model", "gpt-x").agents.chat.daybreak
    with pytest.raises(ConfigError, match="--daybreak is for Codex"):
        scan("--backend", "claude", "--daybreak")
    with pytest.raises(ConfigError, match="--daybreak is OpenAI's"):
        scan("--api-model", "claude-x", "--daybreak")


def test_the_command_line_replaces_the_model_of_a_task_file(tmp_path):
    saved = tmp_path / "task.json"
    file = (str(saved),)
    saved.write_text(json.dumps({"project": "p", "image": "i", "language": "c", "backend": "codex", "daybreak": True}))
    assert scan(source=file).daybreak
    assert scan("--backend", "claude", source=file).daybreak is False
    assert scan("--api-model", "gpt-x", source=file).agents.chat.daybreak
    assert scan("--api-model", "claude-x", source=file).daybreak is False
    assert scan("--local-url", URL, source=file).agents.chat.base_url == URL
    saved.write_text(json.dumps({"project": "p", "image": "i", "language": "c", "local_url": URL}))
    assert scan(source=file).agents.chat.base_url == URL
    back = scan("--backend", "claude", source=file)
    assert back.backends_used() == {"claude"} and not back.local_url


def test_the_environment_cannot_pick_a_model(monkeypatch):
    monkeypatch.setenv("FBV3_LOCAL_URL", URL)
    monkeypatch.setenv("FBV3_LOCAL_MODEL", "other")
    task = scan("--backend", "local")
    assert task.agents.chat.base_url == LOCAL_MODEL_URL and task.agents.chat.model == ""


@pytest.mark.parametrize("command", ["resume", "triage", "doctor"])
def test_every_command_that_starts_agents_takes_the_same_choice(command):
    argv = [command, *([] if command == "doctor" else ["run"]), "--backend", "codex,claude"]
    assert build_parser().parse_args(argv).backend == "claude,codex"


@pytest.mark.parametrize("url,failure,said", [
    ("http://127.0.0.1:8080/v1", urllib.error.URLError("refused"), "no server answers at http://127.0.0.1:8080/v1: refused$"),
    ("http://host.docker.internal:8080/v1", urllib.error.URLError("refused"), "must listen there too"),
    ("http://host.docker.internal:8080/v1", ModelError(403, "no"), "refuses requests from the toolbox"),
    ("http://127.0.0.1:8080/v1", ModelError(404, "model HTTP 404: <html>"), "no model server at http://127.0.0.1:8080/v1: it answers HTTP 404$"),
    ("http://127.0.0.1:8080/v1", ModelError(401, "model HTTP 401: bad key", {"error": "bad key"}), "model HTTP 401: bad key"),
])
def test_a_local_model_that_cannot_be_reached_says_why(monkeypatch, url, failure, said):
    def fail(*args, **kwargs):
        raise failure
    monkeypatch.setattr(local, "request_json", fail)
    with pytest.raises((OSError, RuntimeError), match=said):
        local.check_local(ChatModelConfig(base_url=url), timeout=60)


def test_doctor_in_the_toolbox_asks_the_model_beside_it(monkeypatch, capsys):
    asked = []
    monkeypatch.setenv("FBV3_HOST_WORKSPACE", "/work")
    monkeypatch.setattr(local, "check_local", lambda cfg, **_: asked.append(cfg.base_url) or "ok")
    for given in ([], ["--local-url", "http://localhost:8001/v1"]):
        cli.main(["doctor", "--backend", "local", *given])
    assert asked == ["http://host.docker.internal:8080/v1", "http://host.docker.internal:8001/v1"]
