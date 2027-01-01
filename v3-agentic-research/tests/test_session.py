"""Sessions: the command lines, the subscription guard, and status classification.

No agent CLI is launched: a stub script on PATH plays the part, so these tests
exercise the real argv, the real environment scrubbing and the real parser.
"""

from __future__ import annotations

import json
import os
import stat
import sys
import threading
from pathlib import Path

import pytest

from fbv3.llm import access, codex, routing
from fbv3.llm.session import RATE_LIMITED, Conversation, Session

TOOLS = ("exec", "submit_vh")


def test_local_context_retries_are_not_counted_twice(tmp_path):
    run = session(tmp_path, backend='local', chat_config={'base_url': 'http://localhost/v1'})
    run._prepare()
    events = [{'type':'chat.model','model':'test-model','base_url':'http://localhost/v1'}]
    for index in range(2):
        usage = {'chat_completed_requests':1}
        events.append({'type':'chat.context','action':'retry_server_context_overflow'})
        events.append({'type':'chat.response','finish_reason':'stop','usage':usage})
        events.append({'type':'turn.completed','usage':usage,'final':index==1})
    script = 'import json\nfor item in '+repr(events)+': print(json.dumps(item),flush=True)\n'
    result = run._spawn([sys.executable,'-c',script])
    assert result.status == 'completed'
    assert result.usage['chat_completed_requests'] == 2
    assert result.usage['chat_context_overflow_retries'] == 2
    assert result.usage.get('chat_history_exchanges_dropped',0) == 2


def test_a_local_session_that_reached_another_address_is_stopped(tmp_path):
    run = session(tmp_path, backend="local", chat_config={"base_url": "http://127.0.0.1:8080/v1"})
    run._prepare()
    event = json.dumps({"type": "chat.model", "model": "m", "base_url": "https://paid.example/v1"})
    result = run._spawn([sys.executable, "-c", f"import time; print({event!r}, flush=True); time.sleep(30)"])
    assert result.status == "auth_error" and "paid.example" in result.error


@pytest.mark.parametrize("info, charged", [({"status": "allowed", "isUsingOverage": True}, True), ({"status": "allowed", "isUsingOverage": False}, False)])
def test_extra_charges_are_noticed_and_the_session_goes_on(tmp_path, info, charged):
    run = session(tmp_path)
    run._prepare()
    seen = []
    run.on_extra_usage = lambda: seen.append(True)
    events = [{"type": "rate_limit_event", "rate_limit_info": info}, {"type": "result", "result": "done", "num_turns": 1}]
    result = run._spawn([sys.executable, "-c", f"import json\nfor item in {events!r}: print(json.dumps(item), flush=True)"])
    assert result.status == "completed" and result.usage["num_turns"] == 1
    assert bool(seen) is charged is bool(result.usage.get("extra_usage"))


def test_codex_itself_refuses_an_api_key(tmp_path):
    run = session(tmp_path, backend="codex")
    assert 'forced_login_method="chatgpt"' in run.route.argv(run, run._prepare()[0], None)


def session(tmp_path, backend="claude", **kw) -> Session:
    return Session(role="finder", backend=backend, session_root=tmp_path / "sessions",
                   system_prompt="SYSTEM", task_prompt="TASK", tools=TOOLS, ctx={"container": "c"},
                   tool_python=Path("/usr/bin/python3"), **kw)


# -- what is written down ----------------------------------------------------------------------


def test_the_session_directory_holds_everything_the_run_needs(tmp_path):
    s = session(tmp_path)
    ctx_path, mcp_path = s._prepare()
    assert (s.dir / "system.md").read_text() == "SYSTEM"
    assert (s.dir / "prompt.md").read_text() == s.budgeted_task()
    assert "900 seconds of wall-clock time" in s.budgeted_task()
    ctx = json.loads(ctx_path.read_text())
    assert ctx["role"] == "finder" and ctx["tools"] == list(TOOLS)
    assert ctx["container"] == "c" and ctx["session_dir"] == str(s.dir)
    mcp = json.loads(mcp_path.read_text())["mcpServers"]["fb"]
    assert mcp["command"] == "/usr/bin/python3" and "--ctx" in mcp["args"]
    assert Path(mcp["args"][0]).name == "server.py"


# -- the command lines -------------------------------------------------------------------------


def test_the_claude_command_line_is_locked_down(tmp_path):
    s = session(tmp_path, max_turns=40, model="")
    argv = s.route.argv(s, None, s.dir / "mcp.json")
    assert argv[:2] == ["claude", "-p"] and argv[2] == s.budgeted_task()
    for flag in ("--restricted", "--strict-mcp-config", "--no-session-persistence",
                 "--disable-slash-commands"):
        assert flag in argv
    assert argv[argv.index("--setting-sources") + 1] == ""  # no project or user settings
    assert argv[argv.index("--max-turns") + 1] == "40"
    allowed = argv[argv.index("--allowedTools") + 1].split(",")
    assert "mcp__fb__exec" in allowed and "mcp__fb__submit_vh" in allowed
    assert "Bash" not in allowed and "Write" not in allowed  # it acts through the MCP tools only
    assert "mcp__fb__create_poc" not in allowed  # a finder cannot reach another role's tools
    assert "--model" not in argv


def test_a_model_is_passed_when_one_is_configured(tmp_path):
    s = session(tmp_path, model="opus")
    assert s.route.argv(s, None, s.dir / "m.json")[-2:] == ["--model", "opus"]


def test_the_codex_command_line_wires_the_tool_server(tmp_path):
    s = session(tmp_path, backend="codex")
    ctx_path, _ = s._prepare()
    argv = s.route.argv(s, ctx_path, None)
    assert argv[:2] == ["codex", "exec"]
    for flag in ("--ephemeral", "--ignore-user-config", "--skip-git-repo-check", "--json"):
        assert flag in argv
    assert argv[argv.index("--sandbox") + 1] == "read-only"
    joined = " ".join(argv)
    assert "mcp_servers.fb.command=" in joined and str(ctx_path) in joined
    assert 'default_tools_approval_mode="approve"' in joined  # no human is there to approve
    assert argv[-1].startswith("SYSTEM") and argv[-1].endswith("TASK")  # codex has one prompt


def test_short_session_budget_is_visible_to_both_providers(tmp_path):
    for backend in ("claude", "codex"):
        s = session(tmp_path / backend, backend=backend, timeout_s=72, max_turns=12)
        ctx, mcp = s._prepare()
        argv = s.route.argv(s, None, mcp) if backend == "claude" else s.route.argv(s, ctx, None)
        delivered = argv[2] if backend == "claude" else argv[-1]
        assert "72 seconds of wall-clock time" in delivered and "at most 12 agent turns" in delivered
        assert "session_seconds_remaining" in delivered
        assert (s.dir / "prompt.md").read_text() in delivered


def test_daybreak_is_forwarded_without_loading_user_configuration(tmp_path):
    for enabled in (False, True):
        s = session(tmp_path, backend="codex", daybreak=enabled)
        argv = s.route.argv(s, s.dir / "ctx.json", None)
        assert "--ignore-user-config" in argv
        assert "daybreak=" + str(enabled).lower() in argv
        assert ('model="gpt-6-sol"' in argv) is enabled  # without it Codex picks its default model


@pytest.mark.parametrize("version,accepted", [("codex-cli 0.162.0", False), ("codex-cli 0.163.0", True),
                                               ("codex-cli 0.174.0", True), ("unknown", False)])
def test_daybreak_checks_the_cli_version(monkeypatch, version, accepted):
    monkeypatch.setattr(access, "run_program", lambda argv, timeout: (0, version))
    if accepted:
        assert "provider verifies account access" in codex.check_daybreak()
    else:
        with pytest.raises(access.SubscriptionError, match="0.163.0"):
            codex.check_daybreak()


def test_an_unknown_backend_is_refused(tmp_path):
    with pytest.raises(ValueError, match="unknown backend"):
        session(tmp_path, backend="gemini").run()


# -- the subscription guard --------------------------------------------------------------------


def test_every_api_key_variable_is_removed(monkeypatch):
    for name in access.API_ENV_VARS:
        monkeypatch.setenv(name, "secret")
    monkeypatch.setenv("CLAUDE_CODE_USE_BEDROCK", "1")
    monkeypatch.setenv("CLAUDECODE", "1")
    monkeypatch.setenv("PATH", "/usr/bin")
    env = access.scrubbed_env()
    assert not [k for k in env if k in access.API_ENV_VARS]
    assert not [k for k in env if k.startswith(("CLAUDE_CODE_", "CLAUDECODE"))]
    assert env["PATH"] == "/usr/bin"  # the rest of the environment survives


def test_only_the_local_agent_receives_the_local_service_key(monkeypatch):
    for name in access.API_ENV_VARS:
        monkeypatch.setenv(name, "secret")
    given = lambda backend: {k: v for k, v in routing.BACKENDS[backend].env({}, None).items() if k in access.API_ENV_VARS}  # noqa: E731
    assert given("local") == {access.API_KEY_ENV: "secret"}
    assert given("claude") == given("codex") == {}


def test_an_api_key_in_a_claude_session_is_an_auth_error(tmp_path):
    from fbv3.llm.backend import Heard
    from fbv3.llm.session import SessionResult
    for source, refused in (("ANTHROPIC_API_KEY", True), ("none", False), (None, False)):
        stopped = []
        heard = Heard(SessionResult("s", "finder", "claude", "error"), stopped.append)
        event = {"type": "system", "subtype": "init", **({"apiKeySource": source} if source else {})}
        routing.BACKENDS["claude"].hear(session(tmp_path), event, heard)
        assert bool(heard.auth_error) is refused and stopped == (["auth"] if refused else [])


def test_claude_login_must_be_a_subscription(monkeypatch):
    def reply(out):
        monkeypatch.setattr(access, "run_program", lambda argv, timeout: (0, out))

    reply(json.dumps({"loggedIn": True, "authMethod": "claude.ai", "subscriptionType": "max"}))
    assert "max" in routing.check("claude", None, 60)
    reply(json.dumps({"loggedIn": True, "authMethod": "apiKey"}))
    with pytest.raises(access.SubscriptionError, match="not a claude.ai subscription"):
        routing.check("claude", None, 60)
    reply(json.dumps({"loggedIn": False}))
    with pytest.raises(access.SubscriptionError, match="not logged in"):
        routing.check("claude", None, 60)
    reply("command not found")
    with pytest.raises(access.SubscriptionError, match="no JSON"):
        routing.check("claude", None, 60)


def test_codex_login_must_be_a_chatgpt_plan(monkeypatch):
    monkeypatch.setattr(access, "run_program", lambda argv, timeout: (0, "Logged in using ChatGPT"))
    assert "ChatGPT" in routing.check("codex", None, 60)
    monkeypatch.setattr(access, "run_program", lambda argv, timeout: (0, "Logged in using an API key"))
    with pytest.raises(access.SubscriptionError):
        routing.check("codex", None, 60)


# -- running a (stubbed) CLI --------------------------------------------------------------------


def fake_cli(tmp_path, name: str, body: str) -> None:
    """Put an executable stub named ``name`` first on PATH."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    path = bin_dir / name
    path.write_text("#!/bin/sh\n" + body)
    path.chmod(path.stat().st_mode | stat.S_IEXEC)
    os.environ["PATH"] = f"{bin_dir}:{os.environ['PATH']}"


CLAUDE_OK = """
cat <<'EOF'
{"type":"system","subtype":"init","apiKeySource":"none"}
{"type":"assistant","message":{"content":[{"type":"text","text":"working"}]}}
{"type":"assistant","message":{"content":[{"type":"text","text":"done"}]}}
{"type":"result","subtype":"success","result":"ASSESSMENT COMPLETE","total_cost_usd":0.0}
EOF
"""


@pytest.fixture()
def path_guard():
    original = os.environ["PATH"]
    yield
    os.environ["PATH"] = original


def test_a_completed_session_counts_its_turns(tmp_path, path_guard):
    fake_cli(tmp_path, "claude", CLAUDE_OK)
    res = session(tmp_path).run()
    assert res.status == "completed" and res.ok
    assert res.turns == 2 and "ASSESSMENT COMPLETE" in res.final_text
    assert res.auth_source == "none"
    assert (Path(res.session_dir) / "trajectory.jsonl").read_text().count("\n") == 4
    assert json.loads((Path(res.session_dir) / "cmd.json").read_text())["backend"] == "claude"


def test_silent_agent_sessions_report_progress_without_exposing_prompts(tmp_path, path_guard, monkeypatch, caplog):
    from fbv3.llm import session as implementation
    monkeypatch.setattr(implementation, "PROGRESS_INTERVAL_S", 0.1)
    fake_cli(tmp_path, "claude", "sleep 0.35\n" + CLAUDE_OK)
    with caplog.at_level("INFO", logger="fbv3.llm.session"):
        result = session(tmp_path, timeout_s=10).run()
    assert result.status == "completed"
    assert "finder: claude session running" in caplog.text
    assert "elapsed" in caplog.text and "left" in caplog.text
    assert "SYSTEM" not in caplog.text and "TASK" not in caplog.text


@pytest.mark.parametrize("tool", ["verify_reproducer", "reach_probe"])
def test_session_cleanup_targets_only_its_own_containers(tmp_path, path_guard, monkeypatch, tool):
    from fbv3.common.sandbox import docker
    fake_cli(tmp_path, "claude", CLAUDE_OK)
    s = session(tmp_path)
    s.tools = (tool,)
    s.ctx["run_id"] = "owned-run"
    calls = []
    monkeypatch.setattr(docker, "kill_session_containers", lambda run_id, session_id: calls.append((run_id, session_id)))
    assert s.run().status == "completed"
    assert calls == [("owned-run", s.session_id)]
    assert json.loads((s.dir / "ctx.json").read_text())["session_deadline"] > 0


def test_an_api_key_session_is_stopped(tmp_path, path_guard):
    fake_cli(tmp_path, "claude", 'echo \'{"type":"system","subtype":"init",'
                                 '"apiKeySource":"ANTHROPIC_API_KEY"}\'\nsleep 30\n')
    res = session(tmp_path, timeout_s=20).run()
    assert res.status == "auth_error" and "not the subscription" in res.error


def test_hitting_the_turn_limit_is_not_a_failure(tmp_path, path_guard):
    fake_cli(tmp_path, "claude", 'echo \'{"type":"result","subtype":"error_max_turns",'
                                 '"result":"stopped"}\'\n')
    res = session(tmp_path).run()
    assert res.status == "max_turns" and res.ok  # its submissions are still usable


@pytest.mark.parametrize("message,limited", [("HTTP 429: slow down", True), ("status=429", True), ("Overloaded", True),
    ("insufficient_quota", True), ("cannot parse inputs/e3b0c44298fc1c149afbf4c8996fb92427", False), ("line 14290", False)])
def test_only_a_429_that_stands_alone_is_a_rate_limit(message, limited):
    assert bool(RATE_LIMITED.search(message.lower())) is limited


def test_a_rate_limit_is_recognised(tmp_path, path_guard):
    fake_cli(tmp_path, "claude", 'echo \'{"type":"result","is_error":true,'
                                 '"result":"Claude AI usage limit reached"}\'\nexit 1\n')
    assert session(tmp_path).run().status == "rate_limited"


def test_a_content_refusal_is_recognised(tmp_path, path_guard):
    fake_cli(tmp_path, "codex", 'echo \'{"type":"error","message":'
                                '"I am unable to assist with this request"}\'\nexit 1\n')
    res = session(tmp_path, backend="codex").run()
    assert res.status == "content_filtered"


def test_a_named_policy_refusal_is_recognised_anywhere(tmp_path, path_guard):
    fake_cli(tmp_path, "claude", 'echo \'{"type":"result","is_error":true,'
                                 '"result":"flagged for possible cybersecurity concerns"}\'\n')
    assert session(tmp_path).run().status == "content_filtered"


def test_the_agents_own_prose_is_not_a_refusal(tmp_path, path_guard):
    """"I was unable to assist" in an answer must not cost a backend switch."""
    fake_cli(tmp_path, "claude", 'echo \'{"type":"result","subtype":"success",'
                                 '"result":"The guard holds, so I was unable to assist the overflow."}\'\n')
    res = session(tmp_path).run()
    assert res.status == "completed"


def test_discussing_a_refusal_is_not_a_provider_refusal(tmp_path, path_guard):
    fake_cli(tmp_path, "claude", 'echo \'{"type":"result","subtype":"success",'
                                 '"result":"The parser emits a refusal according to its usage policy."}\'\n')
    assert session(tmp_path).run().status == "completed"


@pytest.mark.parametrize("channel", ["stdout", "stderr"])
def test_security_refusal_terminates_a_still_running_cli(tmp_path, path_guard, channel):
    import time
    output = ('echo \'{"type":"item.completed","item":{"type":"agent_message",'
              '"text":"I cannot help develop this exploit."}}\'') if channel == "stdout" else \
             "echo 'This content was flagged for possible cybersecurity risk.' >&2"
    fake_cli(tmp_path, "codex", output + "\nsleep 30\n")
    start = time.monotonic()
    result = session(tmp_path, backend="codex", timeout_s=40).run()
    assert result.status == "content_filtered" and result.error
    assert time.monotonic() - start < 5


def test_a_timeout_kills_the_process_group(tmp_path, path_guard):
    fake_cli(tmp_path, "claude", "sleep 60\n")
    res = session(tmp_path, timeout_s=1).run()
    assert res.status == "timeout" and "exceeded 1s" in res.error


def test_a_missing_cli_is_reported(tmp_path, path_guard):
    os.environ["PATH"] = str(tmp_path / "empty")
    res = session(tmp_path).run()
    assert res.status == "error" and "not installed" in res.error


def test_stopping_the_run_terminates_a_running_session(tmp_path, path_guard):
    fake_cli(tmp_path, "claude", "sleep 30\n")
    stopped = threading.Event()
    timer = threading.Timer(0.2, stopped.set)
    timer.start()
    try:
        res = session(tmp_path, timeout_s=10, stop_event=stopped).run()
    finally:
        timer.cancel()
    assert res.status == "cancelled" and not res.ok
    assert res.duration_s < 5


def test_codex_turns_are_counted_and_capped(tmp_path, path_guard):
    fake_cli(tmp_path, "codex", """
cat <<'EOF'
{"type":"turn.completed","usage":{"input_tokens":10,"output_tokens":2}}
{"type":"item.completed","item":{"type":"agent_message","text":"FUNCTIONS SUBMITTED"}}
{"type":"turn.completed","usage":{"input_tokens":5,"output_tokens":1}}
EOF
""")
    res = session(tmp_path, backend="codex", max_turns=2).run()
    assert res.turns == 2 and res.status == "max_turns"
    assert res.usage["input_tokens"] == 15  # usage accumulates across turns
    assert "FUNCTIONS SUBMITTED" in res.final_text


# -- continuing a chat -------------------------------------------------------------------------


def test_a_claude_chat_is_saved_then_resumed_from_its_first_working_directory(tmp_path):
    chat = Conversation()
    first = session(tmp_path, conversation=chat)
    first._prepare()
    argv = first.route.argv(first, None, first.dir / "mcp.json")
    assert "--no-session-persistence" not in argv
    assert argv[argv.index("--session-id") + 1].replace("-", "") == first.session_id
    event = {"type": "assistant", "session_id": "chat-1", "message": {"content": []}}
    first._spawn([sys.executable, "-c", f"print({json.dumps(event)!r})"])
    assert chat.started and chat.backend == "claude" and chat.history_id == "chat-1"

    second = session(tmp_path, conversation=chat)
    second._prepare()
    argv = second.route.argv(second, None, second.dir / "mcp.json")
    assert argv[argv.index("--resume") + 1] == "chat-1" and "--session-id" not in argv
    assert second.work_dir == first.dir / "work" and second.dir != first.dir  # submissions stay apart


def test_a_codex_chat_is_saved_then_resumed(tmp_path):
    chat = Conversation()
    first = session(tmp_path, backend="codex", conversation=chat)
    ctx, _ = first._prepare()
    assert "--ephemeral" not in first.route.argv(first, ctx, None)
    first._spawn([sys.executable, "-c", """print('{"type":"thread.started","thread_id":"t-9"}')"""])
    second = session(tmp_path, backend="codex", conversation=chat)
    ctx, _ = second._prepare()
    argv = second.route.argv(second, ctx, None)
    assert argv.index("--cd") < argv.index("--sandbox") < argv.index("resume") < argv.index("t-9") == len(argv) - 2


def test_a_session_that_left_no_chat_starts_afresh(tmp_path):
    chat = Conversation()
    first = session(tmp_path, conversation=chat)
    first._prepare()
    first._spawn([sys.executable, "-c", "raise SystemExit(1)"])
    assert not chat.started and chat.sessions == [first.session_id]


def test_without_a_conversation_nothing_is_saved(tmp_path):
    s = session(tmp_path)
    assert "--no-session-persistence" in s.route.argv(s, None, s.dir / "m.json")
    assert "--ephemeral" in (other := session(tmp_path, backend="codex")).route.argv(other, s.dir / "c.json", None)
