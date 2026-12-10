"""A local user's model protocol and real FBv3 tool submissions."""

import json
import os
import shutil
import subprocess
import sys
import threading
from dataclasses import asdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from fbv3.cli import build_parser, task_from_args
from fbv3.config import ConfigError, LocalModelConfig
from fbv3.runtime.local_api import check_local, validate_url
from fbv3.runtime.session import Session

RESEARCH = ("The public parse API accepts a byte buffer and its explicit length. "
            "The caller owns that buffer for the duration of the call. Success returns a parsed value; "
            "malformed input returns an error. The harness must release successful values and preserve the documented length contract.")


@pytest.fixture
def model_server():
    requests = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def send_json(self, value):
            body = json.dumps(value).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path == "/props":
                self.send_json({"default_generation_settings": {"n_ctx": 16384}, "build_info": "local-test-build"})
                return
            assert self.path == "/v1/models"
            self.send_json({"data": [{"id": "test-local-model"}]})

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            history = any("HISTORY_TEST" in str(m.get("content", "")) for m in body.get("messages", []))
            previous = [m for m in body.get("messages", []) if m["role"] == "tool"]
            if self.path == "/v1/chat/completions/input_tokens":
                oversized = any("CONTEXT_TEST" in str(m.get("content", "")) for m in body.get("messages", []))
                near_limit = any("NEAR_LIMIT_TEST" in str(m.get("content", "")) for m in body.get("messages", []))
                self.send_json({"input_tokens": 20000 if oversized else 15000 if near_limit else
                                13800 if history and len(previous) >= 2 else 100})
                return
            requests.append(body)
            assert self.path == "/v1/chat/completions"
            if not body.get("stream"):
                self.send_json({"choices": [{"message": {"tool_calls": [{"function": {
                    "name": "fbv3_ready", "arguments": '{"value":"ready"}'}}]}}]})
                return
            if any("REFUSAL_TEST" in str(m.get("content", "")) for m in body["messages"]):
                chunks = [{"delta": {"refusal": "Provider returned a refusal."}, "finish_reason": "content_filter"}]
            elif history and previous and any(item.get("name") == "parse2" for item in json.loads(previous[-1]["content"]).get("accepted", [])):
                chunks = [{"delta": {"content": "Completed the map."},
                           "finish_reason": "length" if body["max_tokens"] < 4096 else "stop"}]
            elif previous and json.loads(previous[-1]["content"]).get("ok") and not history:
                chunks = [{"delta": {"content": "Submitted the source-backed research."}, "finish_reason": "stop"}]
            else:
                tool = body["tools"][0]["function"]["name"]
                arguments = {"functions": [{"name": "parse", "reason": "Public parser"}]} if tool == "submit_functions" else {"report": RESEARCH}
                if history and previous:
                    arguments = {"functions": [{"name": "parse2", "reason": "Second public parser"}]}
                if not previous and any("SHORT_REPORT_TEST" in str(m.get("content", "")) for m in body["messages"]):
                    arguments = {"report": "Too short."}
                serialized = json.dumps(arguments)
                chunks = [
                    {"delta": {"tool_calls": [{"index": 0, "id": "call-one", "function": {"name": tool, "arguments": serialized[:12]}}]}},
                    {"delta": {"tool_calls": [{"index": 0, "function": {"arguments": serialized[12:]}}]}, "finish_reason": "tool_calls"},
                ]
            payload = "".join("data: " + json.dumps({"choices": [c]}) + "\n\n" for c in chunks) + "data: [DONE]\n\n"
            data = payload.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}/v1", requests
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_local_selection_never_requires_or_falls_back_to_subscription(tmp_path):
    args = build_parser().parse_args(["scan", str(tmp_path), "--backend", "local", "--local-url",
                                     "http://127.0.0.1:8123/v1", "--local-model", "my-model", "--profile", "small", "--dry-run"])
    task = task_from_args(args)
    assert task.backends_used() == {"local"}
    assert not task.agents.fallback and not task.agents.alternate
    assert task.agents.local.base_url == "http://127.0.0.1:8123/v1"
    assert task.agents.local.model == "my-model"
    assert all(r.backend == "local" for r in task.agents.roles.values())


@pytest.mark.parametrize("url", ["https://example.com/v1", "http://192.168.1.5/v1", "http://localhost@evil.example/v1",
                                     "http://localhost/v1?redirect=elsewhere", "file:///tmp/model", "http://localhost:bad/v1"])
def test_local_mode_rejects_nonlocal_or_ambiguous_destinations(url):
    with pytest.raises(ConfigError):
        validate_url(url)


def test_real_session_exchanges_tool_calls_with_its_local_server(tmp_path, model_server, monkeypatch):
    url, requests = model_server
    # Ambient cloud credentials and proxy settings must not route this session.
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:1")
    monkeypatch.setenv("OPENAI_BASE_URL", "https://example.com/v1")
    cfg = LocalModelConfig(base_url=url)
    assert "tool calling verified" in check_local(cfg)
    session = Session(role="researcher", backend="local", session_root=tmp_path / "sessions",
                      system_prompt="Research the public API.", task_prompt="Submit the report.",
                      tools=("submit_report",), ctx={}, tool_python=Path(sys.executable),
                      local_config=asdict(cfg), timeout_s=30, max_turns=1)
    result = session.run()
    assert result.status == "completed", result.error
    assert result.turns == 1
    assert result.auth_source == "local" and result.usage["model"] == "test-local-model"
    assert (result.out_dir / "report.md").read_text() == RESEARCH
    exchanges = [r for r in requests if r.get("stream")]
    assert len(exchanges) == 1
    assert [t["function"]["name"] for t in exchanges[0]["tools"]] == ["submit_report"]
    assert "FBv3 accepted submit_report" in result.final_text
    assert os.path.isfile(session.dir / "trajectory.jsonl")


def test_nonterminal_submission_returns_the_real_tool_result_to_the_model(tmp_path, model_server):
    url, requests = model_server
    session = Session(role="mapper", backend="local", session_root=tmp_path / "sessions",
                      system_prompt="Map public parser functions.", task_prompt="Submit the map.",
                      tools=("submit_functions",), ctx={}, tool_python=Path(sys.executable),
                      local_config=asdict(LocalModelConfig(base_url=url)), timeout_s=30, max_turns=4)
    result = session.run()
    assert result.status == "completed", result.error
    assert result.turns == 2
    assert json.loads((result.out_dir / "functions.jsonl").read_text())["name"] == "parse"
    exchanges = [r for r in requests if r.get("stream")]
    tool = next(m for m in exchanges[1]["messages"] if m["role"] == "tool")
    assert tool["tool_call_id"] == "call-one"
    assert json.loads(tool["content"])["accepted"][0]["name"] == "parse"


def test_rejected_submission_gets_corrected_before_the_session_completes(tmp_path, model_server):
    url, requests = model_server
    session = Session(role="researcher", backend="local", session_root=tmp_path / "sessions",
                      system_prompt="Research the public API.", task_prompt="SHORT_REPORT_TEST",
                      tools=("submit_report",), ctx={}, tool_python=Path(sys.executable),
                      local_config=asdict(LocalModelConfig(base_url=url)), timeout_s=30, max_turns=4)
    result = session.run()
    assert result.status == "completed" and result.turns == 2, result.error
    assert (result.out_dir / "report.md").read_text() == RESEARCH
    tool = next(m for m in requests[1]["messages"] if m["role"] == "tool")
    assert json.loads(tool["content"])["ok"] is False


def test_an_oversized_initial_task_fails_before_inference(tmp_path, model_server):
    url, requests = model_server
    session = Session(role="researcher", backend="local", session_root=tmp_path / "sessions",
                      system_prompt="Research the public API.", task_prompt="CONTEXT_TEST",
                      tools=("submit_report",), ctx={}, tool_python=Path(sys.executable),
                      local_config=asdict(LocalModelConfig(base_url=url)), timeout_s=30, max_turns=4)
    result = session.run()
    assert result.status == "error" and "increase the server context" in result.error
    assert not requests


def test_large_evidence_can_use_the_context_left_for_a_short_submission(tmp_path, model_server):
    url, requests = model_server
    session = Session(role="researcher", backend="local", session_root=tmp_path / "sessions",
                      system_prompt="Research the public API.", task_prompt="NEAR_LIMIT_TEST",
                      tools=("submit_report",), ctx={}, tool_python=Path(sys.executable),
                      local_config=asdict(LocalModelConfig(base_url=url)), timeout_s=30, max_turns=4)
    result = session.run()
    assert result.status == "completed", result.error
    assert (result.out_dir / "report.md").read_text() == RESEARCH
    assert 1024 <= requests[0]["max_tokens"] < 4096
    assert 15000 + requests[0]["max_tokens"] <= 16384


def test_truncated_adaptive_output_retries_with_more_room_without_repeating_tools(tmp_path, model_server):
    url, requests = model_server
    session = Session(role="mapper", backend="local", session_root=tmp_path / "sessions",
                      system_prompt="Map public parser functions.", task_prompt="HISTORY_TEST",
                      tools=("submit_functions",), ctx={}, tool_python=Path(sys.executable),
                      local_config=asdict(LocalModelConfig(base_url=url)), timeout_s=30, max_turns=4)
    result = session.run()
    assert result.status == "completed" and result.turns == 3, result.error
    records = [json.loads(line) for line in (result.out_dir / "functions.jsonl").read_text().splitlines()]
    assert [item["name"] for item in records] == ["parse", "parse2"]
    assert len(requests) == 4 and 2048 <= requests[2]["max_tokens"] < 4096
    assert requests[3]["max_tokens"] == 4096


def test_local_preflight_never_probes_cloud_logins(tmp_path, model_server, monkeypatch):
    from fbv3.run import _backends
    from fbv3.runtime import auth
    url, _ = model_server
    args = build_parser().parse_args(["scan", str(tmp_path), "--backend", "local", "--local-url", url,
                                     "--profile", "small", "--dry-run"])
    task = task_from_args(args)
    def forbidden():
        raise AssertionError("a local scan must not probe a subscription login")
    monkeypatch.setattr(auth, "CHECKS", {"claude": forbidden, "codex": forbidden})
    result = _backends(task)
    assert len(result) == 1 and result[0][0:2] == ("local", True)


def test_local_provider_refusal_is_preserved_and_stops_the_session(tmp_path, model_server):
    url, requests = model_server
    session = Session(role="researcher", backend="local", session_root=tmp_path / "sessions",
                      system_prompt="Research the public API.", task_prompt="REFUSAL_TEST",
                      tools=("submit_report",), ctx={}, tool_python=Path(sys.executable),
                      local_config=asdict(LocalModelConfig(base_url=url)), timeout_s=30, max_turns=4)
    result = session.run()
    assert result.status == "content_filtered"
    assert len(requests) == 1
    assert not (result.out_dir / "report.md").exists()


def test_actual_token_count_keeps_source_history_that_still_fits(model_server):
    from fbv3.runtime.local_worker import fit_messages
    url, _ = model_server
    messages = [{"role": "system", "content": "Inspect source."}, {"role": "user", "content": "Find public entries."},
                {"role": "assistant", "tool_calls": [{"id": "first"}]},
                {"role": "tool", "tool_call_id": "first", "content": "source line\n" * 2000},
                {"role": "assistant", "tool_calls": [{"id": "second"}]},
                {"role": "tool", "tool_call_id": "second", "content": "README contract"}]
    fitted, supported, output = fit_messages(url, {"model": "test-local-model", "messages": messages}, 4096, 1024, 10, None)
    assert supported and fitted == messages and output == 1024


@pytest.mark.parametrize("launcher", ["bash", "pwsh"])
def test_portable_model_launcher_runs_on_the_host_without_docker(tmp_path, launcher):
    if launcher == "bash" and os.name == "nt":
        pytest.skip("Windows uses the PowerShell host launcher")
    executable = shutil.which(launcher)
    if not executable:
        pytest.skip(f"{launcher} is unavailable")
    program = tmp_path / "print_args.py"
    program.write_text("import json,sys\nprint(json.dumps(sys.argv[1:]))\n")
    if os.name == "nt":
        binary = tmp_path / "llama.cmd"
        binary.write_text(f'@"{sys.executable}" "{program}" %*\r\n')
    else:
        binary = tmp_path / "llama"
        binary.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{program}" "$@"\n')
        binary.chmod(0o755)
    root = Path(__file__).resolve().parents[1]
    argv = [executable, str(root / "fbv3.sh")] if launcher == "bash" else [executable, "-NoProfile", "-File", str(root / "fbv3.ps1")]
    result = subprocess.run([*argv, "model", "serve", "--model", "/path with spaces/model.gguf"],
                            env={**os.environ, "PATH": str(tmp_path) + os.pathsep + os.environ.get("PATH", "")},
                            capture_output=True, text=True, timeout=15)
    assert result.returncode == 0, result.stderr
    args = json.loads(result.stdout.splitlines()[-1])
    assert args[:2] == ["serve", "-hf"]
    assert args[args.index("--host") + 1] == "127.0.0.1"
    assert args[-2:] == ["--model", "/path with spaces/model.gguf"]
