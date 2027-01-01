"""A local user's model protocol and real FBv3 tool submissions."""

import json
import os
import sys
import threading
from dataclasses import asdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from context_runtime import RUNTIME
from fbv3.cli import build_parser, task_from_args
from fbv3.common.config import ConfigError, ChatModelConfig
from fbv3.llm.backend import ModelError
from fbv3.llm.local import check_local, request_json, validate_url
from fbv3.llm.session import Session

RESEARCH = ("The public parse API accepts a byte buffer and its explicit length. "
            "The caller owns that buffer for the duration of the call. Success returns a parsed value; "
            "malformed input returns an error. The harness must release successful values and preserve the documented length contract.")


@pytest.fixture
def model_server():
    class Requests(list):
        required_token = ""

    requests = Requests()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def send_json(self, value, status=200):
            body = json.dumps(value).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def authorized(self):
            if requests.required_token and self.headers.get("Authorization") != "Bearer " + requests.required_token:
                self.send_json({"error": {"message": "Invalid credential: " + self.headers.get("Authorization", "")}}, 401)
                return False
            return True

        def do_GET(self):
            if not self.authorized():
                return
            if self.path == "/v1/echo-error":
                self.send_json({"error": {"message": self.headers.get("Authorization", "")}}, 400)
                return
            if self.path == "/props":
                self.send_json({"default_generation_settings": {"n_ctx": 16384}, "build_info": "local-test-build"})
                return
            assert self.path == "/v1/models"
            self.send_json({"data": [{"id": "test-local-model"}]})

        def do_POST(self):
            if not self.authorized():
                return
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            history = any("HISTORY_TEST" in str(m.get("content", "")) for m in body.get("messages", []))
            server_context = any("SERVER_CONTEXT_TEST" in str(m.get("content", "")) for m in body.get("messages", []))
            failed_context = any("FAILED_SERVER_CONTEXT_TEST" in str(m.get("content", "")) for m in body.get("messages", []))
            previous = [m for m in body.get("messages", []) if m["role"] == "tool"]
            if self.path == "/v1/chat/completions/input_tokens":
                if server_context:
                    self.send_json({"error":{"message":"Not Found"}}, 404)
                    return
                oversized = any("CONTEXT_TEST" in str(m.get("content", "")) for m in body.get("messages", []))
                near_limit = any("NEAR_LIMIT_TEST" in str(m.get("content", "")) for m in body.get("messages", []))
                self.send_json({"input_tokens": 20000 if oversized else 15000 if near_limit else
                                13800 if history and len(previous) >= 2 else 100})
                return
            requests.append(body)
            assert self.path == "/v1/chat/completions"
            if server_context and (len(previous) >= 2 or failed_context and previous and any(
                    item.get("name") == "parse2" for item in json.loads(previous[-1]["content"]).get("accepted", []))):
                self.send_json({"error":{"code":"context_length_exceeded", "message":"too many tokens"}}, 400)
                return
            if body["tools"][0]["function"]["name"] == "fbv3_ready":
                chunks = ([{"delta": {"content": json.loads(previous[-1]["content"])["token"]}, "finish_reason": "stop"}]
                    if previous else [{"delta": {"reasoning_content": "Check readiness.", "tool_calls": [{"index": 0,
                        "id": "ready-call", "function": {"name": "fbv3_ready", "arguments": '{"value":"ready"}'}}]},
                        "finish_reason": "tool_calls"}])
            elif any("REFUSAL_TEST" in str(m.get("content", "")) for m in body["messages"]):
                chunks = [{"delta": {"refusal": "Provider returned a refusal."}, "finish_reason": "content_filter"}]
            elif any("CONDITION_SUBMISSION_TEST " in str(m.get("content", "")) for m in body["messages"]):
                names = {item["function"]["name"] for item in body["tools"]}
                tool = "submit_functions" if "submit_functions" in names else "submit_condition_analysis"
                assigned = next(json.loads(m["content"].split("CONDITION_SUBMISSION_TEST ", 1)[1])
                    for m in body["messages"] if "CONDITION_SUBMISSION_TEST " in str(m.get("content", "")))
                arguments = ({"functions": [{"name": "parse", "reason": "Public parser"}]}
                    if tool == "submit_functions" else assigned)
                chunks = [{"delta": {"tool_calls": [{"index": 0, "id": "condition-call",
                    "function": {"name": tool, "arguments": json.dumps(arguments)}}]}, "finish_reason": "tool_calls"}]
            elif any("TRIAGE_FINALIZATION_TEST" in str(m.get("content", "")) for m in body["messages"]):
                names = {item["function"]["name"] for item in body["tools"]}
                if "submit_functions" in names:
                    tool, arguments = "submit_functions", {"functions": [{"name": "parse", "reason": "Public parser"}]}
                elif "verify_reproducer" in names:
                    tool, arguments = "verify_reproducer", {"bundle_dir": "missing"}
                else:
                    tool, arguments = "submit_triage", {"verdict": "needs_review", "title": "Pending",
                        "summary": "The production bundle is missing.", "root_cause": "", "suggested_fix": "", "production_notes": "Verification failed."}
                chunks = [{"delta": {"tool_calls": [{"index": 0, "id": "triage-closing-call",
                    "function": {"name": tool, "arguments": json.dumps(arguments)}}]}, "finish_reason": "tool_calls"}]
            elif any("LOOPING_SUBMISSION_TEST" in str(m.get("content", "")) for m in body["messages"]):
                names = {item["function"]["name"] for item in body["tools"]}
                tool = "submit_functions" if "submit_functions" in names else "submit_report"
                arguments = ({"functions": [{"name": "parse", "reason": "Public parser"}]} if tool == "submit_functions"
                    else {"report": RESEARCH if any(item.get("name") == "submit_report" for item in previous) else "Too short."})
                chunks = [{"delta": {"tool_calls": [{"index": 0, "id": "closing-call",
                    "function": {"name": tool, "arguments": json.dumps(arguments)}}]}, "finish_reason": "tool_calls"}]
            elif any("NEVER_SUBMISSION_TEST" in str(m.get("content", "")) for m in body["messages"]) or (
                    any("MISSING_SUBMISSION_TEST" in str(m.get("content", "")) for m in body["messages"]) and not any(
                    "required submission has not been accepted" in str(m.get("content", "")) for m in body["messages"])):
                chunks = [{"delta": {"reasoning_content": "I still need to submit the result."}, "finish_reason": "stop"}]
            elif any("REPEATED_TRUNCATION_TEST" in str(m.get("content", "")) for m in body["messages"]) or (
                    any("TRUNCATED_CALL_TEST" in str(m.get("content", "")) for m in body["messages"]) and not any(
                    "last response exceeded" in str(m.get("content", "")) for m in body["messages"])):
                tool = body["tools"][0]["function"]["name"]
                chunks = [{"delta": {"tool_calls": [{"index": 0, "id": "partial-call",
                    "function": {"name": tool, "arguments": '{"functions": [{"name": "discarded"'}}]},
                    "finish_reason": "length"}]
            elif history and previous and any(item.get("name") == "parse2" for item in json.loads(previous[-1]["content"]).get("accepted", [])):
                chunks = [{"delta": {"content": "Completed the map."},
                           "finish_reason": "length" if body["max_tokens"] < 4096 else "stop"}]
            elif previous and json.loads(previous[-1]["content"]).get("ok") and not history:
                chunks = [{"delta": {"content": "Submitted the source-backed research."}, "finish_reason": "stop"}]
            else:
                tool = body["tools"][0]["function"]["name"]
                arguments = {"functions": [{"name": "parse", "reason": "Public parser"}]} if tool == "submit_functions" else {"report": RESEARCH}
                if tool == "submit_functions" and any("LARGE_INDEX_TEST" in str(m.get("content", "")) for m in body["messages"]):
                    arguments = {"functions": [{"name": f"parse_{i}", "reason": "Measured parser function"} for i in range(500)]}
                if history and previous:
                    arguments = {"functions": [{"name": "parse2", "reason": "Second public parser"}]}
                if not previous and any("SHORT_REPORT_TEST" in str(m.get("content", "")) for m in body["messages"]):
                    arguments = {"report": "Too short."}
                serialized = json.dumps(arguments)
                if not previous and any("BROKEN_ARGUMENTS_TEST" in str(m.get("content", "")) for m in body["messages"]):
                    serialized = '{"functions": [{"name": "par\\e"}]}'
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


def test_local_selection_never_involves_a_subscription(tmp_path):
    args = build_parser().parse_args(["scan", "--language", "c", str(tmp_path), "--backend", "local", "--local-url",
                                     "http://127.0.0.1:8123/v1", "--local-model", "my-model", "--profile", "small"])
    task = task_from_args(args)
    assert task.backends_used() == {"local"}
    assert task.agents.chat.base_url == "http://127.0.0.1:8123/v1"
    assert task.agents.chat.model == "my-model"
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
    cfg = ChatModelConfig(base_url=url, context_tokens=16384, family="qwen", reasoning_effort="high", sampling={"temperature": 1.0, "top_k": 20})
    assert "tool calling verified" in check_local(cfg, timeout=60)
    session = Session(role="seed", backend="local", session_root=tmp_path / "sessions",
                      system_prompt="Research the public API.", task_prompt="Submit the report.",
                      tools=("submit_report",), ctx={"language": "jvm"}, tool_python=Path(sys.executable),
                      chat_config=asdict(cfg), timeout_s=30, max_turns=1)
    result = session.run()
    assert result.status == "completed", result.error
    assert result.turns == 1
    assert result.usage["chat_completed_requests"] == 1
    assert result.auth_source == "local" and result.usage["model"] == "test-local-model"
    assert (result.out_dir / "report.md").read_text() == RESEARCH
    exchanges = [r for r in requests if r.get("stream") and r["tools"][0]["function"]["name"] != "fbv3_ready"]
    assert len(exchanges) == 1
    assert [t["function"]["name"] for t in exchanges[0]["tools"]] == ["submit_report"]
    assert exchanges[0]["temperature"] == 1.0 and exchanges[0]["top_k"] == 20
    assert exchanges[0]["chat_template_kwargs"] == {"reasoning_effort": "high", "enable_thinking": True,
                                                    "preserve_thinking": True}
    assert exchanges[0]["tools"][0]["function"]["parameters"]["additionalProperties"] is False
    assert "FBv3 accepted submit_report" in result.final_text
    assert os.path.isfile(session.dir / "trajectory.jsonl")


def test_authenticated_local_service_works_without_saving_the_key(tmp_path, model_server, monkeypatch):
    url, requests = model_server
    credential = 'local-test-secret-"escaped"'
    requests.required_token = credential
    monkeypatch.delenv("FBV3_API_KEY", raising=False)
    with pytest.raises(ModelError) as rejected:
        request_json(url, "models")
    assert rejected.value.status == 401
    monkeypatch.setenv("FBV3_API_KEY", credential)
    cfg = ChatModelConfig(base_url=url, context_tokens=16384)
    assert "tool calling verified" in check_local(cfg, timeout=60)
    session = Session(role="seed", backend="local", session_root=tmp_path / "sessions",
                      system_prompt="Research the public API.", task_prompt="Submit the report.",
                      tools=("submit_report",), ctx={"language": "jvm"}, tool_python=Path(sys.executable),
                      chat_config=asdict(cfg), timeout_s=30, max_turns=1)
    result = session.run()
    assert result.status == "completed", result.error
    assert (result.out_dir / "report.md").read_text() == RESEARCH
    with pytest.raises(ModelError) as echoed:
        request_json(url, "echo-error")
    assert echoed.value.details == {"error": {"message": "Bearer [REDACTED]"}}
    assert credential not in str(echoed.value)
    for path in session.dir.rglob("*"):
        if path.is_file() and not path.is_symlink():
            data = path.read_bytes()
            assert credential.encode() not in data, path
            assert json.dumps(credential)[1:-1].encode() not in data, path


@pytest.mark.parametrize("credential", ["newline\r\nInjected: value", "a b", "a\t", "密码"])
def test_invalid_local_credentials_are_rejected_without_disclosure(monkeypatch, credential):
    monkeypatch.setenv("FBV3_API_KEY", credential)
    with pytest.raises(ConfigError) as exc:
        request_json("http://127.0.0.1:1/v1", "models")
    assert str(exc.value) == "FBV3_API_KEY must contain only visible ASCII characters"


def test_nonterminal_submission_returns_the_real_tool_result_to_the_model(tmp_path, model_server):
    url, requests = model_server
    session = Session(role="mapper", backend="local", session_root=tmp_path / "sessions",
                      system_prompt="Map public parser functions.", task_prompt="Submit the map.",
                      tools=("submit_functions",), ctx={}, tool_python=Path(sys.executable),
                      chat_config=asdict(ChatModelConfig(base_url=url, context_tokens=16384)), timeout_s=30, max_turns=4)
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
    session = Session(role="seed", backend="local", session_root=tmp_path / "sessions",
                      system_prompt="Research the public API.", task_prompt="SHORT_REPORT_TEST",
                      tools=("submit_report",), ctx={"language": "jvm"}, tool_python=Path(sys.executable),
                      chat_config=asdict(ChatModelConfig(base_url=url, context_tokens=16384)), timeout_s=30, max_turns=4)
    result = session.run()
    assert result.status == "completed" and result.turns == 2, result.error
    assert (result.out_dir / "report.md").read_text() == RESEARCH
    tool = next(m for m in requests[1]["messages"] if m["role"] == "tool")
    assert json.loads(tool["content"])["ok"] is False


def test_terminal_role_reserves_turns_and_repairs_rejected_final_submission(tmp_path, model_server):
    url, requests = model_server
    session = Session(role="seed", backend="local", session_root=tmp_path / "sessions",
        system_prompt="Research the public API.", task_prompt="LOOPING_SUBMISSION_TEST",
        tools=("submit_functions", "submit_report"), ctx={"language": "jvm"}, tool_python=Path(sys.executable),
        chat_config=asdict(ChatModelConfig(base_url=url, context_tokens=16384)), timeout_s=30, max_turns=8)
    result = session.run()
    assert result.status == "completed" and result.turns == 8, result.error
    assert result.usage["chat_submission_finalizations"] == 1
    assert (result.out_dir / "report.md").read_text() == RESEARCH
    assert all({t["function"]["name"] for t in p["tools"]} == {"submit_report"} for p in requests[-2:])
    previous = [m for m in requests[-1]["messages"] if m["role"] == "tool"]
    assert json.loads(previous[-1]["content"])["ok"] is False
    assert json.loads(previous[-1]["content"])["session_turns_remaining"] == 1
    assert any(json.loads(m["content"]).get("identical_call_count", 0) >= 2 for m in previous)


def test_triager_can_finish_production_verification_during_finalization(tmp_path, model_server):
    url, requests = model_server
    session = Session(role="triager", backend="local", session_root=tmp_path / "sessions",
        system_prompt="Triage the saved crash.", task_prompt="TRIAGE_FINALIZATION_TEST",
        tools=("submit_functions", "exec", "verify_reproducer", "submit_triage"),
        ctx={"ws_root": str(tmp_path)}, tool_python=Path(sys.executable),
        chat_config=asdict(ChatModelConfig(base_url=url, context_tokens=16384)), timeout_s=30, max_turns=8)
    result = session.run()
    assert result.status == "completed" and result.turns == 7, result.error
    assert result.usage["chat_submission_finalizations"] == 1
    assert json.loads((result.out_dir / "triage.json").read_text())["verdict"] == "needs_review"
    assert {t["function"]["name"] for t in requests[-2]["tools"]} == {"exec", "verify_reproducer", "submit_triage"}
    assert {t["function"]["name"] for t in requests[-1]["tools"]} == {"submit_triage"}
    previous = [m for m in requests[-1]["messages"] if m["role"] == "tool"]
    assert previous[-1]["name"] == "verify_reproducer" and not json.loads(previous[-1]["content"])["ok"]


def test_assigned_condition_session_finishes_at_its_accepted_queue_submission(tmp_path, model_server):
    from fbv3.core.conditions import ConditionQueue, identifier
    from fbv3.core.context import ContextStore
    url, requests = model_server
    (tmp_path / "src").mkdir()
    (tmp_path / "src/a.c").write_text("int parse(int n) {\n return n;\n}\n")
    manifest = {**RUNTIME, "source": "protocol-test"}
    ledger = ContextStore(tmp_path, identifier(manifest))
    ledger.initialize(manifest)
    context = ledger.add_context({"location": {"file": "a.c", "line": 2}, "condition": "return 4",
        "seed_sha256": "a" * 64, "call_path": [], "citations": ["a.c:1-3"]})
    queue = ConditionQueue(ledger.path, ledger.identity).initialize()
    task_id = queue.add(queue.definition(context_id=context, root_context_id=context,
        function={"name": "parse", "file": "a.c", "line": 1, "end_line": 3},
        necessary_condition="return 4", seed_sha256="a" * 64))
    assigned = queue.claim()
    arguments = {"task_id": task_id, "paths": [{"kind": "blocked", "description": "needs a measured caller input",
        "citations": ["a.c:1-3"]}]}
    session = Session(role="breaker", backend="local", session_root=tmp_path / "sessions",
        system_prompt="Complete the assigned source condition.", task_prompt="CONDITION_SUBMISSION_TEST " + json.dumps(arguments),
        tools=("submit_functions", "submit_condition_analysis", "submit_report"),
        ctx={"ws_root": str(tmp_path), "context_identity": ledger.identity, "language": "c",
             "condition_kind": "analyze", "condition_task_id": task_id, "condition_lease_token": assigned["lease_token"]},
        tool_python=Path(sys.executable), chat_config=asdict(ChatModelConfig(base_url=url, context_tokens=16384)), timeout_s=30, max_turns=8)
    result = session.run()
    assert result.status == "completed" and result.turns == 7, result.error
    assert queue.get(task_id)["state"] == "complete"
    assert json.loads((result.out_dir / "condition-result.json").read_text())["task_id"] == task_id
    assert not (result.out_dir / "report.md").exists()
    assert {t["function"]["name"] for t in requests[-1]["tools"]} == {"submit_condition_analysis"}
    assert "FBv3 accepted submit_condition_analysis" in result.final_text


@pytest.mark.parametrize("marker,expected,requests_expected", [
    ("MISSING_SUBMISSION_TEST", "completed", 2),
    ("NEVER_SUBMISSION_TEST", "error", 3),
])
def test_terminal_role_repairs_a_missing_submission_with_a_finite_limit(
        tmp_path, model_server, marker, expected, requests_expected):
    url, requests = model_server
    session = Session(role="seed", backend="local", session_root=tmp_path / "sessions",
                      system_prompt="Research the public API.", task_prompt=marker,
                      tools=("submit_report",), ctx={"language": "jvm"}, tool_python=Path(sys.executable),
                      chat_config=asdict(ChatModelConfig(base_url=url, context_tokens=16384)), timeout_s=30, max_turns=6)
    result = session.run()
    assert result.status == expected, result.error
    assert len([request for request in requests if request.get("stream")]) == requests_expected
    assert result.usage["chat_completed_requests"] == requests_expected
    if expected == "completed":
        assert (result.out_dir / "report.md").read_text() == RESEARCH
    else:
        assert "without an accepted submit_report" in result.error
        assert not (result.out_dir / "report.md").exists()


def test_an_oversized_initial_task_fails_before_inference(tmp_path, model_server):
    url, requests = model_server
    session = Session(role="seed", backend="local", session_root=tmp_path / "sessions",
                      system_prompt="Research the public API.", task_prompt="CONTEXT_TEST",
                      tools=("submit_report",), ctx={"language": "jvm"}, tool_python=Path(sys.executable),
                      chat_config=asdict(ChatModelConfig(base_url=url, context_tokens=16384)), timeout_s=30, max_turns=4)
    result = session.run()
    assert result.status == "error" and "increase the context of the server" in result.error
    assert not requests


def test_large_evidence_can_use_the_context_left_for_a_short_submission(tmp_path, model_server):
    url, requests = model_server
    session = Session(role="seed", backend="local", session_root=tmp_path / "sessions",
                      system_prompt="Research the public API.", task_prompt="NEAR_LIMIT_TEST",
                      tools=("submit_report",), ctx={"language": "jvm"}, tool_python=Path(sys.executable),
                      chat_config=asdict(ChatModelConfig(base_url=url, context_tokens=16384)), timeout_s=30, max_turns=4)
    result = session.run()
    assert result.status == "completed", result.error
    assert (result.out_dir / "report.md").read_text() == RESEARCH
    assert 1024 <= requests[0]["max_tokens"] < 4096
    assert 15000 + requests[0]["max_tokens"] <= 16384


def test_a_nearly_full_context_drops_the_oldest_exchange_and_keeps_the_whole_reply_budget(tmp_path, model_server):
    url, requests = model_server
    session = Session(role="mapper", backend="local", session_root=tmp_path / "sessions",
                      system_prompt="Map public parser functions.", task_prompt="HISTORY_TEST",
                      tools=("submit_functions",), ctx={}, tool_python=Path(sys.executable),
                      chat_config=asdict(ChatModelConfig(base_url=url, context_tokens=16384)), timeout_s=30, max_turns=4)
    result = session.run()
    assert result.status == "completed" and result.turns == 3, result.error
    records = [json.loads(line) for line in (result.out_dir / "functions.jsonl").read_text().splitlines()]
    assert [item["name"] for item in records] == ["parse", "parse2"]
    assert [request["max_tokens"] for request in requests] == [8192] * 3
    assert result.usage["chat_completed_requests"] == 3
    assert result.usage["chat_history_exchanges_dropped"] == 1
    assert "chat_output_budget_reductions" not in result.usage
    assert "chat_truncated_responses" not in result.usage


def test_server_context_overflow_keeps_the_latest_complete_tool_exchange(tmp_path, model_server):
    url, requests = model_server
    session = Session(role="mapper", backend="local", session_root=tmp_path / "sessions",
                      system_prompt="Map public parser functions.", task_prompt="HISTORY_TEST SERVER_CONTEXT_TEST",
                      tools=("submit_functions",), ctx={}, tool_python=Path(sys.executable),
                      chat_config=asdict(ChatModelConfig(base_url=url, context_tokens=16384)), timeout_s=30, max_turns=4)
    result = session.run()
    assert result.status == "completed" and result.turns == 3, result.error
    records = [json.loads(line) for line in (result.out_dir / "functions.jsonl").read_text().splitlines()]
    assert [item["name"] for item in records] == ["parse", "parse2"]
    assert len(requests) == 4
    assert requests[3]["messages"][:2] == requests[2]["messages"][:2]
    kept = requests[3]["messages"][2:]
    assert [message["role"] for message in kept] == ["assistant", "tool"]
    assert kept[0]["tool_calls"][0]["id"] == kept[1]["tool_call_id"]
    assert json.loads(kept[1]["content"])["accepted"][0]["name"] == "parse2"
    assert result.usage["chat_history_exchanges_dropped"] == 1
    assert result.usage["chat_context_overflow_retries"] == 1


def test_failed_server_context_recovery_still_records_the_retry(tmp_path, model_server):
    url, requests = model_server
    session = Session(role="mapper", backend="local", session_root=tmp_path / "sessions",
                      system_prompt="Map public parser functions.", task_prompt="HISTORY_TEST FAILED_SERVER_CONTEXT_TEST",
                      tools=("submit_functions",), ctx={}, tool_python=Path(sys.executable),
                      chat_config=asdict(ChatModelConfig(base_url=url, context_tokens=16384)), timeout_s=30, max_turns=6)
    result = session.run()
    assert result.status == "error" and "latest tool exchange as too large" in result.error
    assert len(requests) == 4 and result.usage["chat_completed_requests"] == 2
    assert result.usage["chat_context_overflow_retries"] == 1
    assert result.usage["chat_history_exchanges_dropped"] == 1
    records = [json.loads(line) for line in (result.out_dir / "functions.jsonl").read_text().splitlines()]
    assert [item["name"] for item in records] == ["parse", "parse2"]


def test_truncated_tool_call_is_repaired_without_executing_partial_arguments(tmp_path, model_server):
    url, requests = model_server
    session = Session(role="mapper", backend="local", session_root=tmp_path / "sessions",
                      system_prompt="Map public parser functions.", task_prompt="TRUNCATED_CALL_TEST",
                      tools=("submit_functions",), ctx={}, tool_python=Path(sys.executable),
                      chat_config=asdict(ChatModelConfig(base_url=url, context_tokens=16384)), timeout_s=30, max_turns=4)
    result = session.run()
    assert result.status == "completed", result.error
    records = [json.loads(line) for line in (result.out_dir / "functions.jsonl").read_text().splitlines()]
    assert [item["name"] for item in records] == ["parse"]
    assert len(requests) == 3
    assert result.usage["chat_truncated_response_repairs"] == 1
    assert result.usage["chat_truncated_responses"] == 1
    assert any("No tools from that response were executed" in item.get("content", "")
               for item in requests[1]["messages"])


def test_unreadable_tool_arguments_do_not_stay_in_the_chat(tmp_path, model_server):
    url, requests = model_server
    session = Session(role="mapper", backend="local", session_root=tmp_path / "sessions",
                      system_prompt="Map public parser functions.", task_prompt="BROKEN_ARGUMENTS_TEST",
                      tools=("submit_functions",), ctx={}, tool_python=Path(sys.executable),
                      chat_config=asdict(ChatModelConfig(base_url=url, context_tokens=16384)), timeout_s=30, max_turns=4)
    result = session.run()
    assert result.status == "completed", result.error
    sent = next(m for m in requests[1]["messages"] if m.get("tool_calls"))
    assert "par\\e" in json.loads(sent["tool_calls"][0]["function"]["arguments"])["unreadable_arguments"]
    answer = next(m for m in requests[1]["messages"] if m["role"] == "tool")
    assert json.loads(answer["content"])["ok"] is False


def test_failed_truncation_repair_retains_actual_response_and_attempt_counts(tmp_path, model_server):
    url, requests = model_server
    session = Session(role="mapper", backend="local", session_root=tmp_path / "sessions",
                      system_prompt="Map public parser functions.", task_prompt="REPEATED_TRUNCATION_TEST",
                      tools=("submit_functions",), ctx={}, tool_python=Path(sys.executable),
                      chat_config=asdict(ChatModelConfig(base_url=url, context_tokens=16384)), timeout_s=30, max_turns=6)
    result = session.run()
    assert result.status == "error" and "repeatedly exceeded max_output_tokens" in result.error
    assert len(requests) == result.usage["chat_completed_requests"] == 3
    assert result.usage["chat_truncated_responses"] == 3
    assert result.usage["chat_truncated_response_repairs"] == 2
    assert not (result.out_dir / "functions.jsonl").exists()


@pytest.mark.parametrize("value", ['{"verdict":"fail","verdict":"pass"}',
    '{"checks":{"P1":false,"P1":true}}', '{"score":NaN}', '["not-an-object"]'])
def test_ambiguous_tool_arguments_are_rejected(value):
    from fbv3.llm.own_agent import parse_tool_arguments
    with pytest.raises(ValueError):
        parse_tool_arguments(value)


@pytest.mark.parametrize("settings", [{"messages": []}, {"temperature": float("nan")},
    {"top_p": 0}, {"top_k": 2.5}, {"seed": True}, {"min_p": -1}, {"repeat_penalty": 0}])
def test_invalid_sampling_settings_fail_before_a_model_request(settings):
    from fbv3.llm.local import validate_sampling
    with pytest.raises(ConfigError):
        validate_sampling(settings)


def test_local_preflight_never_probes_cloud_logins(tmp_path, model_server, monkeypatch):
    from fbv3.run import _logins
    from fbv3.llm import routing
    url, _ = model_server
    args = build_parser().parse_args(["scan", "--language", "c", str(tmp_path), "--backend", "local", "--local-url", url,
                                     "--profile", "small"])
    task = task_from_args(args)
    def forbidden(agents, timeout):
        raise AssertionError("a local scan must not probe a subscription login")
    for name in routing.SUBSCRIPTIONS:
        monkeypatch.setattr(routing.BACKENDS[name], "check", forbidden)
    result = _logins(task)
    assert list(result) == ["local"] and result["local"][0]


def test_local_provider_refusal_is_preserved_and_stops_the_session(tmp_path, model_server):
    url, requests = model_server
    session = Session(role="seed", backend="local", session_root=tmp_path / "sessions",
                      system_prompt="Research the public API.", task_prompt="REFUSAL_TEST",
                      tools=("submit_report",), ctx={"language": "jvm"}, tool_python=Path(sys.executable),
                      chat_config=asdict(ChatModelConfig(base_url=url, context_tokens=16384)), timeout_s=30, max_turns=4)
    result = session.run()
    assert result.usage["chat_completed_requests"] == 1
    assert result.status == "content_filtered"
    assert len(requests) == 1
    assert not (result.out_dir / "report.md").exists()


def test_actual_token_count_keeps_source_history_that_still_fits(model_server):
    from fbv3.llm.own_agent import fit_messages
    url, _ = model_server
    messages = [{"role": "system", "content": "Inspect source."}, {"role": "user", "content": "Find public entries."},
                {"role": "assistant", "tool_calls": [{"id": "first"}]},
                {"role": "tool", "tool_call_id": "first", "content": "source line\n" * 2000},
                {"role": "assistant", "tool_calls": [{"id": "second"}]},
                {"role": "tool", "tool_call_id": "second", "content": "README contract"}]
    fitted, supported, output = fit_messages(url, {"model": "test-local-model", "messages": messages}, 4096, 1024, 10, None)
    assert supported and fitted == messages and output == 1024


def test_large_build_output_keeps_the_failure_and_the_complete_log_readable(tmp_path):
    import hashlib
    from fbv3.llm.own_agent import bounded_tool_result
    diagnostic = "parser.c:47: error: incompatible pointer type"
    original = json.dumps({"exit_code": 1, "timed_out": False, "session_seconds_remaining": 180,
                           "stdout": "Compiling parser\n" * 5000,
                           "stderr": diagnostic + "\n" + "compiler detail\n" * 2000 + diagnostic})
    shortened = bounded_tool_result(original, tmp_path, 16384, 4096)
    result = json.loads(shortened)
    assert len(shortened) <= 4096 and result["exit_code"] == 1 and not result["timed_out"]
    assert diagnostic in result["stderr"] and result["session_seconds_remaining"] == 180
    saved = tmp_path / "work" / result["full_tool_result_path"]
    assert saved.read_text() == original
    assert result["full_tool_result_sha256"] == hashlib.sha256(saved.read_bytes()).hexdigest()
    assert bounded_tool_result('{"ok": true}', tmp_path, 16384, 4096) == '{"ok": true}'


def test_large_real_function_submission_is_retained_and_the_model_can_continue(tmp_path, model_server):
    url, requests = model_server
    session = Session(role="mapper", backend="local", session_root=tmp_path / "sessions",
                      system_prompt="Map public parser functions.", task_prompt="LARGE_INDEX_TEST",
                      tools=("submit_functions",), ctx={}, tool_python=Path(sys.executable),
                      chat_config=asdict(ChatModelConfig(base_url=url, context_tokens=16384)), timeout_s=30, max_turns=4)
    result = session.run()
    assert result.status == "completed" and result.turns == 2, result.error
    assert len((result.out_dir / "functions.jsonl").read_text().splitlines()) == 500
    tool = next(m for m in requests[1]["messages"] if m["role"] == "tool")
    summary = json.loads(tool["content"])
    assert len(tool["content"]) <= 4096 and summary["ok"] is True
    saved = json.loads((session.dir / "work" / summary["full_tool_result_path"]).read_text())
    assert len(saved["accepted"]) == 500


def test_local_tool_result_storage_rejects_a_workspace_symlink(tmp_path):
    from fbv3.llm.own_agent import bounded_tool_result
    outside = tmp_path / "source"
    outside.mkdir()
    session = tmp_path / "session"
    (session / "work").mkdir(parents=True)
    try:
        (session / "work/.fbv3-tool-results").symlink_to(outside, target_is_directory=True)
    except OSError:
        pytest.skip("directory symlinks are unavailable")
    with pytest.raises(RuntimeError, match="leaves the session"):
        bounded_tool_result(json.dumps({"stdout": "output" * 10000}), session, 16384, 4096)
    assert not list(outside.iterdir())


def test_a_continued_local_chat_sends_the_earlier_exchanges_and_the_new_task(tmp_path, model_server):
    from fbv3.llm.session import Conversation
    url, requests = model_server
    chat = Conversation()

    def run(task):
        return Session(role="seed", backend="local", session_root=tmp_path / "sessions",
                       system_prompt="Research the public API.", task_prompt=task, tools=("submit_report",), ctx={"language": "jvm"},
                       tool_python=Path(sys.executable), chat_config=asdict(ChatModelConfig(base_url=url, context_tokens=16384)),
                       timeout_s=30, max_turns=2, conversation=chat).run()

    first, second = run("FIRST TASK"), run("SECOND TASK")
    assert first.ok and second.ok and first.session_dir != second.session_dir
    sent = [r for r in requests if r.get("stream")][-1]["messages"]
    assert [m["role"] for m in sent[:5]] == ["system", "user", "assistant", "tool", "user"]
    assert "FIRST TASK" in sent[1]["content"] and "SECOND TASK" in sent[4]["content"]


def test_dropping_history_keeps_the_first_and_the_current_task():
    from fbv3.llm.own_agent import TASK, without_oldest_exchange
    def turn(n):
        return [{"role": "assistant", "content": n}, {"role": "tool", "content": n}]
    def task(text):
        return {"role": "user", "name": TASK, "content": text}
    messages = [{"role": "system"}, task("first"), *turn("a"), task("second"), *turn("b"), *turn("c")]
    once = without_oldest_exchange(messages)
    assert once == [{"role": "system"}, task("first"), task("second"), *turn("b"), *turn("c")]
    twice = without_oldest_exchange(once)
    assert twice == [{"role": "system"}, task("first"), task("second"), *turn("c")]
    assert without_oldest_exchange(twice) is None


def test_a_tool_call_left_unanswered_is_closed_before_the_chat_continues(tmp_path):
    from fbv3.llm.own_agent import load_history
    saved = tmp_path / "messages.json"
    saved.write_text(json.dumps([{"role": "system"}, {"role": "user"}, {"role": "assistant", "tool_calls": [
        {"id": "x", "function": {"name": "exec"}}]}]))
    assert load_history(saved)[-1]["tool_call_id"] == "x"
