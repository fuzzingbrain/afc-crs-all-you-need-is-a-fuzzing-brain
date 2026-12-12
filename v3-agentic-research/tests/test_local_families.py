"""Model dialect and wire-protocol tests; these do not qualify model quality."""

import io
import json
from dataclasses import asdict

import pytest

from fbv3.cli import build_parser, task_from_args
from fbv3.config import ConfigError, LocalModelConfig
from fbv3.runtime import local_api
from fbv3.runtime.local_models import model_options, validate_options


@pytest.mark.parametrize("status,error,expected", [
    (400, {"code":"context_length_exceeded"}, True),
    (413, {"code":"context_window_exceeded"}, True),
    (400, {"type":"exceed_context_size_error"}, True),
    (400, {"message":"This model's maximum context length is 8192 tokens. However, your prompt contains 9000 input tokens."}, True),
    (400, {"message":"request (9000 tokens) exceeds the available context size (8192 tokens)"}, True),
    (429, {"code":"context_length_exceeded"}, False),
    (500, {"code":"context_length_exceeded"}, False),
    (400, {"code":"invalid_request_error", "message":"invalid tool schema"}, False),
    (413, {"message":"request body too large"}, False),
    (400, {"message":"Invalid input contains: This model's maximum context length is 8192 tokens"}, False),
])
def test_only_server_context_errors_allow_history_recovery(status, error, expected):
    assert local_api.LocalAPIError(status, "response", {"error":error}).context_overflow is expected


@pytest.mark.parametrize("model,family,dialect,expected", [
    ("ggml-org/Qwen4-35B-A3B-GGUF:Q4_K_M", "qwen", "qwen",
     {"chat_template_kwargs": {"reasoning_effort": "high", "enable_thinking": True, "preserve_thinking": True}}),
    ("Qwen3-Coder-30B", "qwen", "qwen",
     {"chat_template_kwargs": {"reasoning_effort": "high", "enable_thinking": True, "preserve_thinking": True}}),
    ("moonshotai/Kimi-K2.6", "kimi", "kimi",
     {"chat_template_kwargs": {"thinking": True, "preserve_thinking": True}}),
    ("Kimi-K2-Thinking", "kimi", "kimi",
     {"chat_template_kwargs": {"thinking": True, "preserve_thinking": True}}),
    ("moonshotai/Kimi-K3.1-Pro", "kimi", "kimi-k3",
     {"reasoning_effort": "high", "chat_template_kwargs": {"thinking_effort": "high"}}),
    ("MiniMaxAI/MiniMax-M2.5", "minimax", "none", {}),
    ("MiniMax-M3", "minimax", "minimax-m3",
     {"chat_template_kwargs": {"thinking_mode": "enabled"}}),
    ("nvidia/MiniMax-M3-NVFP4", "minimax", "minimax-m3",
     {"chat_template_kwargs": {"thinking_mode": "enabled"}}),
    ("MiniMax-M3.1-Flash", "minimax", "minimax",
     {"reasoning_effort": "high", "chat_template_kwargs": {"reasoning_effort": "high"}}),
    ("MiniMax-M4", "minimax", "minimax",
     {"reasoning_effort": "high", "chat_template_kwargs": {"reasoning_effort": "high"}}),
    ("unrelated-model", "generic", "none", {}),
])
def test_family_selection_sends_only_its_request_dialect(model, family, dialect, expected):
    identity, options = model_options(model, {"reasoning_effort": "high"})
    assert identity == {"family": family, "reasoning_format": dialect, "request_options": expected}
    assert options == expected


def test_custom_alias_and_server_dialect_can_be_selected_explicitly(tmp_path):
    args = build_parser().parse_args(["scan", str(tmp_path), "--backend", "local", "--local-model", "research",
        "--local-family", "kimi", "--local-reasoning-format", "kimi-k3",
        "--set", "agents.local.reasoning_effort=max", "--set", 'agents.local.chat_template_kwargs={"preserve_thinking":true}'])
    cfg = task_from_args(args).agents.local
    identity, options = model_options(cfg.model, asdict(cfg))
    assert identity["family"] == "kimi" and identity["reasoning_format"] == "kimi-k3"
    assert options == {"reasoning_effort": "max", "chat_template_kwargs": {
        "thinking_effort": "max", "preserve_thinking": True}}


@pytest.mark.parametrize("cfg", [{"family": "bogus"}, {"reasoning_format": "bogus"},
    {"reasoning_effort": "bogus"}, {"chat_template_kwargs": []},
    {"chat_template_kwargs": {"nan": float("nan")}}, {"chat_template_kwargs": {"nested": {}}}])
def test_invalid_dialect_settings_are_rejected(cfg):
    with pytest.raises(ConfigError):
        validate_options(cfg)


def test_effort_mapping_and_always_thinking_models():
    assert model_options("Qwen4", {"reasoning_effort": "max"})[1]["chat_template_kwargs"]["reasoning_effort"] == "xhigh"
    assert model_options("Kimi-K3.1-Pro", {"reasoning_effort": "xhigh"})[1]["reasoning_effort"] == "max"
    assert model_options("MiniMax-M4", {"reasoning_effort": "xhigh"})[1]["reasoning_effort"] == "xhigh"
    assert model_options("Kimi-K2.6", {"reasoning_effort": "off"})[1] == {
        "chat_template_kwargs": {"thinking": False, "preserve_thinking": False}}
    assert model_options("MiniMax-M3", {"reasoning_effort": "off"})[1] == {
        "chat_template_kwargs": {"thinking_mode": "disabled"}}
    assert model_options("MiniMax-M3", {"reasoning_effort": ""})[1] == {}
    assert model_options("MiniMax-M3", {"reasoning_effort": "high",
        "chat_template_kwargs": {"thinking_mode": "adaptive"}})[1] == {
        "chat_template_kwargs": {"thinking_mode": "adaptive"}}
    for model in ("Kimi-K3.1-Pro", "MiniMax-M3.1-Flash", "MiniMax-M4"):
        with pytest.raises(ConfigError, match="requires thinking"):
            model_options(model, {"reasoning_effort": "off"})


def wire_response(chunks):
    return io.BytesIO(("".join("data: " + json.dumps(chunk) + "\n\n" for chunk in chunks)
                       + "data: [DONE]\n\n").encode())


def test_stream_reassembles_interleaved_calls_and_preserves_reasoning_extensions(monkeypatch):
    chunks = [
        {"choices": [{"delta": {"reasoning": "First ", "reasoning_content": "Plan ",
            "reasoning_details": [{"index": 0, "type": "reasoning.text", "text": "A"}],
            "tool_calls": [{"index": 1, "id": "call-b", "function": {"name": "second", "arguments": '{"b":'}},
                           {"index": 0, "id": "call-a", "function": {"name": "fir", "arguments": '{"a":'}}]}}]},
        {"choices": [{"delta": {"reasoning": "second", "reasoning_content": "done",
            "reasoning_details": [{"index": 0, "type": "reasoning.text", "text": "B", "signature": "sig"}],
            "tool_calls": [{"index": 0, "id": "call-a", "function": {"name": "st", "arguments": "1}"}},
                           {"index": 1, "function": {"arguments": "2}"}}]}, "finish_reason": "tool_calls"}]},
        {"choices": [], "usage": {"completion_tokens": 19}},
    ]
    monkeypatch.setattr(local_api, "open_request", lambda *a, **kw: wire_response(chunks))
    message, finish, usage = local_api.stream_completion("http://localhost/v1", {}, 3)
    assert message["reasoning"] == "First second" and message["reasoning_content"] == "Plan done"
    assert message["reasoning_details"] == [{"index": 0, "type": "reasoning.text", "text": "AB", "signature": "sig"}]
    assert [(c["id"], c["function"]["name"], json.loads(c["function"]["arguments"])) for c in message["tool_calls"]] == [
        ("call-a", "first", {"a": 1}), ("call-b", "second", {"b": 2})]
    assert finish == "tool_calls" and usage["completion_tokens"] == usage["local_measured_output_tokens"] == 19
    assert usage["local_completed_requests"] == 1 and usage["local_output_seconds"] >= 0


def test_stream_retains_weightable_server_timing_totals(monkeypatch):
    chunks = [{"choices":[{"delta":{"content":"done"}, "finish_reason":"stop"}]},
              {"choices":[], "usage":{"completion_tokens":200},
               "timings":{"predicted_n":200, "predicted_ms":1250.0, "prompt_n":900, "prompt_ms":300.0}}]
    monkeypatch.setattr(local_api, "open_request", lambda *a, **kw: wire_response(chunks))
    _, _, usage = local_api.stream_completion("http://localhost/v1", {}, 3)
    assert usage["local_server_generation_tokens"] == 200
    assert usage["local_server_generation_seconds"] == 1.25
    assert usage["local_server_prompt_tokens"] == 900
    assert usage["local_server_prompt_seconds"] == 0.3
    assert usage["local_first_token_requests"] == 1


def test_stream_preserves_a_structured_context_overflow(monkeypatch):
    monkeypatch.setattr(local_api, "open_request", lambda *a, **kw:
                        wire_response([{"error":{"code":"context_length_exceeded"}}]))
    with pytest.raises(local_api.LocalAPIError) as captured:
        local_api.stream_completion("http://localhost/v1", {}, 3)
    assert captured.value.context_overflow


@pytest.mark.parametrize("family,model", [("qwen", "my-model"), ("kimi", "my-model"),
    ("minimax", "my-model"), ("auto", "MiniMax-M3"), ("auto", "MiniMax-M3.1-Flash")])
@pytest.mark.parametrize("bad_result", [False, True])
def test_preflight_checks_the_complete_streaming_tool_round_trip(monkeypatch, family, model, bad_result):
    seen = []
    monkeypatch.setattr(local_api, "resolve_model", lambda *a, **kw: model)
    monkeypatch.setattr(local_api, "server_info", lambda *a, **kw: {})
    def request(base, route, payload, **kwargs):
        seen.append(json.loads(json.dumps(payload)))
        assert payload["stream"] and payload["tool_choice"] == "auto" and not payload["parallel_tool_calls"]
        if len(payload["messages"]) == 1:
            delta = {"reasoning_content": "Retain this plan", "reasoning": "Retain this alias too", "tool_calls": [
                {"index": 0, "id": "ready-id", "function": {"name": "fbv3_ready", "arguments": '{"value":"ready"}'}}]}
            return wire_response([{"choices": [{"delta": delta, "finish_reason": "tool_calls"}]}])
        assistant, result = payload["messages"][-2:]
        assert assistant["reasoning_content"] == "Retain this plan" and assistant["reasoning"] == "Retain this alias too"
        assert result["name"] == "fbv3_ready" and result["tool_call_id"] == "ready-id"
        token = "wrong" if bad_result else json.loads(result["content"])["token"]
        return wire_response([{"choices": [{"delta": {"content": token}, "finish_reason": "stop"}]}])
    monkeypatch.setattr(local_api, "open_request", request)
    cfg = LocalModelConfig(family=family)
    if bad_result:
        with pytest.raises(RuntimeError, match="tool-result round trip"):
            local_api.check_local(cfg)
    else:
        assert "streaming round trip" in local_api.check_local(cfg)
    assert len(seen) == (4 if bad_result else 2)
    _, options = model_options(model, asdict(cfg))
    for key, value in options.items():
        assert seen[0][key] == seen[1][key] == value


@pytest.mark.parametrize("initial_failure", ["tool", "result", "refusal"])
def test_preflight_retries_one_fresh_exchange_with_the_same_deadline(monkeypatch, initial_failure):
    monkeypatch.setattr(local_api, "resolve_model", lambda *a, **kw: "qwen-test")
    monkeypatch.setattr(local_api, "server_info", lambda *a, **kw: {})
    now, seen = [100.0], []
    monkeypatch.setattr(local_api.time, "monotonic", lambda: now[0])
    def completion(base, payload, timeout):
        seen.append((json.loads(json.dumps(payload)), timeout))
        now[0] += 2
        initial = len(seen) == 1
        if initial and initial_failure in ("tool", "refusal"):
            return ({"content": "no call", **({"refusal": "declined"} if initial_failure == "refusal" else {})}, "stop", {})
        if len(payload["messages"]) == 1:
            return ({"role": "assistant", "tool_calls": [{"id": "ready-id", "type": "function",
                "function": {"name": "fbv3_ready", "arguments": '{"value":"ready"}'}}]}, "tool_calls", {})
        token = json.loads(payload["messages"][-1]["content"])["token"]
        return ({"content": "wrong" if initial_failure == "result" and len(seen) == 2 else token}, "stop", {})
    monkeypatch.setattr(local_api, "stream_completion", completion)
    if initial_failure == "refusal":
        with pytest.raises(RuntimeError, match="attempts=1"):
            local_api.check_local(LocalModelConfig(), timeout=20)
        assert len(seen) == 1
    else:
        assert "tool calling verified" in local_api.check_local(LocalModelConfig(), timeout=20)
        assert [len(item[0]["messages"]) for item in seen] == ([1, 1, 3] if initial_failure == "tool" else [1, 3, 1, 3])
        assert [item[1] for item in seen] == [20 - i * 2 for i in range(len(seen))]
