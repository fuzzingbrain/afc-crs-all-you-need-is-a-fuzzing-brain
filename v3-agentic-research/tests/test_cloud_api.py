"""A paid cloud API: only when it is named, always with prompt caching, and never past the user's cost limit."""

import asyncio
import itertools
import json
import sys
import threading
import time
import urllib.error
from dataclasses import asdict, replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest

from fbv3.common import constants, settings
from fbv3.cli import build_parser, task_from_args
from fbv3.common.config import AgentsConfig, ChatModelConfig, ConfigError
from fbv3.llm import cloud, own_agent, prices, routing
from fbv3.llm.access import API_KEY_ENV
from fbv3.llm.backend import ModelError
from fbv3.llm.pool import AgentPool
from fbv3.llm.refusals import security_refusal
from fbv3.llm.session import Session, SessionResult
from fbv3.common.store import Store

PRICES = {
    "gpt-x": {"litellm_provider": "openai", "input_cost_per_token": 1e-6, "cache_read_input_token_cost": 1e-7,
              "cache_creation_input_token_cost": 1.25e-6,
              "output_cost_per_token": 4e-6, "max_input_tokens": 100000, "max_output_tokens": 9000,
              "input_cost_per_token_above_200k_tokens": 2e-6, "input_cost_per_token_above_200k_tokens_batches": 9.0},
    "claude-x": {"litellm_provider": "anthropic", "input_cost_per_token": 3e-6, "cache_read_input_token_cost": 3e-7, "output_cost_per_token": 9e-6},
    "gpt-uncached": {"litellm_provider": "openai", "input_cost_per_token": 3e-5, "output_cost_per_token": 2e-4},
}
REPORT = ("The public parse API accepts a byte buffer and its explicit length. "
          "The caller owns that buffer for the duration of the call. Success returns a parsed value; "
          "malformed input returns an error. The harness must release successful values and preserve the documented length contract.")


def scan(tmp_path, *arguments):
    source = tmp_path / "lib"
    source.mkdir(exist_ok=True)
    return task_from_args(build_parser().parse_args(["scan", str(source), "--language", "c", *arguments]))


def test_a_cloud_api_is_used_only_when_it_is_named(tmp_path):
    for model, url in (("gpt-x", "https://api.openai.com/v1"), ("claude-x", "https://api.anthropic.com")):
        task = scan(tmp_path, "--api-model", model, "--cost-limit", "5")
        assert task.backend == "api" and {role.backend for role in task.agents.roles.values()} == {"api"}
        assert task.agents.chat.base_url == url and task.agents.cost_limit == 5
        assert settings.final(task)["api_model"] == model
    for wrong, message in ((["--backend", "local", "--api-model", "gpt-x"], "contradicts"),
                           (["--backend", "api"], "needs --api-model"),
                           (["--backend", "claude", "--cost-limit", "5"], "only counts"),
                           (["--backend", "local", "--cost-limit", "5"], "only counts"),
                           (["--api-model", "gpt-x", "--local-model", "q"], "contradicts"),
                           (["--api-model", "gemini-x"], "whose prompt caching it knows"),
                           (["--local-url", "https://api.openai.com/v1"], "--backend api")):
        with pytest.raises(ConfigError, match=message):
            scan(tmp_path, *wrong)
    for amount in ("0", "-3", "nan", "inf", "much"):
        with pytest.raises(SystemExit):
            scan(tmp_path, "--api-model", "gpt-x", "--cost-limit", amount)
    with pytest.raises(SystemExit):  # an address whose caching nobody knows cannot be given
        scan(tmp_path, "--api-model", "gpt-x", "--api-url", "https://api.example.com/v1")


def test_another_backend_drops_the_cloud_settings_of_a_saved_run():
    saved = {"backend": "api", "api_model": "gpt-x", "cost_limit": 5}
    settings.choose_model(saved, {"backend": "local"})
    assert saved == {"backend": "local"}
    saved = {"backend": "api", "api_model": "gpt-x", "cost_limit": 5}
    settings.choose_model(saved, {"cost_limit": 9.0})
    assert saved == {"backend": "api", "api_model": "gpt-x", "cost_limit": 9.0}


def test_prices_follow_the_provider_the_cache_and_the_tier():
    entry = prices.find(PRICES, "gpt-x", "openai")
    assert entry is PRICES["gpt-x"] and not prices.find(PRICES, "gpt-x", "anthropic")
    assert not prices.find(PRICES, "gpt-uncached", "openai") and not prices.find(PRICES, "unknown", "openai")
    usage = {"prompt_tokens": 1000, "completion_tokens": 100, "cached_tokens": 400, "cache_write_tokens": 500}
    assert prices.cost(entry, usage) == pytest.approx(100e-6 + 40e-6 + 625e-6 + 400e-6)
    assert prices.cost(entry, {"prompt_tokens": 300000}) == pytest.approx(0.6)
    # Without a price of its own, writing to the cache costs as much as any other input.
    assert prices.cost(PRICES["claude-x"], usage) == pytest.approx(600 * 3e-6 + 400 * 3e-7 + 100 * 9e-6)


def test_the_last_prices_serve_when_the_download_fails(tmp_path, monkeypatch):
    monkeypatch.setattr(prices, "data_dir", lambda: tmp_path)
    def offline(*a, **k):
        raise urllib.error.URLError("offline")
    monkeypatch.setattr(prices.urllib.request, "urlopen", offline)
    assert prices.table() == ({}, "")
    (tmp_path / "model_prices.json").write_text(json.dumps({"date": "2026-01-02", "prices": PRICES}))
    assert prices.table() == (PRICES, "2026-01-02")


def events(provider, tool="", arguments=None, usage=(10, 0, 0)):
    """One streamed answer: some thinking, then a tool call or the text ``ok``."""
    plain, read, written = usage
    if provider == "claude":
        count = {"input_tokens": plain, "cache_read_input_tokens": read, "cache_creation_input_tokens": written, "output_tokens": 7}
        block, delta = (({"type": "tool_use", "id": "toolu_1", "name": tool, "input": {}},
                         {"type": "input_json_delta", "partial_json": json.dumps(arguments)}) if tool else
                        ({"type": "text", "text": ""}, {"type": "text_delta", "text": "ok"}))
        return [{"type": "message_start", "message": {"id": "m", "type": "message", "role": "assistant", "content": [], "model": "claude-x",
                                                      "stop_reason": None, "stop_sequence": None, "usage": count}},
                {"type": "content_block_start", "index": 0, "content_block": {"type": "thinking", "thinking": "", "signature": ""}},
                {"type": "content_block_delta", "index": 0, "delta": {"type": "signature_delta", "signature": "SIGNED"}},
                {"type": "content_block_stop", "index": 0},
                {"type": "content_block_start", "index": 1, "content_block": block},
                {"type": "content_block_delta", "index": 1, "delta": delta},
                {"type": "content_block_stop", "index": 1},
                {"type": "message_delta", "delta": {"stop_reason": "tool_use" if tool else "end_turn", "stop_sequence": None}, "usage": count},
                {"type": "message_stop"}]
    thinking = {"type": "reasoning", "id": "rs_1", "summary": [], "encrypted_content": "SIGNED"}
    if tool:
        item = {"type": "function_call", "id": "fc_1", "call_id": "call_1", "name": tool, "arguments": json.dumps(arguments), "status": "completed"}
        middle = [{"type": "response.output_item.added", "output_index": 1, "item": {**item, "arguments": ""}},
                  {"type": "response.function_call_arguments.delta", "output_index": 1, "item_id": "fc_1", "delta": item["arguments"]},
                  {"type": "response.output_item.done", "output_index": 1, "item": item}]
    else:
        item = {"type": "message", "id": "msg_1", "role": "assistant", "status": "completed",
                "content": [{"type": "output_text", "text": "ok", "annotations": []}]}
        middle = [{"type": "response.output_text.delta", "output_index": 1, "content_index": 0, "item_id": "msg_1", "delta": "ok"}]
    response = {"id": "r", "object": "response", "created_at": 1, "status": "completed", "model": "gpt-x", "output": [thinking, item],
                "parallel_tool_calls": False, "tool_choice": "auto", "tools": [],
                "usage": {"input_tokens": plain + read + written, "output_tokens": 7, "total_tokens": plain + read + written + 7,
                          "input_tokens_details": {"cached_tokens": read, "cache_write_tokens": written},
                          "output_tokens_details": {"reasoning_tokens": 3}}}
    return [{**event, "sequence_number": number} for number, event in enumerate([
        {"type": "response.output_item.added", "output_index": 0, "item": thinking},
        {"type": "response.output_item.done", "output_index": 0, "item": thinking}, *middle,
        {"type": "response.completed", "response": response}])]


@pytest.fixture(params=["claude", "gpt"])
def service(monkeypatch, request):
    """Both cloud providers, answering from a script of (status, error) or of events."""
    script, requests, models = [], [], ["claude-x", "gpt-x", "gpt-uncached"]

    class Handler(BaseHTTPRequestHandler):
        def reply(self, status, body, kind="application/json"):
            self.send_response(status)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if "SECRET" not in (self.headers.get("x-api-key") or self.headers.get("Authorization") or ""):
                return self.reply(401, json.dumps({"error": {"type": "authentication_error", "message": "bad key"}}).encode())
            self.reply(200, json.dumps({"data": [{"id": name} for name in models]}).encode())

        def do_POST(self):
            requests.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            step = script.pop(0)
            if isinstance(step, tuple):
                return self.reply(step[0], json.dumps({"type": "error", "error": step[1]}).encode())
            self.reply(200, b"".join(f"event: {event['type']}\ndata: {json.dumps(event)}\n\n".encode() for event in step), "text/event-stream")

        def log_message(self, *args):
            pass
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_port}"
    monkeypatch.setattr(cloud, "PROVIDERS", tuple(replace(provider, base_url=url + ("/v1" if provider.name == "openai" else ""))
                                                  for provider in cloud.PROVIDERS))
    monkeypatch.setenv(API_KEY_ENV, "SECRET")
    waits = []
    monkeypatch.setattr(own_agent.time, "sleep", waits.append)
    yield SimpleNamespace(name=request.param, model=request.param + "-x", script=script, requests=requests, waits=waits)
    server.shutdown()
    server.server_close()


def connect(service):
    return routing.BACKENDS["api"].connect(asdict(cloud.settings(service.model)), 60)


def answer(service, connection=None):
    payload = {"model": service.model, "messages": [{"role": "system", "content": "S"}, {"role": "user", "content": "hi"}], "max_tokens": 5000}
    return own_agent.complete_with_context_recovery(connection or connect(service), payload, time.monotonic() + 500)


def test_the_check_asks_the_model_nothing_and_refuses_what_cannot_work(service, monkeypatch):
    monkeypatch.setattr(prices, "table", lambda: (PRICES, "2026-12-01"))
    def agents(model=service.model, limit=0.0):
        return AgentsConfig(chat=cloud.settings(model), cost_limit=limit)
    def check(cfg):
        return routing.check("api", cfg, 60)
    cfg = agents(limit=5)
    text = check(cfg)
    assert "with prompt caching" in text and "per million tokens in" in text and not service.requests
    assert cfg.price is PRICES[service.model]
    if service.name == "gpt":
        assert (cfg.chat.context_tokens, cfg.chat.max_output_tokens) == (100000, 9000)
        with pytest.raises(ConfigError, match="no price with prompt caching"):
            check(agents("gpt-uncached"))
    with pytest.raises(ConfigError, match="similar names: .*" + service.model):
        check(agents(service.model + "x"))
    monkeypatch.setenv(API_KEY_ENV, "wrong")
    with pytest.raises(RuntimeError, match="refused the key") as refused:
        check(agents())
    assert "wrong" not in str(refused.value)
    monkeypatch.delenv(API_KEY_ENV)
    with pytest.raises(ConfigError, match=API_KEY_ENV):
        check(agents())


def test_daybreak_is_tried_before_the_run_and_sent_with_every_request(service, monkeypatch):
    if service.name == "claude":
        with pytest.raises(ConfigError, match="is OpenAI's"):
            cloud.settings(service.model, daybreak=True)
        return
    monkeypatch.setattr(prices, "table", lambda: (PRICES, "2026-12-01"))
    cfg = AgentsConfig(chat=cloud.settings(service.model, daybreak=True))
    service.script += [events(service.name), events(service.name), events(service.name)]
    assert "with Daybreak" in routing.check("api", cfg, 60)
    answer(service, routing.BACKENDS["api"].connect(asdict(cfg.chat), 60))
    assert [request["access_programs"] for request in service.requests] == [{"cyber": "daybreak_blue"}] * 2
    answer(service)
    assert "access_programs" not in service.requests[-1]
    assert cloud.daybreak_level("gpt-9-cyber") == "daybreak_red"
    service.script.append((400, {"code": "unsupported_access_program", "type": "invalid_request_error", "message": "not on this model"}))
    with pytest.raises(ConfigError, match="has to enable that level.*not on this model"):
        routing.check("api", cfg, 60)


def test_usage_tells_what_came_from_the_cache_and_what_was_written_to_it(service):
    service.script.append(events(service.name, usage=(10, 2000, 500)))
    message, finish, usage = answer(service)
    assert message["content"] == "ok" and finish == "stop"
    assert {key: usage[key] for key in ("prompt_tokens", "completion_tokens", "cached_tokens", "cache_write_tokens")} == {
        "prompt_tokens": 2510, "completion_tokens": 7, "cached_tokens": 2000, "cache_write_tokens": 500}
    assert usage["chat_completed_requests"] == 1 and usage["chat_first_token_seconds"] >= 0


def test_an_answer_stays_in_order_when_the_clock_jumps_back(service, monkeypatch):
    script = []
    for event in events(service.name):
        pieces = "abcdefgh" if event.get("delta") in ("ok", {"type": "text_delta", "text": "ok"}) else ""
        script += [{**event, "delta": {**event["delta"], "text": x} if isinstance(event["delta"], dict) else x} for x in pieces] or [event]
    service.script.append(script)
    connection, clock = connect(service), itertools.count(1000.0, -1)
    from litellm.litellm_core_utils import streaming_handler
    monkeypatch.setattr(streaming_handler, "time", SimpleNamespace(time=lambda: next(clock), monotonic=time.monotonic, perf_counter=time.perf_counter))
    assert answer(service, connection)[0]["content"] == "abcdefgh"


def test_a_busy_service_is_asked_again_and_the_session_keeps_its_work(service):
    service.script += [(429, {"message": "slow down"}), (503, {"message": "overloaded"}), events(service.name)]
    assert answer(service)[0]["content"] == "ok" and service.waits == [2, 4]
    service.script += [(429, {"message": "slow down"})] * 6
    with pytest.raises(ModelError):
        answer(service)
    assert len(service.requests) == 9


@pytest.mark.parametrize("status, error", [(401, {"type": "authentication_error", "message": "bad key SECRET"}),
                                           (429, {"code": "insufficient_quota", "message": "You exceeded your current quota"}),
                                           (400, {"type": "invalid_request_error", "message": "Your credit balance is too low to go on"})])
def test_a_refused_account_is_not_asked_again(service, status, error):
    service.script.append((status, error))
    with pytest.raises(own_agent.ServiceUnusable) as refused:
        answer(service)
    assert len(service.requests) == 1 and "SECRET" not in str(refused.value)


def broken(name):
    """An answer that breaks off while the model is still thinking."""
    error = ({"type": "error", "error": {"type": "overloaded_error", "message": "Overloaded"}} if name == "claude" else
             {"type": "error", "code": "server_error", "message": "boom", "param": None, "sequence_number": 9})
    return [*events(name)[:2], error]


def test_an_answer_that_breaks_off_is_asked_for_again_but_was_charged(service, capfd):
    service.script += [broken(service.name)] * 5 + [events(service.name)]
    assert answer(service)[0]["content"] == "ok" and len(service.requests) == 6
    seen = [json.loads(line) for line in capfd.readouterr().out.splitlines()]
    assert [event["charged"] for event in seen if event["type"] == "chat.refused"] == [True] * 5
    service.script += [(503, {"message": "overloaded"}), events(service.name)]
    answer(service)
    assert '"charged": false' in capfd.readouterr().out


def test_a_refusal_for_policy_reasons_is_recognised(service):
    service.script.append((400, {"code": "content_policy_violation", "type": "invalid_request_error", "message": "Rejected by our safety system"}))
    with pytest.raises(ModelError) as refused:
        answer(service)
    if service.name == "gpt":
        assert security_refusal(str(refused.value), error_channel=True)


def test_a_service_that_does_not_answer_ends_the_run_instead_of_trying_another(service, monkeypatch):
    monkeypatch.setattr(cloud, "PROVIDERS", tuple(replace(provider, base_url="http://127.0.0.1:9") for provider in cloud.PROVIDERS))
    with pytest.raises(own_agent.ServiceUnusable, match="does not answer"):
        answer(service)
    assert service.waits == [2, 4, 8, 16, 32]


def work(service, tmp_path, monkeypatch, capfd, *script, turns=8):
    """A whole session of FBv3's agent program with the real tool server."""
    service.script += script
    session = Session("seed", "api", tmp_path / "sessions", "Research the public API.", "Submit the report.", ("submit_report",),
                      {"language": "jvm"}, sys.executable, chat_config=asdict(cloud.settings(service.model)), timeout_s=60, max_turns=turns)
    ctx_path, _ = session._prepare()
    code = asyncio.run(own_agent.run(ctx_path))
    return code, [json.loads(line) for line in capfd.readouterr().out.splitlines() if line.startswith("{")], session


def sent(service, request):
    """The parts of a request in the order in which the provider caches them."""
    if service.name == "claude":
        return [request["tools"], request["system"], *request["messages"]]
    return [request["tools"], *request["input"]]


def test_every_turn_repeats_the_last_one_unchanged_and_asks_for_caching(service, tmp_path, monkeypatch, capfd):
    short = events(service.name, "submit_report", {"report": "Too short."})
    # Of 5 turns the last ones are kept for the submission; the tools must stay the same even then.
    code, seen, session = work(service, tmp_path, monkeypatch, capfd, short, short, short, short,
                               events(service.name, "submit_report", {"report": REPORT}), turns=5)
    assert code == 0 and (session.dir / "out/report.md").is_file() and len(service.requests) == 5
    for before, after in zip(service.requests, service.requests[1:]):
        first, second = sent(service, before), sent(service, after)
        assert len(second) > len(first) and second[:len(first)] == first
    last = service.requests[-1]
    assert "SIGNED" in json.dumps(last)  # the model gets its own thinking back
    if service.name == "claude":
        assert all(request["cache_control"] == {"type": "ephemeral"} for request in service.requests)
        assert last["system"][-1]["cache_control"] == {"type": "ephemeral"}
    else:
        assert len({request["prompt_cache_key"] for request in service.requests}) == 1 and last["store"] is False
        assert last["include"] == ["reasoning.encrypted_content"]


def test_thinking_is_sent_back_only_in_the_conversation_it_was_written_for(service):
    tools = lambda name: [{"type": "function", "function": {"name": name, "parameters": {"type": "object", "properties": {}}}}]  # noqa: E731
    messages = [{"role": "system", "content": "S"}, {"role": "user", "content": "hi"}]
    def ask(connection, messages, name):
        service.script.append(events(service.name))
        messages.append(own_agent.complete_with_context_recovery(
            connection, {"model": service.model, "messages": messages, "tools": tools(name), "max_tokens": 5000}, time.monotonic() + 500)[0])
        messages.append({"role": "user", "content": "go on"})
        return "SIGNED" in json.dumps(service.requests[-1])
    first = connect(service)
    assert not ask(first, messages, "a") and ask(first, messages, "a")
    saved = json.loads(json.dumps(messages))
    second = connect(service)  # another session goes on with the saved chat
    assert not ask(second, saved, "b") and ask(second, saved, "b")
    shorter = [*saved[:2], *saved[4:]]
    assert not ask(second, shorter, "b") and ask(second, shorter, "b")


def test_a_cache_that_does_not_work_stops_the_scan_instead_of_paying_in_full(service, tmp_path, monkeypatch, capfd):
    full = events(service.name, "submit_report", {"report": "Too short."}, usage=(9000, 0, 0))
    with pytest.raises(own_agent.ServiceUnusable, match="prompt caching does not work"):
        work(service, tmp_path, monkeypatch, capfd, *[full] * 8)
    assert len(service.requests) == 1 + constants.CACHE_MAX_MISSES


def test_only_requests_the_cache_should_know_are_judged():
    watch, prompt = cloud.CacheWatch(), [{"role": "user", "content": "a"}]
    def ask(messages, tokens, cached, asked):
        watch.saw(messages, {"prompt_tokens": tokens, "cached_tokens": cached}, asked, asked + 1)
        return watch.misses
    longer = [*prompt, {"role": "user", "content": "b"}]
    assert ask(prompt, 9000, 0, 0) == 0  # the first request
    assert ask(longer, 9000, 0, 10) == 1
    assert ask(longer, 9000, 8000, 20) == 0  # it works after all
    assert ask(longer, 9000, 0, 30 + constants.CACHE_LIFE_SECONDS) == 0  # too late
    assert ask(prompt, 9000, 0, 40 + constants.CACHE_LIFE_SECONDS) == 0  # old exchanges were dropped
    assert ask(longer, 900, 0, 1000) == 0 and ask(longer, 9000, 0, 1010) == 0  # the last prompt was too short


def test_a_full_context_is_emptied_far_enough_for_the_cache_to_help_again():
    exchange = lambda number: [{"role": "assistant", "content": f"{number} " + "x" * 1000}, {"role": "tool", "content": "y" * 1000}]  # noqa: E731
    messages = [{"role": "system", "content": "s"}, {"role": "user", "content": "t"}, *(item for n in range(40) for item in exchange(n))]
    limit = 20000
    kept = own_agent.compact(messages, limit, 0)
    assert kept[:2] == messages[:2] and kept[-2:] == messages[-2:]
    assert len(json.dumps(kept)) <= limit * 3 * constants.CONTEXT_KEPT
    longer = [*kept, *exchange(41), *exchange(42)]
    assert own_agent.compact(longer, limit, 0) == longer


def session(tmp_path, lines, *, code=0, stop=None):
    """A real session process that prints these events instead of asking a model."""
    program = tmp_path / "agent.sh"
    program.write_text("#!/bin/sh\ncat <<'EOF'\n" + "\n".join(json.dumps(line) for line in lines) + f"\nEOF\n[ {code} = 9 ] && sleep 60\nexit {code}\n")
    program.chmod(0o755)
    charged = []
    value = Session("finder", "api", tmp_path / "sessions", "s", "t", (), {}, tmp_path, stop_event=stop, on_usage=charged.append,
                    chat_config={"base_url": "https://api.example/v1"})
    value._prepare()
    return value._spawn([str(program)]), charged


def test_every_answer_is_charged_and_so_is_one_that_was_cut_off(tmp_path):
    usage = {"prompt_tokens": 70, "completion_tokens": 5}
    ask, delta = {"type": "chat.request", "input_chars": 300}, {"type": "chat.delta", "data": {"choices": [{"delta": {"content": "x" * 30}}]}}
    def broke_off(deltas):
        return {"prompt_tokens": 100, "completion_tokens": 10 * deltas + constants.UNSEEN_OUTPUT_TOKENS}
    result, charged = session(tmp_path, [ask, delta, {"type": "chat.response", "usage": usage}, ask, {"type": "chat.refused", "status": 429, "charged": False},
                                         ask, {"type": "chat.refused", "status": 500, "charged": True},
                                         ask, delta, {"type": "chat.response", "usage": {}}, ask, delta, delta])
    assert charged == [usage, broke_off(0), broke_off(1), broke_off(2)]


def test_an_unusable_service_stops_the_session_as_unusable(tmp_path):
    result, charged = session(tmp_path, [{"type": "chat.request", "input_chars": 3}, {"type": "chat.refused", "status": 401},
                                         {"type": "chat.unusable", "message": "bad key"}], code=1)
    assert result.status == "auth_error" and "bad key" in result.error and not charged


def pool(tmp_path, *, limit, run):
    cfg = AgentsConfig(chat=ChatModelConfig(base_url="https://api.openai.com/v1", model="gpt-x", context_tokens=100000),
                       cost_limit=limit, price=PRICES["gpt-x"], price_date="2026-12-01", max_agents=3)
    for role in cfg.roles.values():
        role.backend = "api"
    store = Store(tmp_path / "run")
    store.start_run("r", {})

    class Fake:
        def __init__(self, **kw):
            self.session_id, self.dir, self.stop_event, self.role = str(time.monotonic_ns()), tmp_path / "s", kw["stop_event"], kw["role"]
            self.on_usage = None

        def run(self):
            return run(self)
    return AgentPool(cfg, store, session_factory=Fake), store


def ask(agents, tmp_path, role="finder"):
    return agents.run(role, scope="directed", system="", task="", tools=(), ctx={}, session_root=tmp_path)


def test_the_cost_limit_stops_every_agent_but_not_the_run(tmp_path):
    started, ended = threading.Event(), []

    def run(session):
        if session.role == "verifier":  # works until it is stopped
            started.set()
            while not session.stop_event.is_set():
                time.sleep(0.01)
            ended.append(session.role)
            return SessionResult(session.session_id, session.role, "api", "cancelled")
        session.on_usage({"prompt_tokens": 100000, "completion_tokens": 0})  # 10 cents
        return SessionResult(session.session_id, session.role, "api", "completed")
    agents, store = pool(tmp_path, limit=0.25, run=run)
    other = threading.Thread(target=ask, args=(agents, tmp_path, "verifier"))
    other.start()
    assert started.wait(5)
    assert [ask(agents, tmp_path).status for _ in range(4)] == ["completed", "completed", "completed", "cancelled"]
    other.join(5)
    assert ended == ["verifier"] and agents.over and not agents.stopped.is_set()
    cost = store.model_cost()
    assert cost["reached"] and cost["dollars"] == pytest.approx(0.3) and cost["limit"] == 0.25
    from fbv3.report import report
    text = report.render(report.summarize(store))
    assert "COST LIMIT REACHED" in text and "$0.30 of at most $0.25" in text
    store.close()


def test_without_a_limit_the_cost_is_only_shown(tmp_path):
    def run(session):
        session.on_usage({"prompt_tokens": 100000, "cached_tokens": 75000, "completion_tokens": 0})
        return SessionResult(session.session_id, session.role, "api", "completed")
    agents, store = pool(tmp_path, limit=0, run=run)
    assert ask(agents, tmp_path).status == "completed" and not agents.over
    from fbv3.report import report
    text = report.render(report.summarize(store))
    assert "model cost: $0.03 for gpt-x; 75% of its input came from the cache" in text and "LIMIT" not in text
    store.close()
