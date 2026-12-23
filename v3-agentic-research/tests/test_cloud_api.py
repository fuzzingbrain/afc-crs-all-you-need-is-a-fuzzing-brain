"""A cloud API: only when it is named, with its price, and never past the user's cost limit."""

import io
import json
import threading
import time
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest

from fbv3.common import settings
from fbv3.cli import build_parser, task_from_args
from fbv3.common.config import AgentsConfig, ChatModelConfig, ConfigError
from fbv3.agent import chat_api, own_agent, prices
from fbv3.agent.auth import API_KEY_ENV
from fbv3.agent.pool import AgentPool
from fbv3.agent.session import Session, SessionResult
from fbv3.common.store import Store

PRICES = {
    "gpt-x": {"litellm_provider": "openai", "input_cost_per_token": 1e-6, "cache_read_input_token_cost": 1e-7,
              "output_cost_per_token": 4e-6, "max_input_tokens": 100000, "max_output_tokens": 9000,
              "input_cost_per_token_above_200k_tokens": 2e-6, "input_cost_per_token_above_200k_tokens_batches": 9.0},
    "router/gpt-x": {"litellm_provider": "router", "input_cost_per_token": 3e-6, "output_cost_per_token": 9e-6},
    "free-text": {"litellm_provider": "openai", "mode": "chat"},
}


def scan(tmp_path, *arguments):
    source = tmp_path / "lib"
    source.mkdir(exist_ok=True)
    return task_from_args(build_parser().parse_args(["scan", str(source), "--language", "c", *arguments]))


def test_a_cloud_api_is_used_only_when_it_is_named(tmp_path):
    task = scan(tmp_path, "--api-model", "gpt-x", "--cost-limit", "5")
    assert task.backend == "api" and {role.backend for role in task.agents.roles.values()} == {"api"}
    assert task.agents.chat.service == "api" and task.agents.chat.base_url == "https://api.openai.com/v1"
    assert task.agents.cost_limit == 5 and settings.final(task)["api_model"] == "gpt-x"
    for wrong, message in ((["--backend", "local", "--api-model", "m"], "contradicts"),
                           (["--backend", "api"], "needs --api-model"),
                           (["--backend", "claude", "--cost-limit", "5"], "only counts"),
                           (["--backend", "local", "--cost-limit", "5"], "only counts"),
                           (["--api-model", "m", "--local-model", "q"], "contradicts"),
                           (["--api-model", "m", "--api-url", "http://api.example.com/v1"], "https"),
                           (["--api-model", "m", "--api-url", "https://127.0.0.1/v1"], "on this machine"),
                           (["--local-url", "https://api.openai.com/v1"], "--backend api")):
        with pytest.raises(ConfigError, match=message):
            scan(tmp_path, *wrong)
    for amount in ("0", "-3", "nan", "inf", "much"):
        with pytest.raises(SystemExit):
            scan(tmp_path, "--api-model", "m", "--cost-limit", amount)


def test_another_backend_drops_the_cloud_settings_of_a_saved_run():
    saved = {"backend": "api", "api_model": "m", "api_url": "https://a.example/v1", "cost_limit": 5}
    settings.choose_model(saved, {"backend": "local"})
    assert saved == {"backend": "local"}
    saved = {"backend": "api", "api_model": "m", "cost_limit": 5}
    settings.choose_model(saved, {"cost_limit": 9.0})
    assert saved == {"backend": "api", "api_model": "m", "cost_limit": 9.0}


def test_prices_follow_the_service_the_cache_and_the_tier():
    openai, router = "https://api.openai.com/v1", "https://api.router.example/v1"
    entry = prices.find(PRICES, "gpt-x", openai)
    assert entry is PRICES["gpt-x"] and prices.find(PRICES, "gpt-x", router) is PRICES["router/gpt-x"]
    assert not prices.find(PRICES, "free-text", openai) and not prices.find(PRICES, "unknown", openai)
    usage = {"prompt_tokens": 1000, "completion_tokens": 100, "prompt_tokens_details": {"cached_tokens": 400}}
    assert prices.cost(entry, usage) == pytest.approx(600e-6 + 40e-6 + 400e-6)
    assert prices.cost(entry, {"prompt_tokens": 300000}) == pytest.approx(0.6)
    # Without a price of its own, cached input costs as much as any other.
    assert prices.cost(PRICES["router/gpt-x"], usage) == pytest.approx(1000 * 3e-6 + 100 * 9e-6)


def test_the_last_prices_serve_when_the_download_fails(tmp_path, monkeypatch):
    monkeypatch.setattr(prices, "data_dir", lambda: tmp_path)
    def offline(*a, **k):
        raise urllib.error.URLError("offline")
    monkeypatch.setattr(prices.urllib.request, "urlopen", offline)
    assert prices.table() == ({}, "")
    (tmp_path / "model_prices.json").write_text(json.dumps({"date": "2026-01-02", "prices": PRICES}))
    assert prices.table() == (PRICES, "2026-01-02")


def test_the_check_asks_the_model_nothing_and_refuses_what_cannot_work(monkeypatch):
    asked = []
    monkeypatch.setattr(prices, "table", lambda: (PRICES, "2026-12-01"))
    monkeypatch.setattr(chat_api, "request_json", lambda url, route, **kw: asked.append(route) or {
        "data": [{"id": "gpt-x"}, {"id": "free-text"}]})
    def agents(model="gpt-x", limit=0.0):
        return AgentsConfig(chat=ChatModelConfig(service="api", base_url="https://api.openai.com/v1", model=model,
                                                 max_output_tokens=32768, context_tokens=200000), cost_limit=limit)
    monkeypatch.delenv(API_KEY_ENV, raising=False)
    with pytest.raises(ConfigError, match=API_KEY_ENV):
        chat_api.check_api(agents())
    monkeypatch.setenv(API_KEY_ENV, "key")
    cfg = agents(limit=5)
    assert "$1 per million tokens in" in chat_api.check_api(cfg) and asked == ["models"]
    assert (cfg.chat.context_tokens, cfg.chat.max_output_tokens) == (100000, 9000) and cfg.price is PRICES["gpt-x"]
    with pytest.raises(ConfigError, match="gpt-x"):
        chat_api.check_api(agents("gpt-xx"))
    with pytest.raises(ConfigError, match="no price"):
        chat_api.check_api(agents("free-text", limit=5))
    assert "price unknown" in chat_api.check_api(agents("free-text"))


@pytest.mark.parametrize("url, own", [("https://api.anthropic.com/v1", True), ("https://api.openai.com/v1", False)])
def test_the_key_goes_in_the_headers_the_service_reads_and_nowhere_else(monkeypatch, url, own):
    seen = []

    class Opener:
        def open(self, request, timeout):
            seen.append(request)
            raise urllib.error.HTTPError(request.full_url, 401, "no", {}, io.BytesIO(b'{"error": {"message": "bad SECRET"}}'))
    monkeypatch.setenv(API_KEY_ENV, "SECRET")
    monkeypatch.setattr(chat_api.urllib.request, "build_opener", lambda *handlers: Opener())
    with pytest.raises(chat_api.ChatAPIError) as refused:
        chat_api.request_json(url, "models")
    headers = {name.lower(): value for name, value in seen[0].header_items()}
    assert headers["authorization"] == "Bearer SECRET" and "SECRET" not in seen[0].full_url + str(refused.value)
    assert (headers.get("x-api-key"), headers.get("anthropic-version")) == (("SECRET", "2023-06-01") if own else (None, None))


@pytest.fixture()
def service(monkeypatch):
    """A Chat Completions service that answers from a script of (status, body) or usage."""
    script, requests = [], []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            requests.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            step = script.pop(0)
            if isinstance(step, tuple):
                body = json.dumps({"error": step[1]}).encode()
                self.send_response(step[0])
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(200)
            self.end_headers()
            for chunk in ({"choices": [{"index": 0, "delta": {"content": "ok"}}]},
                          {"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}], "usage": step}):
                self.wfile.write(b"data: " + json.dumps(chunk).encode() + b"\n\n")
            self.wfile.write(b"data: [DONE]\n\n")

        def log_message(self, *args):
            pass
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    waits = []
    monkeypatch.setattr(own_agent.time, "sleep", waits.append)
    yield SimpleNamespace(url=f"http://127.0.0.1:{server.server_port}/v1", script=script, requests=requests, waits=waits)
    server.shutdown()
    server.server_close()


def answer(service, unsupported=None):
    payload = {"model": "m", "messages": [{"role": "user", "content": "hi"}], "max_tokens": 50}
    return own_agent.complete_with_context_recovery(service.url, payload, time.monotonic() + 500, None, unsupported)


def test_a_refused_field_is_left_out_from_then_on(service, capsys):
    refused = set()
    service.script += [(400, {"param": "max_tokens", "message": "use max_completion_tokens"}),
                       (400, {"param": "reasoning_effort", "message": "tools need none"}), {"prompt_tokens": 1}, {"prompt_tokens": 1}]
    assert answer(service, refused)[0]["content"] == "ok"
    assert answer(service, refused)[0]["content"] == "ok"
    assert len(service.requests) == 4 and refused == {"max_tokens", "reasoning_effort"}
    for request in service.requests[2:]:
        assert "max_tokens" not in request and request["max_completion_tokens"] == 50 and request["reasoning_effort"] == "none"


def test_a_busy_service_is_asked_again_and_the_session_keeps_its_work(service):
    service.script += [(429, {"message": "slow down"}), (503, {"message": "overloaded"}), {"prompt_tokens": 1}]
    assert answer(service)[0]["content"] == "ok" and service.waits == [2, 4]
    service.script += [(429, {"message": "slow down"})] * 6
    with pytest.raises(chat_api.ChatAPIError):
        answer(service)
    assert len(service.requests) == 9


@pytest.mark.parametrize("status, error", [(401, {"message": "bad key"}), (429, {"code": "insufficient_quota", "message": "no credit"})])
def test_a_refused_account_is_not_asked_again(service, status, error):
    service.script.append((status, error))
    with pytest.raises(own_agent.ServiceUnusable):
        answer(service)
    assert len(service.requests) == 1


def test_a_service_that_does_not_answer_ends_the_run_instead_of_trying_another(service):
    with pytest.raises(own_agent.ServiceUnusable, match="does not answer"):
        own_agent.complete_with_context_recovery("http://127.0.0.1:9/v1", {"model": "m", "messages": []}, time.monotonic() + 500)
    assert service.waits == [2, 4, 8, 16, 32]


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
    ask, delta = {"type": "chat.request", "input_chars": 300}, {"type": "chat.delta", "data": {}}
    result, charged = session(tmp_path, [ask, delta, {"type": "chat.response", "usage": usage}, ask, {"type": "chat.refused", "status": 429},
                                         ask, delta, {"type": "chat.response", "usage": {}}, ask, delta, delta])
    assert charged == [usage, {"prompt_tokens": 100, "completion_tokens": 1}, {"prompt_tokens": 100, "completion_tokens": 2}]


def test_an_unusable_service_stops_the_session_as_unusable(tmp_path):
    result, charged = session(tmp_path, [{"type": "chat.request", "input_chars": 3}, {"type": "chat.refused", "status": 401},
                                         {"type": "chat.unusable", "message": "bad key"}], code=1)
    assert result.status == "auth_error" and "bad key" in result.error and not charged


def pool(tmp_path, *, limit, run):
    cfg = AgentsConfig(chat=ChatModelConfig(service="api", base_url="https://api.openai.com/v1", model="gpt-x", context_tokens=100000),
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
        session.on_usage({"prompt_tokens": 100000, "completion_tokens": 0})
        return SessionResult(session.session_id, session.role, "api", "completed")
    agents, store = pool(tmp_path, limit=0, run=run)
    assert ask(agents, tmp_path).status == "completed" and not agents.over
    from fbv3.report import report
    text = report.render(report.summarize(store))
    assert "model cost: $0.10 for gpt-x" in text and "LIMIT" not in text
    store.close()
