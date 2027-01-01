"""A paid cloud API, asked through LiteLLM and always with prompt caching.

Every turn sends the whole conversation again. From the cache that costs a tenth of the
price or less, so only providers whose caching is known are offered, and a session whose
requests keep missing the cache stops the scan instead of paying in full.
"""

from __future__ import annotations

import copy
import difflib
import gc
import hashlib
import json
import os
import re
import threading
import time
import urllib.error
from dataclasses import dataclass

from fbv3.agent.agents import DEFINED
from fbv3.common import constants
from fbv3.llm.access import API_KEY_ENV, api_key, redact
from fbv3.llm.backend import NO_CREDIT, ModelError, ModelService, OwnAgent, measured

PROGRESS_SECONDS = 10
CACHE_KEY_LENGTH = 32
SIMILAR_NAMES, SIMILARITY = 5, 0.3  # suggested for a model that does not exist
THINKING = ("thinking_blocks", "reasoning_content", "reasoning_items", "provider_specific_fields")  # parts of an answer
REFUSAL_CODES = ("content_policy_violation", "cyber_policy", "invalid_prompt")
DAYBREAK_CHECK_TOKENS = 64
CACHED = {"type": "ephemeral"}  # Anthropic's mark for the end of a part that is kept for the next request


@dataclass(frozen=True)
class Provider:
    name: str  # LiteLLM's name for it, in calls and in its price table
    models: str  # how the names of its models start
    base_url: str
    route: str  # what LiteLLM wants before the name of the model


PROVIDERS = (
    Provider("anthropic", "claude-", "https://api.anthropic.com", "anthropic/"),
    # Its models think and call tools at the same time only in the Responses API.
    Provider("openai", "gpt-", "https://api.openai.com/v1", "openai/responses/"),
)


def provider_of(model: str) -> Provider:
    for provider in PROVIDERS:
        if model.startswith(provider.models):
            return provider
    from fbv3.common.config import ConfigError
    raise ConfigError(f"--api-model {model} is neither a Claude (claude-...) nor an OpenAI (gpt-...) model; "
                      "FBv3 uses only cloud APIs whose prompt caching it knows")


def settings(model: str, daybreak: bool = False):
    """How the cloud model ``model`` is asked."""
    from fbv3.common.config import ChatModelConfig, ConfigError
    provider = provider_of(model)
    if daybreak and provider.name != "openai":
        raise ConfigError(f"--daybreak is OpenAI's, but the model is {model}")
    return ChatModelConfig(base_url=provider.base_url, model=model, sampling={}, daybreak=daybreak, **DEFINED.cloud_model)


def daybreak_level(model: str) -> str:
    """OpenAI's cyber models take only the red level, all its other models only the blue one."""
    return "daybreak_red" if model.endswith("-cyber") else "daybreak_blue"


def _litellm(provider: Provider, model: str):
    os.environ["LITELLM_LOCAL_MODEL_COST_MAP"] = "True"  # it would download its price table at every start
    import litellm
    litellm.suppress_debug_info = True
    litellm.telemetry = False
    if model not in litellm.model_cost:  # newer than the library, which would not stream its answers
        litellm.register_model({model: {"litellm_provider": provider.name, "mode": "chat", "supports_native_streaming": True}})
    return litellm


def _daybreak_sender(provider: Provider, model: str):
    """Asks for Daybreak in every request; LiteLLM drops the field, which it does not know, without a word."""
    _litellm(provider, model)  # sets up the library before anything of it is used
    from litellm.llms.custom_httpx.http_handler import HTTPHandler

    class Sender(HTTPHandler):
        def post(self, *args, **sent):
            sent["json"] = {**sent["json"], "access_programs": {"cyber": daybreak_level(model)}}
            return super().post(*args, **sent)
    return Sender()


def cached_request(provider: Provider, payload: dict) -> dict:
    """``payload`` with what makes the provider keep the prompt for the next request."""
    request = copy.deepcopy(payload)
    system = request["messages"][0]
    if provider.name == "anthropic":
        # The mark on the request moves along with the conversation; the one on the system
        # prompt lets every session of the same agent share its instructions and tools.
        request["cache_control"] = CACHED
        if system["role"] == "system":
            system["content"] = [{"type": "text", "text": system["content"], "cache_control": CACHED}]
    else:
        # OpenAI keeps every prompt by itself; the key brings requests that start alike to the same machine.
        request["prompt_cache_key"] = hashlib.sha256(json.dumps([system, request.get("tools")]).encode()).hexdigest()[:CACHE_KEY_LENGTH]
        request.update(store=False, include=["reasoning.encrypted_content"])  # the thinking comes back to be sent again
    return request


def _translated(exc: Exception, key: str, answering: bool) -> Exception:
    """LiteLLM's exception as the error the agent loop knows how to handle."""
    import httpx
    import litellm
    text = redact(str(exc), key)
    cause, chain = exc, []
    while cause is not None and cause not in chain:
        chain.append(cause)
        cause = getattr(cause, "original_exception", None) or cause.__cause__ or cause.__context__
    if any(isinstance(item, (httpx.ConnectError, httpx.ConnectTimeout, ConnectionRefusedError)) for item in chain):
        return urllib.error.URLError(text)
    if isinstance(exc, litellm.Timeout):
        return TimeoutError(text)
    if any(isinstance(item, litellm.ContentPolicyViolationError) or getattr(item, "code", None) in REFUSAL_CODES for item in chain):
        text = "content_policy: " + text  # the library leaves out the provider's own word for a refusal
    status = getattr(exc, "status_code", None)
    if not isinstance(status, int):
        return RuntimeError(text)
    code = ("context_length_exceeded" if any(isinstance(item, litellm.ContextWindowExceededError) for item in chain) else
            NO_CREDIT if re.search(r"credit balance is too low|exceeded your current quota|insufficient_quota", text) else "")
    after = str((getattr(exc, "litellm_response_headers", None) or {}).get("retry-after") or "")
    return ModelError(status, f"cloud API HTTP {status}: {text}", {"error": {"code": code}} if code else {},
                      float(after) if after.isdigit() else 0.0,
                      charged=answering or any(isinstance(item, litellm.exceptions.MidStreamFallbackError) for item in chain))


class CacheWatch:
    """Notices requests that were charged in full although most of the prompt had just been sent."""

    def __init__(self):
        self.messages: list[dict] = []  # of the last request
        self.prompt = 0  # its tokens
        self.answered = 0.0  # when its answer was complete
        self.misses = 0

    def saw(self, messages: list[dict], usage: dict, asked: float, answered: float) -> None:
        expected = (self.prompt >= constants.CACHE_MIN_TOKENS and asked - self.answered < constants.CACHE_LIFE_SECONDS
                    and messages[:len(self.messages)] == self.messages)
        if expected:
            missed = usage["cached_tokens"] < self.prompt * constants.CACHE_MIN_SHARE
            self.misses = self.misses + 1 if missed else 0
        self.messages, self.prompt, self.answered = list(messages), usage["prompt_tokens"], answered

    def problem(self) -> str:
        if self.misses < constants.CACHE_MAX_MISSES:
            return ""
        return (f"prompt caching does not work: {self.misses} requests in a row were charged in full although the prompt "
                "had just been sent; the scan stops so that it does not go on at the full price")


class CloudService(ModelService):
    tools_stay = True

    def __init__(self, cfg: dict):
        self.provider = provider_of(cfg["model"])
        if cfg["base_url"] != self.provider.base_url:
            raise RuntimeError(f"{cfg['model']} is not served at {cfg['base_url']}")
        self.model = cfg["model"]
        self.sender = {"client": _daybreak_sender(self.provider, self.model)} if cfg["daybreak"] else {}
        self.info = {"family": self.provider.name, "reasoning_format": ""}
        self.cache = CacheWatch()
        self.broke_off = False  # the last answer
        self.tools, self.messages = None, []  # of the last request

    def drop_foreign_thinking(self, payload: dict) -> None:
        """A provider takes thinking back only with the tools and after the messages it was written for.

        In a chat continued by another session, or shortened, the rest of the answers has to do."""
        messages = payload["messages"]
        if payload.get("tools") != self.tools or messages[:len(self.messages)] != self.messages:
            for message in messages:
                for part in THINKING:
                    message.pop(part, None)
        self.tools, self.messages = payload.get("tools"), list(messages)

    def complete(self, payload: dict, timeout: float, on_delta=None, on_progress=None) -> tuple[dict, str, dict]:
        key = api_key()
        litellm = _litellm(self.provider, self.model)
        if self.broke_off:
            # The library keeps the broken stream in a reference cycle. Collected later, while the
            # next request holds the lock of the connections, it would wait for that lock for ever.
            gc.collect()
        self.broke_off = True
        self.drop_foreign_thinking(payload)
        started = last_progress = time.monotonic()
        first_token, chunks, pending = None, [], ""
        request = {**cached_request(self.provider, payload), "model": self.provider.route + payload["model"]}
        try:
            for chunk in litellm.completion(**request, api_key=key, api_base=self.provider.base_url, timeout=timeout,
                                            stream=True, stream_options={"include_usage": True}, num_retries=0, **self.sender):
                chunks.append(chunk)
                # The library puts the pieces in the order of this time, and a computer's clock can jump back.
                chunk._hidden_params["created_at"] = len(chunks)
                now = time.monotonic()
                first_token = now - started if first_token is None else first_token
                if on_delta:
                    on_delta(redact(chunk.model_dump(exclude_none=True), key))
                called = [call.function.name for choice in chunk.choices for call in choice.delta.tool_calls or []
                          if call.function and call.function.name]
                if on_progress and (called or now - last_progress >= PROGRESS_SECONDS):
                    pending = called[-1] if called else pending
                    on_progress({"output_chunks": len(chunks), "pending_tool": pending})
                    last_progress = now
            answer = litellm.stream_chunk_builder(chunks, messages=payload["messages"])
        except Exception as exc:  # noqa: BLE001 -- every failure of the library is translated
            raise _translated(exc, key, bool(chunks)) from None
        if answer is None or not answer.choices[0].finish_reason:
            raise ModelError(502, "the cloud API ended its answer before it was complete", charged=True)
        self.broke_off = False
        finished = time.monotonic()
        used = answer.usage.model_dump(exclude_none=True)
        details = used.get("prompt_tokens_details") or {}
        usage = measured({"prompt_tokens": used["prompt_tokens"], "completion_tokens": used["completion_tokens"],
                          "cached_tokens": details.get("cached_tokens") or 0,
                          "cache_write_tokens": details.get("cache_write_tokens") or details.get("cache_creation_tokens") or 0},
                         finished - started, first_token)
        self.cache.saw(payload["messages"], usage, started, finished)
        message = redact(answer.choices[0].message.model_dump(exclude_none=True), key)
        return message, answer.choices[0].finish_reason, usage

    def problem(self) -> str:
        return self.cache.problem()


def _models(provider: Provider, model: str, key: str, timeout: float) -> list[str]:
    """The models this key can use; asking for them costs nothing."""
    _litellm(provider, model)
    from litellm.types.utils import LlmProviders
    from litellm.utils import ProviderConfigManager
    service = ProviderConfigManager.get_provider_model_info(None, LlmProviders(provider.name))
    listed, failed = [], ["no answer in time"]

    def ask() -> None:
        try:
            listed.extend(service.get_models(api_key=key, api_base=provider.base_url))
            failed.clear()
        except Exception as exc:  # noqa: BLE001 -- the library raises plain exceptions here
            failed[:] = [redact(str(exc), key)]
    asking = threading.Thread(target=ask, daemon=True)  # the library takes no time limit for this
    asking.start()
    asking.join(timeout)
    if failed:
        raise RuntimeError(f"{provider.base_url} refused the key or did not answer: {failed[0]}")
    return sorted(name.removeprefix(provider.name + "/") for name in listed)


class Cloud(OwnAgent):
    name = "api"
    label = "cloud API"
    fix = "Check the key and the model name."
    paid_by_use = True

    def check(self, agents, timeout: float) -> str:
        """Check the key, the model and its price; only Daybreak has to be tried out, with a request of a few tokens."""
        from fbv3.common.config import ConfigError
        from fbv3.llm import prices
        cfg = agents.chat
        provider = provider_of(cfg.model)
        key = api_key()
        if not key:
            raise ConfigError(f"no key for the cloud API: set the environment variable {API_KEY_ENV}")
        names = _models(provider, cfg.model, key, timeout)
        if not any(re.fullmatch(re.escape(cfg.model) + r"(-\d{8})?", name) for name in names):
            near = difflib.get_close_matches(cfg.model, names, SIMILAR_NAMES, SIMILARITY)
            raise ConfigError(f"{provider.base_url} has no model {cfg.model!r}" + (f"; similar names: {', '.join(near)}" if near else ""))
        table, agents.price_date = prices.table()
        agents.price = prices.find(table, cfg.model, provider.name)
        if not agents.price:
            raise ConfigError(f"LiteLLM's price table has no price with prompt caching for {cfg.model!r}, so it would cost too much or "
                              "nobody could say how much")
        for field, name in (("context_tokens", "max_input_tokens"), ("max_output_tokens", "max_output_tokens")):
            if type(agents.price.get(name)) is int and agents.price[name] > 0:
                setattr(cfg, field, min(getattr(cfg, field), agents.price[name]))
        price = prices.describe(agents.price, agents.price_date)
        limit = f"at most ${agents.cost_limit:g} in this run" if agents.cost_limit else "no --cost-limit"
        if cfg.daybreak:
            self._try_daybreak(cfg, timeout)
        return f"{cfg.model} at {provider.base_url}{' with Daybreak' if cfg.daybreak else ''}; paid by use, with prompt caching: {price}; {limit}"

    def _try_daybreak(self, cfg, timeout: float) -> None:
        from fbv3.common.config import ConfigError
        try:
            self.connect(self.chat(cfg), timeout).complete(
                {"model": cfg.model, "max_tokens": DAYBREAK_CHECK_TOKENS, "messages": [
                    {"role": "system", "content": "Answer briefly."}, {"role": "user", "content": "Reply with the word OK."}]}, timeout)
        except ModelError as exc:
            raise ConfigError(f"this key cannot use {cfg.model} with {daybreak_level(cfg.model)}. An owner of the OpenAI organization has to "
                              f"enable that level in the project the key belongs to, or pick another model. OpenAI said: {exc}") from None

    def chat(self, cfg) -> dict:
        from dataclasses import asdict
        return asdict(cfg)

    def connect(self, cfg: dict, timeout: float) -> CloudService:
        return CloudService(cfg)
