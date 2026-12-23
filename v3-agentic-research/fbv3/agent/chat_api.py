"""Chat Completions over HTTP: a model on this machine, or of a cloud API."""

from __future__ import annotations

import ipaddress
import json
import logging
import math
import os
import re
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request

from fbv3.agent.auth import API_KEY_ENV

log = logging.getLogger(__name__)


def on_this_machine(url: str) -> bool:
    host = urllib.parse.urlsplit(url).hostname or ""
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host.lower() in ("localhost", "host.docker.internal")


def validate_url(value: str, service: str = "local") -> str:
    """A model is on this machine and a cloud API is not, so neither can be taken for the other."""
    from fbv3.common.config import ConfigError
    try:
        parsed = urllib.parse.urlsplit(value)
        parsed.port
    except ValueError as exc:
        raise ConfigError("invalid model URL or port") from exc
    clean = parsed.hostname and not (parsed.username or parsed.password or parsed.query or parsed.fragment)
    if service == "api":
        if not clean or parsed.scheme != "https" or on_this_machine(value):
            raise ConfigError("--api-url must be the https:// address of a cloud API; "
                              "for a model on this machine use --backend local --local-url")
    elif not clean or parsed.scheme not in ("http", "https") or not on_this_machine(value):
        raise ConfigError("--local-url must address localhost, a loopback IP, or host.docker.internal; "
                          "for a cloud API use --backend api --api-url")
    return value.rstrip("/")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise RuntimeError("the model service redirected; give its direct URL")


class ChatAPIError(RuntimeError):
    def __init__(self, status: int, message: str, details: dict | None = None):
        super().__init__(message)
        self.status = status
        self.retry_after = 0.0
        self.details = details or {}

    def _error(self, key: str) -> str:
        error = self.details.get("error", self.details)
        return str(error.get(key) or "") if isinstance(error, dict) else ""

    @property
    def parameter(self) -> str:
        """The request field the service does not accept, when it names one."""
        return self._error("param") if self.status == 400 else ""

    @property
    def busy(self) -> bool:
        """The same request can succeed a little later."""
        return self.status in (429, 500, 502, 503, 504, 529) and not self.unusable

    @property
    def unusable(self) -> bool:
        """No request will succeed: a refused key, or an account without credit."""
        return self.status in (401, 402, 403) or self._error("code") == "insufficient_quota"

    @property
    def context_overflow(self) -> bool:
        if self.status not in (400, 413):
            return False
        error = self.details.get("error", self.details)
        if not isinstance(error, dict):
            return False
        if error.get("code") in ("context_length_exceeded", "context_window_exceeded") or error.get("type") == "exceed_context_size_error":
            return True
        message = error.get("message", "")
        return isinstance(message, str) and bool(re.match(
            r"(?:This model's maximum context length is \d+ tokens\b|"
            r"The prompt is too long: \d+, model maximum context length: \d+\b|"
            r"request \(\d+ tokens\) exceeds the available context size \(\d+ tokens\))", message))


def _api_key() -> str:
    key = os.environ.get(API_KEY_ENV, "")
    if any(ord(char) < 33 or ord(char) > 126 for char in key):
        from fbv3.common.config import ConfigError
        raise ConfigError(f"{API_KEY_ENV} must contain only visible ASCII characters")
    return key


def _redact(value, key: str):
    """Prevent a service echoing its credential into saved model evidence."""
    if not key:
        return value
    if isinstance(value, str):
        return value.replace(key, "[REDACTED]")
    if isinstance(value, dict):
        return {_redact(k, key): _redact(v, key) for k, v in value.items()}
    if isinstance(value, list):
        return [_redact(item, key) for item in value]
    return value


def open_request(base_url: str, route: str, payload: dict | None = None, *, timeout: float = 60):
    local = on_this_machine(base_url)
    url = validate_url(base_url, "local" if local else "api") + "/" + route.lstrip("/")
    key = _api_key()
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if key:
        headers["Authorization"] = "Bearer " + key
        if urllib.parse.urlsplit(url).hostname == "api.anthropic.com":  # its model list wants its own headers
            headers.update({"x-api-key": key, "anthropic-version": "2023-06-01"})
    request = urllib.request.Request(url, data=json.dumps(payload).encode() if payload is not None else None,
                                     headers=headers)
    # A configured system proxy must never receive what is meant for a model on this machine.
    opener = urllib.request.build_opener(*([urllib.request.ProxyHandler({})] if local else []), NoRedirect())
    try:
        return opener.open(request, timeout=max(0.1, timeout))
    except urllib.error.HTTPError as exc:
        detail = exc.read(16000).decode(errors="replace")
        try:
            value = _redact(json.loads(detail), key)
            detail = json.dumps(value)
        except ValueError:
            value = {}
            detail = _redact(detail, key)
        error = ChatAPIError(exc.code, f"model HTTP {exc.code}: {detail}", value if isinstance(value, dict) else {})
        after = (exc.headers.get("Retry-After") or "") if exc.headers else ""
        error.retry_after = float(after) if after.isdigit() else 0.0
        raise error from None


def request_json(base_url: str, route: str, payload: dict | None = None, *, timeout: float = 60) -> dict:
    with open_request(base_url, route, payload, timeout=timeout) as response:
        value = _redact(json.load(response), _api_key())
    if not isinstance(value, dict):
        raise RuntimeError("model returned a non-object response")
    return value


def _merge_delta(old, new):
    """Preserve provider message extensions, including indexed reasoning blocks."""
    if isinstance(old, str) and isinstance(new, str):
        return old + new
    if isinstance(old, dict) and isinstance(new, dict):
        for key, value in new.items():
            old[key] = _merge_delta(old.get(key), value)
        return old
    if isinstance(old, list) and isinstance(new, list):
        for value in new:
            match = next((item for item in old if isinstance(item, dict) and isinstance(value, dict)
                          and "index" in value and item.get("index") == value["index"]), None)
            if match is None:
                old.append(value)
            else:
                for key, part in value.items():
                    if key not in ("index", "type", "id", "format"):
                        match[key] = _merge_delta(match.get(key), part)
                    else:
                        match[key] = part
        return old
    return old if new is None else new


def stream_completion(base: str, payload: dict, timeout: float, on_delta=None,
                      on_progress=None) -> tuple[dict, str, dict]:
    """Accumulate the actual assistant message for a subsequent tool turn."""
    message = {"role": "assistant", "content": ""}
    calls: dict[int, dict] = {}
    started = time.monotonic()
    finish, usage, last_progress, chunks, pending = "", {}, started, 0, ""
    first_token, timings = None, {}
    credential = _api_key()
    with open_request(base, "chat/completions", {**payload, "stream": True,
                      "stream_options": {"include_usage": True}}, timeout=timeout) as response:
        for raw in response:
            if not raw.startswith(b"data:"):
                continue
            line = raw[5:].strip()
            if line == b"[DONE]":
                break
            if not line:
                continue
            data = _redact(json.loads(line), credential)
            if on_delta:
                on_delta(data)
            if data.get("error"):
                overflow = ChatAPIError(400, "model stream error: " + str(data["error"]), {"error":data["error"]})
                if overflow.context_overflow:
                    raise overflow
                raise RuntimeError(str(data["error"]))
            usage.update(data.get("usage") or {})
            if isinstance(data.get("timings"), dict):
                timings.update(data["timings"])
            previous_pending = pending
            for choice in data.get("choices") or []:
                if choice.get("index", 0) != 0:
                    raise RuntimeError("model returned multiple completion choices")
                delta = choice.get("delta") or {}
                if first_token is None and any(value for key, value in delta.items() if key != "role"):
                    first_token = time.monotonic() - started
                if delta:
                    chunks += 1
                finish = choice.get("finish_reason") or finish
                for key, value in delta.items():
                    if key not in ("role", "tool_calls"):
                        message[key] = _merge_delta(message.get(key), value)
                for item in delta.get("tool_calls") or []:
                    index = item.get("index", 0)
                    if type(index) is not int or index < 0:
                        raise RuntimeError("model returned an invalid tool call index")
                    call = calls.setdefault(index, {"id": "", "type": "function",
                                                    "function": {"name": "", "arguments": ""}})
                    if item.get("id") and item["id"] != call["id"]:
                        call["id"] += item["id"]
                    for key in ("name", "arguments"):
                        call["function"][key] += (item.get("function") or {}).get(key) or ""
                    pending = call["function"]["name"] or pending
            if on_progress and (pending != previous_pending or time.monotonic() - last_progress >= 10):
                on_progress({"output_chunks": chunks, "pending_tool": pending})
                last_progress = time.monotonic()
    if calls:
        message["tool_calls"] = [calls[i] for i in sorted(calls)]
        if any(not c["id"] or not c["function"]["name"] for c in message["tool_calls"]):
            raise RuntimeError("model returned an incomplete tool call")
        if len({c["id"] for c in message["tool_calls"]}) != len(calls):
            raise RuntimeError("model returned duplicate tool call IDs")
    if not finish:
        raise RuntimeError("model stream ended before a finish reason")
    elapsed = max(0.0, time.monotonic() - started)
    usage.update(chat_completed_requests=1, chat_request_seconds=elapsed)
    if first_token is not None:
        usage.update(chat_first_token_requests=1, chat_first_token_seconds=first_token)
    if type(usage.get("completion_tokens")) is int and usage["completion_tokens"] >= 0:
        usage.update(chat_measured_output_tokens=usage["completion_tokens"], chat_output_seconds=elapsed)
    for prefix, tokens_key, time_key in (("generation", "predicted_n", "predicted_ms"),
                                         ("prompt", "prompt_n", "prompt_ms")):
        tokens, milliseconds = timings.get(tokens_key), timings.get(time_key)
        if (type(tokens) is int and 0 <= tokens <= 2**63 - 1 and type(milliseconds) in (int, float)
                and 0 < milliseconds <= 2**63 - 1 and math.isfinite(milliseconds)):
            usage["chat_server_" + prefix + "_tokens"] = tokens
            usage["chat_server_" + prefix + "_seconds"] = milliseconds / 1000
    return message, finish, usage


def resolve_model(base_url: str, requested: str = "", *, timeout: float = 60) -> str:
    models = request_json(base_url, "models", timeout=timeout)
    names = [item["id"] for item in models.get("data", []) if isinstance(item, dict) and isinstance(item.get("id"), str)]
    if requested:
        if requested not in names:
            raise RuntimeError(f"model {requested!r} is not loaded; available: {', '.join(names) or 'none'}")
        return requested
    if len(names) != 1:
        raise RuntimeError("the server has several models; add --local-model with one of: " + (", ".join(names) or "none"))
    return names[0]


def server_info(base_url: str, *, timeout: float = 15) -> dict:
    """Optional llama.cpp metadata; other compatible servers may omit it."""
    try:
        value = request_json(base_url.rstrip("/").removesuffix("/v1"), "props", timeout=timeout)
    except (ChatAPIError, urllib.error.URLError, TimeoutError, ValueError):
        return {}
    result = {k: value[k] for k in ("build_info", "model_ftype", "model_alias", "model_path", "total_slots") if k in value}
    defaults = (value.get("default_generation_settings") or {}).get("params") or {}
    result["generation_defaults"] = {key: defaults[key] for key in SAMPLING_KEYS if key in defaults}
    context = (value.get("default_generation_settings") or {}).get("n_ctx")
    if type(context) is int and context > 0:
        result["context_tokens"] = context
    return result


def context_limit(cfg, info: dict) -> int:
    """The context a session may fill: the configured limit, else the server's own."""
    return cfg.context_tokens or info.get("context_tokens") or DEFAULT_CONTEXT


DEFAULT_CONTEXT = 16384  # for a server that does not say
SAMPLING_KEYS = ("temperature", "top_p", "top_k", "min_p", "presence_penalty", "frequency_penalty",
                 "repeat_penalty", "repetition_penalty", "seed")


def validate_sampling(value: dict) -> None:
    import math
    from fbv3.common.config import ConfigError
    if not isinstance(value, dict) or set(value) - set(SAMPLING_KEYS):
        raise ConfigError("local_model.sampling contains an unsupported generation setting")
    for key, item in value.items():
        try:
            valid = type(item) in (int, float) and math.isfinite(item)
        except OverflowError:
            valid = False
        if key == "top_k":
            valid = type(item) is int and item >= 0
        elif key == "seed":
            valid = type(item) is int and -1 <= item <= 2**32-1
        elif valid:
            low, high = ((-2, 2) if key in ("presence_penalty", "frequency_penalty") else
                         (0, 1) if key in ("top_p", "min_p") else (0, 2))
            valid = low <= item <= high
            if key in ("top_p", "repeat_penalty", "repetition_penalty"):
                valid = valid and item > 0
        if not valid:
            raise ConfigError(f"invalid local_model.sampling.{key}")


def check_api(agents, *, timeout: float = 60) -> str:
    """Check a cloud API without asking the model anything, so that the check costs nothing."""
    from fbv3.common.config import ConfigError
    from fbv3.agent import prices
    cfg = agents.chat
    url = validate_url(cfg.base_url, "api")
    if not _api_key():
        raise ConfigError(f"no key for the cloud API: set the environment variable {API_KEY_ENV}")
    try:
        listed = request_json(url, "models", timeout=timeout).get("data")
        names = sorted(str(item.get("id")) for item in listed if isinstance(item, dict)) if isinstance(listed, list) else []
    except ChatAPIError as exc:
        if exc.status not in (404, 405):
            raise
        names = []  # a service without a model list
    if names and cfg.model not in names:
        import difflib
        near = difflib.get_close_matches(cfg.model, names, 5, 0.3)
        raise ConfigError(f"{url} has no model {cfg.model!r}" + (f"; similar names: {', '.join(near)}" if near else ""))
    table, agents.price_date = prices.table()
    agents.price = prices.find(table, cfg.model, url)
    for field, key in (("context_tokens", "max_input_tokens"), ("max_output_tokens", "max_output_tokens")):
        if type(agents.price.get(key)) is int and agents.price[key] > 0:
            setattr(cfg, field, min(getattr(cfg, field), agents.price[key]))
    if agents.cost_limit and not agents.price:
        raise ConfigError(f"--cost-limit cannot be kept: LiteLLM's price table has no price for {cfg.model!r} at {url}")
    price = prices.describe(agents.price, agents.price_date) if agents.price else "price unknown"
    limit = f"at most ${agents.cost_limit:g} in this run" if agents.cost_limit else "no --cost-limit"
    return f"{cfg.model} at {url}; paid by use: {price}; {limit}"


def check_claude_local(cfg, *, timeout: float = 60) -> str:
    """The local model itself, and that Claude Code is here and can talk to its server."""
    import shutil
    from fbv3.common.config import ConfigError
    if not shutil.which("claude"):
        raise ConfigError("Claude Code is not installed; use --backend local, which needs no other program")
    started = time.monotonic()
    detail = check_local(cfg, timeout=timeout)
    try:
        request_json(cfg.base_url, "messages", {"model": resolve_model(cfg.base_url, cfg.model), "max_tokens": 1,
                                                "messages": [{"role": "user", "content": "hi"}]},
                     timeout=max(1, timeout - (time.monotonic() - started)))
    except ChatAPIError as exc:
        raise ConfigError(f"the server at {cfg.base_url} does not speak Claude Code's protocol (/v1/messages): {exc}; "
                          "use --backend local") from exc
    return "Claude Code with " + detail


def _unreachable(url: str, exc: Exception) -> Exception:
    """Why the local model does not answer, with what the user can change."""
    from fbv3.common.config import HOST_FROM_TOOLBOX
    toolbox = HOST_FROM_TOOLBOX in url
    if isinstance(exc, ChatAPIError):
        if toolbox and exc.status == 403:
            return RuntimeError(f"the server at {url} refuses requests from the toolbox; "
                                f"let it accept the host name {HOST_FROM_TOOLBOX} (llama.cpp does, unless --cors-origins is set)")
        # A model server explains itself in JSON; the page of some other program helps nobody.
        return RuntimeError(f"no model server at {url}: " + (str(exc) if exc.details else f"it answers HTTP {exc.status}"))
    where = "; the toolbox reaches this computer through Docker, so the server must listen there too" if toolbox else ""
    return ConnectionError(f"no server answers at {url}: {getattr(exc, 'reason', exc)}{where}")


def check_local(cfg=None, *, timeout: float = 60) -> str:
    if cfg is None:
        from fbv3.common.config import ChatModelConfig
        cfg = ChatModelConfig()
    from dataclasses import asdict
    from fbv3.agent.dialects import model_options
    validate_sampling(cfg.sampling)
    deadline = time.monotonic() + timeout
    def remaining():
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("local model preflight deadline reached")
        return left
    try:
        model = resolve_model(cfg.base_url, cfg.model, timeout=remaining())
    except (ChatAPIError, urllib.error.URLError) as exc:
        raise _unreachable(cfg.base_url, exc) from None
    identity, options = model_options(model, asdict(cfg))
    info = server_info(cfg.base_url, timeout=min(15, remaining()))
    context = context_limit(cfg, info)
    if context <= cfg.max_output_tokens:
        raise RuntimeError(f"local server provides {context} context tokens, but one answer may take {cfg.max_output_tokens}; increase the server --ctx-size")
    if info.get("context_tokens", context) < context:
        raise RuntimeError(f"local server provides {info['context_tokens']} context tokens, but this run needs {cfg.context_tokens}; increase the server --ctx-size")
    for attempt in range(2):
        messages = [{"role": "user", "content": "Call fbv3_ready with value ready. "
                     "After receiving its result, reply with exactly the returned token and no other text."}]
        payload = {**cfg.sampling, **options, "model": model, "messages": messages,
            "tools": [{"type": "function", "function": {"name": "fbv3_ready", "description": "Return a readiness token",
                "parameters": {"type": "object", "properties": {"value": {"type": "string"}},
                               "required": ["value"], "additionalProperties": False}}}],
            "tool_choice": "auto", "parallel_tool_calls": False, "max_tokens": cfg.max_output_tokens}
        message, finish, _ = stream_completion(cfg.base_url, payload, remaining())
        calls = message.get("tool_calls") or []
        try:
            valid = len(calls) == 1 and calls[0]["function"]["name"] == "fbv3_ready" and json.loads(
                calls[0]["function"].get("arguments") or "{}").get("value") == "ready"
        except (ValueError, KeyError, AttributeError, TypeError):
            valid = False
        refused = bool(message.get("refusal"))
        reason = ""
        if not valid or finish not in ("stop", "tool_calls") or refused:
            reason = "local model did not return a valid tool call; check its chat template and tool parser"
        else:
            token = "fbv3-ready-" + secrets.token_hex(12)
            messages.extend([message, {"role": "tool", "tool_call_id": calls[0]["id"],
                                      "name": "fbv3_ready", "content": json.dumps({"token": token})}])
            final, finish, _ = stream_completion(cfg.base_url, payload, remaining())
            refused = bool(final.get("refusal"))
            if finish != "stop" or final.get("tool_calls") or refused or (final.get("content") or "").strip() != token:
                reason = "local model failed the tool-result round trip; check reasoning preservation and tool parsing"
        if not reason:
            break
        if refused or attempt:
            raise RuntimeError(reason + f" (finish_reason={finish!r}, attempts={attempt + 1})")
        # Stochastic local generation can occasionally miss this exact-output
        # contract. Start one fresh exchange under the original shared deadline;
        # success still requires the complete streamed tool round trip.
        log.warning("%s; retrying the readiness exchange once", reason)
    return (f"{model} at {validate_url(cfg.base_url)}; local inference; {identity['family']} / {identity['reasoning_format']}" +
            (f"; server context {info['context_tokens']} tokens" if info.get("context_tokens") else "") +
            f"; task context {context} tokens; output limit {cfg.max_output_tokens} tokens" +
            "; tool calling verified (streaming round trip)")
