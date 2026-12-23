"""HTTP transport for a model running on this computer."""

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

from fbv3.runtime.auth import LOCAL_API_KEY_ENV

log = logging.getLogger(__name__)


def validate_url(value: str) -> str:
    from fbv3.config import ConfigError
    try:
        parsed = urllib.parse.urlsplit(value)
        host = parsed.hostname or ""
        parsed.port
    except ValueError as exc:
        raise ConfigError("invalid local model URL or port") from exc
    try:
        local = ipaddress.ip_address(host).is_loopback
    except ValueError:
        local = host.lower() in ("localhost", "host.docker.internal")
    if (parsed.scheme not in ("http", "https") or not local or parsed.username or
            parsed.password or parsed.query or parsed.fragment):
        raise ConfigError("local model URL must address localhost, a loopback IP, or host.docker.internal")
    return value.rstrip("/")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise RuntimeError("local model endpoint redirected; configure its direct local URL")


class LocalAPIError(RuntimeError):
    def __init__(self, status: int, message: str, details: dict | None = None):
        super().__init__(message)
        self.status = status
        self.details = details or {}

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
    key = os.environ.get(LOCAL_API_KEY_ENV, "")
    if any(ord(char) < 33 or ord(char) > 126 for char in key):
        from fbv3.config import ConfigError
        raise ConfigError(f"{LOCAL_API_KEY_ENV} must contain only visible ASCII characters")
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
    url = validate_url(base_url) + "/" + route.lstrip("/")
    key = _api_key()
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if key:
        headers["Authorization"] = "Bearer " + key
    request = urllib.request.Request(url, data=json.dumps(payload).encode() if payload is not None else None,
                                     headers=headers)
    # A configured system proxy must never receive local source or evidence.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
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
        raise LocalAPIError(exc.code, f"local model HTTP {exc.code}: {detail}", value if isinstance(value, dict) else {}) from None


def request_json(base_url: str, route: str, payload: dict | None = None, *, timeout: float = 60) -> dict:
    with open_request(base_url, route, payload, timeout=timeout) as response:
        value = _redact(json.load(response), _api_key())
    if not isinstance(value, dict):
        raise RuntimeError("local model returned a non-object response")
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
                overflow = LocalAPIError(400, "local model stream error: " + str(data["error"]), {"error":data["error"]})
                if overflow.context_overflow:
                    raise overflow
                raise RuntimeError(str(data["error"]))
            usage.update(data.get("usage") or {})
            if isinstance(data.get("timings"), dict):
                timings.update(data["timings"])
            previous_pending = pending
            for choice in data.get("choices") or []:
                if choice.get("index", 0) != 0:
                    raise RuntimeError("local model returned multiple completion choices")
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
                        raise RuntimeError("local model returned an invalid tool call index")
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
            raise RuntimeError("local model returned an incomplete tool call")
        if len({c["id"] for c in message["tool_calls"]}) != len(calls):
            raise RuntimeError("local model returned duplicate tool call IDs")
    if not finish:
        raise RuntimeError("local model stream ended before a finish reason")
    elapsed = max(0.0, time.monotonic() - started)
    usage.update(local_completed_requests=1, local_request_seconds=elapsed)
    if first_token is not None:
        usage.update(local_first_token_requests=1, local_first_token_seconds=first_token)
    if type(usage.get("completion_tokens")) is int and usage["completion_tokens"] >= 0:
        usage.update(local_measured_output_tokens=usage["completion_tokens"], local_output_seconds=elapsed)
    for prefix, tokens_key, time_key in (("generation", "predicted_n", "predicted_ms"),
                                         ("prompt", "prompt_n", "prompt_ms")):
        tokens, milliseconds = timings.get(tokens_key), timings.get(time_key)
        if (type(tokens) is int and 0 <= tokens <= 2**63 - 1 and type(milliseconds) in (int, float)
                and 0 < milliseconds <= 2**63 - 1 and math.isfinite(milliseconds)):
            usage["local_server_" + prefix + "_tokens"] = tokens
            usage["local_server_" + prefix + "_seconds"] = milliseconds / 1000
    return message, finish, usage


def resolve_model(base_url: str, requested: str = "", *, timeout: float = 60) -> str:
    models = request_json(base_url, "models", timeout=timeout)
    names = [item["id"] for item in models.get("data", []) if isinstance(item, dict) and isinstance(item.get("id"), str)]
    if requested:
        if requested not in names:
            raise RuntimeError(f"local model {requested!r} is not loaded; available: {', '.join(names) or 'none'}")
        return requested
    if len(names) != 1:
        raise RuntimeError("set agents.local.model or FBV3_LOCAL_MODEL; available: " + (", ".join(names) or "none"))
    return names[0]


def server_info(base_url: str, *, timeout: float = 15) -> dict:
    """Optional llama.cpp metadata; other compatible servers may omit it."""
    try:
        value = request_json(base_url.rstrip("/").removesuffix("/v1"), "props", timeout=timeout)
    except (LocalAPIError, urllib.error.URLError, TimeoutError, ValueError):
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
    from fbv3.config import ConfigError
    if not isinstance(value, dict) or set(value) - set(SAMPLING_KEYS):
        raise ConfigError("agents.local.sampling contains an unsupported generation setting")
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
            raise ConfigError(f"invalid agents.local.sampling.{key}")


def check_local(cfg=None, *, timeout: float = 60) -> str:
    if cfg is None:
        from fbv3.config import LocalModelConfig
        cfg = LocalModelConfig()
    from dataclasses import asdict
    from fbv3.runtime.local_models import model_options
    validate_sampling(cfg.sampling)
    deadline = time.monotonic() + timeout
    def remaining():
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("local model preflight deadline reached")
        return left
    model = resolve_model(cfg.base_url, cfg.model, timeout=remaining())
    identity, options = model_options(model, asdict(cfg))
    info = server_info(cfg.base_url, timeout=min(15, remaining()))
    context = context_limit(cfg, info)
    if context <= cfg.max_output_tokens:
        raise RuntimeError(f"local server provides {context} context tokens, but one answer may take {cfg.max_output_tokens}; increase the server --ctx-size or lower agents.local.max_output_tokens")
    if info.get("context_tokens", context) < context:
        raise RuntimeError(f"local server provides {info['context_tokens']} context tokens, but agents.local.context_tokens is {cfg.context_tokens}; increase the server --ctx-size or lower the task's context and output limits")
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
