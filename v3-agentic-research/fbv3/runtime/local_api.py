"""HTTP transport for a model running on this computer."""

from __future__ import annotations

import ipaddress
import json
import urllib.error
import urllib.parse
import urllib.request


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
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


def open_request(base_url: str, route: str, payload: dict | None = None, *, timeout: float = 60):
    url = validate_url(base_url) + "/" + route.lstrip("/")
    request = urllib.request.Request(url, data=json.dumps(payload).encode() if payload is not None else None,
                                     headers={"Content-Type": "application/json", "Accept": "application/json"})
    # A configured system proxy must never receive local source or evidence.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    try:
        return opener.open(request, timeout=max(0.1, timeout))
    except urllib.error.HTTPError as exc:
        detail = exc.read(16000).decode(errors="replace")
        raise LocalAPIError(exc.code, f"local model HTTP {exc.code}: {detail}") from exc


def request_json(base_url: str, route: str, payload: dict | None = None, *, timeout: float = 60) -> dict:
    with open_request(base_url, route, payload, timeout=timeout) as response:
        value = json.load(response)
    if not isinstance(value, dict):
        raise RuntimeError("local model returned a non-object response")
    return value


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


def check_local(cfg=None, *, timeout: float = 60, tool_probe: bool = True) -> str:
    if cfg is None:
        from fbv3.config import LocalModelConfig
        cfg = LocalModelConfig()
    validate_sampling(cfg.sampling)
    model = resolve_model(cfg.base_url, cfg.model, timeout=timeout)
    info = server_info(cfg.base_url, timeout=min(15, timeout))
    if info.get("context_tokens", cfg.context_tokens) < cfg.context_tokens:
        raise RuntimeError(f"local server provides {info['context_tokens']} context tokens, but agents.local.context_tokens is {cfg.context_tokens}; increase the server --ctx-size or lower the task's context and output limits")
    if tool_probe:
        data = request_json(cfg.base_url, "chat/completions", {
            **cfg.sampling,
            "model": model, "messages": [{"role": "user", "content": "Call fbv3_ready with value ready."}],
            "tools": [{"type": "function", "function": {"name": "fbv3_ready", "description": "Check tool support",
                "parameters": {"type": "object", "properties": {"value": {"type": "string"}}, "required": ["value"]}}}],
            "tool_choice": {"type": "function", "function": {"name": "fbv3_ready"}},
            "max_tokens": 256, "stream": False,
            "chat_template_kwargs": {"reasoning_effort": "off", "enable_thinking": False},
        }, timeout=timeout)
        calls = ((data.get("choices") or [{}])[0].get("message") or {}).get("tool_calls") or []
        if not any((c.get("function") or {}).get("name") == "fbv3_ready" and
                   json.loads(c["function"].get("arguments") or "{}").get("value") == "ready" for c in calls):
            raise RuntimeError("local model did not return a valid tool call; check its chat template and tool support")
    return (f"{model} at {validate_url(cfg.base_url)}; local inference" +
            (f"; {info['context_tokens']} context tokens" if info.get("context_tokens") else "") +
            ("; tool calling verified" if tool_probe else ""))
