"""Request dialects for locally served Chat Completions models."""

from __future__ import annotations

import math
import re

FAMILIES = ("auto", "generic", "qwen", "kimi", "minimax")
REASONING_FORMATS = ("auto", "none", "qwen", "kimi", "kimi-k3", "minimax-m3", "minimax", "openai")
EFFORTS = ("", "off", "low", "medium", "high", "xhigh", "max")


def validate_options(cfg: dict) -> None:
    from fbv3.common.config import ConfigError
    for key, allowed in (("family", FAMILIES), ("reasoning_format", REASONING_FORMATS),
                         ("reasoning_effort", EFFORTS)):
        if cfg.get(key, "low" if key == "reasoning_effort" else "auto") not in allowed:
            raise ConfigError(f"local_model.{key} must be one of {', '.join(allowed)}")
    kwargs = cfg.get("chat_template_kwargs", {})
    if not isinstance(kwargs, dict) or any(not isinstance(k, str) or
            not (v is None or type(v) in (str, bool, int) or type(v) is float and math.isfinite(v))
            for k, v in kwargs.items()):
        raise ConfigError("local_model.chat_template_kwargs must be an object of scalar JSON values")


def model_options(model: str, cfg: dict) -> tuple[dict, dict]:
    """Return the resolved identity and request fields; never alter tool policy."""
    from fbv3.common.config import ConfigError
    validate_options(cfg)
    name = model.lower().replace("_", "-")
    family = cfg.get("family", "auto")
    if family == "auto":
        family = next((f for f in FAMILIES[2:] if re.search(r"(?:^|[/.-])" + f, name)), "generic")
    dialect = cfg.get("reasoning_format", "auto")
    if dialect == "auto":
        dialect = {"generic": "none", "qwen": "qwen", "kimi": "kimi", "minimax": "none"}[family]
        if family == "kimi" and re.search(r"kimi-k[3-9](?:\D|$)", name):
            dialect = "kimi-k3"
        if family == "minimax" and re.search(r"minimax-m(?:3\.[1-9]|[4-9])", name):
            dialect = "minimax"
        elif family == "minimax" and re.search(r"minimax-m3(?:$|[-/:]|\.0(?:\D|$))", name):
            dialect = "minimax-m3"
    effort = cfg.get("reasoning_effort", "low")
    fields, template = {}, {}
    if effort:
        if dialect == "qwen":
            mapped = {"medium": "high", "max": "xhigh"}.get(effort, effort)
            template = {"reasoning_effort": mapped, "preserve_thinking": True,
                        "enable_thinking": effort != "off"}
        elif dialect == "kimi":
            template = {"thinking": effort != "off", "preserve_thinking": effort != "off"}
        elif dialect == "minimax-m3":
            template = {"thinking_mode": "disabled" if effort == "off" else "enabled"}
        elif dialect in ("kimi-k3", "minimax"):
            if effort == "off":
                raise ConfigError(f"{model} requires thinking; choose a supported reasoning effort")
            mapped = {"medium": "high", "xhigh": "max"}.get(effort, effort) if dialect == "kimi-k3" else effort
            fields["reasoning_effort"] = mapped
            template = {"thinking_effort" if dialect == "kimi-k3" else "reasoning_effort": mapped}
        elif dialect == "openai":
            fields["reasoning_effort"] = "none" if effort == "off" else effort
    template.update(cfg.get("chat_template_kwargs", {}))
    if template:
        fields["chat_template_kwargs"] = template
    return {"family": family, "reasoning_format": dialect, "request_options": fields}, fields
