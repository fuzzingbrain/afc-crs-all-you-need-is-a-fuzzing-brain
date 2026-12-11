"""Aggregate measured local inference costs without averaging token rates."""

import json
import math

FIELDS = frozenset({"completed_requests", "request_seconds", "first_token_requests", "first_token_seconds",
    "measured_output_tokens", "output_seconds", "server_generation_tokens", "server_generation_seconds",
    "server_prompt_tokens", "server_prompt_seconds", "context_overflow_retries"})


def summarize(sessions):
    grouped = {}
    for session in sessions:
        if session.get("backend") != "local":
            continue
        usage = session.get("usage") or {}
        if isinstance(usage, str):
            try:
                usage = json.loads(usage)
            except ValueError:
                continue
        if not isinstance(usage, dict) or not usage.get("local_completed_requests"):
            continue
        key = (str(usage.get("model") or "unknown"), str(usage.get("base_url") or ""))
        total = grouped.setdefault(key, {})
        for name, value in usage.items():
            field = name.removeprefix("local_")
            if (name.startswith("local_") and field in FIELDS and type(value) in (int, float)
                    and 0 <= value <= 2**63 - 1 and math.isfinite(value)):
                total[field] = total.get(field, 0) + value
    values = []
    for (model, base_url), total in sorted(grouped.items()):
        value = {"model": model, "base_url": base_url, **total}
        for field, numerator, denominator in (
            ("end_to_end_tokens_per_second", "measured_output_tokens", "output_seconds"),
            ("server_generation_tokens_per_second", "server_generation_tokens", "server_generation_seconds"),
            ("server_prompt_tokens_per_second", "server_prompt_tokens", "server_prompt_seconds"),
            ("mean_first_token_seconds", "first_token_seconds", "first_token_requests"),
        ):
            if total.get(denominator, 0) > 0 and numerator in total:
                value[field] = total[numerator] / total[denominator]
        values.append({key: round(item, 3) if type(item) is float else item for key, item in value.items()})
    return values


def describe(value):
    text = f"{value['model']}: {value.get('completed_requests', 0)} completed requests"
    for key, label in (("server_generation_tokens_per_second", "server generation"),
                       ("end_to_end_tokens_per_second", "end to end")):
        if key in value:
            text += f"; {value[key]:.1f} tokens/s {label}"
    if "mean_first_token_seconds" in value:
        text += f"; {value['mean_first_token_seconds']:.2f}s mean first token"
    return text
