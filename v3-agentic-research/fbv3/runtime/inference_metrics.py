"""Aggregate measured local inference costs without averaging token rates."""

import json
import math

CONTEXT_ACTION_FIELDS = {
    "reduce_output_budget":"output_budget_reductions",
    "drop_oldest_exchange":"history_exchanges_dropped",
    "retry_server_context_overflow":"history_exchanges_dropped",
    "retry_truncated_output":"truncated_response_retries",
    "repair_truncated_response":"truncated_response_repairs",
    "repair_missing_submission":"missing_submission_repairs",
    "reserve_submission_turns":"submission_finalizations",
}
FIELDS = frozenset({"completed_requests", "request_seconds", "first_token_requests", "first_token_seconds",
    "measured_output_tokens", "output_seconds", "server_generation_tokens", "server_generation_seconds",
    "server_prompt_tokens", "server_prompt_seconds", "context_overflow_retries",
    "truncated_responses", "tool_results_shortened", "tool_result_original_chars", "tool_result_context_chars",
    *CONTEXT_ACTION_FIELDS.values()})


def observe(usage: dict, event: dict) -> None:
    """Count emitted context actions; request usage remains the source of token costs."""
    if event.get("type") == "local.response" and event.get("finish_reason") == "length":
        usage["local_truncated_responses"] = usage.get("local_truncated_responses", 0) + 1
    elif event.get("type") == "local.context":
        action = event.get("action")
        if isinstance(action, str) and (field := CONTEXT_ACTION_FIELDS.get(action)):
            key = "local_" + field
            usage[key] = usage.get(key, 0) + 1
        if action == "retry_server_context_overflow":
            usage["local_context_overflow_retries"] = usage.get("local_context_overflow_retries", 0) + 1
    elif event.get("type") == "local.tool_result":
        usage["local_tool_results_shortened"] = usage.get("local_tool_results_shortened", 0) + 1
        for original, field in (("original_chars", "tool_result_original_chars"),
                                ("context_chars", "tool_result_context_chars")):
            value = event.get(original)
            if type(value) is int and 0 <= value <= 2**63 - 1:
                key = "local_" + field
                usage[key] = usage.get(key, 0) + value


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
        if not isinstance(usage, dict):
            continue
        measured = {name.removeprefix("local_"):value for name, value in usage.items()
                    if (name.startswith("local_") and name.removeprefix("local_") in FIELDS
                        and type(value) in (int, float) and 0 <= value <= 2**63 - 1
                        and math.isfinite(value))}
        if not measured:
            continue
        key = (str(usage.get("model") or "unknown"), str(usage.get("base_url") or ""))
        total = grouped.setdefault(key, {"completed_requests":0})
        for field, value in measured.items():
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
    for key, label in (("history_exchanges_dropped", "history exchanges dropped"),
            ("output_budget_reductions", "output-budget reductions"),
            ("context_overflow_retries", "server context retries"),
            ("truncated_responses", "output-limit responses"),
            ("truncated_response_retries", "truncated reply retry attempts"),
            ("truncated_response_repairs", "truncated reply repair attempts"),
            ("missing_submission_repairs", "missing submission repair attempts"),
            ("submission_finalizations", "submission finalizations"),
            ("tool_results_shortened", "tool results shortened")):
        if value.get(key):
            text += f"; {value[key]} {label}"
    return text
