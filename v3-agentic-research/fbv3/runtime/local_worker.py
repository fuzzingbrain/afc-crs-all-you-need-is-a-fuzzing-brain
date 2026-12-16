"""One local-model agent, supervised by the ordinary session watchdog."""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import sys
import time
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from fbv3.runtime.local_api import LocalAPIError, request_json, resolve_model, server_info, stream_completion  # noqa: E402
from fbv3.runtime.session import security_refusal  # noqa: E402

TERMINAL_SUBMISSIONS = {
    "batch_generator": ("submit_candidate", "candidate.json"),
    "batch_builder": ("submit_recipe", "recipe.json"),
    "program_analyst": ("submit_program_analysis", "program_analysis.json"),
    "integrator": ("submit_build", "build.json"),
    "researcher": ("submit_report", "report.md"),
    "harness": ("submit_harness", "harness.json"),
    "reviewer": ("submit_review", "review.json"),
    "finder": ("submit_assessment", "finder_assessment.json"),
    "verifier": ("submit_verdict", "verdict.json"),
    "poc": ("submit_poc", "poc_result.json"),
    "triager": ("submit_triage", "triage.json"),
    "crash_auditor": ("submit_path_audit", "path_audit.json"),
    "production_reviewer": ("submit_production_review", "production_review.json"),
    "security_reviewer": ("submit_security_impact", "security_impact.json"),
    "policy_analyst": ("submit_policy_candidates", "policy_candidates.json"),
}
JVM_SUBMISSIONS = {
    "integrator": ("submit_jvm_build", "jvm-build.json"),
    "reviewer": ("submit_jvm_review", "jvm-review.json"),
    "finder": ("submit_jvm_assessment", "finder_assessment.json"),
    "poc": ("submit_report", "report.md"),
    "seed": ("submit_report", "report.md"),
    "breaker": ("submit_report", "report.md"),
    "fp_seed": ("submit_report", "report.md"),
}


def terminal_submission(role: str, language: str = "", condition_kind: str = ""):
    if role == "breaker" and condition_kind in ("analyze", "mutate"):
        name = "submit_condition_analysis" if condition_kind == "analyze" else "submit_condition_mutator"
        return name, "condition-result.json"
    if language in ("java", "jvm") and role in JVM_SUBMISSIONS:
        return JVM_SUBMISSIONS[role]
    return TERMINAL_SUBMISSIONS.get(role)


def terminal_submission_tools(role: str, language: str = "", condition_kind: str = "") -> set[str]:
    expected = terminal_submission(role, language, condition_kind)
    if role == "integrator" and language in ("java", "jvm"):
        return {"submit_jvm_build", "submit_jvm_build_file"}
    return {expected[0]} if expected else set()


def finalization_tools(role: str, language: str = "", condition_kind: str = "") -> set[str]:
    tools = terminal_submission_tools(role, language, condition_kind)
    # A triager can reach the closing turns with a real reproducer that still
    # needs one file correction and an independent verification. Those tools
    # do not count as terminal submissions and retain the original turn limit.
    return tools | ({"exec", "verify_reproducer"} if role == "triager" else set())


def accepted_submission(role: str, name: str, content: str, root: Path, *, language: str = "",
                        condition_kind: str = "", condition_task_id: str = "") -> bool:
    expected = terminal_submission(role, language, condition_kind)
    if not expected or name not in terminal_submission_tools(role, language, condition_kind):
        return False
    try:
        response = json.loads(content)
        accepted = response.get("ok") is True
        artifact = root / "out" / expected[1]
        if expected[1] == "condition-result.json":
            receipt = json.loads(artifact.read_text())
            accepted = (accepted and bool(condition_task_id) and response.get("task_id") == condition_task_id
                and response.get("state") == "complete" and receipt.get("ok") is True
                and receipt.get("format") == "fbv3-condition-submission-v1"
                and receipt.get("submission") == name and receipt.get("task_id") == condition_task_id
                and receipt.get("state") == "complete")
    except (OSError, ValueError, AttributeError):
        return False
    return accepted and artifact.is_file()


def event(kind: str, **fields) -> None:
    print(json.dumps({"type": kind, **fields}, ensure_ascii=False), flush=True)


def bounded_tool_result(content: str, root: Path, context: int, output: int) -> str:
    """Retain large tool output on disk and give the model a readable excerpt."""
    from fbv3.files import atomic_create_text
    limit = min(12000, max(1024, (context - output) // 3))
    if len(content) <= limit:
        return content
    relative = Path(".fbv3-tool-results") / (uuid.uuid4().hex + ".json")
    saved = root / "work" / relative
    work = root / "work"
    work.mkdir(parents=True, exist_ok=True)
    saved.parent.mkdir(exist_ok=True)
    if work.is_symlink() or saved.parent.is_symlink() or not saved.resolve().is_relative_to(work.resolve()):
        raise RuntimeError("local tool result directory leaves the session work directory")
    atomic_create_text(saved, content)
    try:
        original = json.loads(content)
    except ValueError:
        original = {"text": content}
    if not isinstance(original, dict):
        original = {"result": original}
    metadata = {"full_tool_result_path": relative.as_posix(),
                "full_tool_result_sha256": hashlib.sha256(content.encode()).hexdigest(),
                "tool_result_note": "Output shortened for local context. Use exec to read selected fields or lines from this file in your current work directory."}
    def shorten(value, chars, items):
        if isinstance(value, str) and len(value) > chars:
            head = chars * 3 // 4
            return value[:head] + "\n[... omitted ...]\n" + value[-(chars-head):]
        if isinstance(value, dict):
            return {key: shorten(item, chars, items) for key, item in value.items()}
        if isinstance(value, list):
            selected = value if len(value) <= items else value[:items-1] + [{"omitted_items": len(value)-items+1}]
            return [shorten(item, chars, items) for item in selected]
        return value
    for chars, items in ((1600, 8), (600, 4), (160, 2)):
        result = json.dumps({**shorten(original, chars, items), **metadata}, ensure_ascii=False)
        if len(result) <= limit:
            break
    else:
        summary = {**{key: original[key] for key in ("ok", "exit_code", "timed_out", "session_seconds_remaining") if key in original},
                   "excerpt": content[:max(128, limit-len(json.dumps(metadata))-256)], **metadata}
        result = json.dumps(summary, ensure_ascii=False)
        while len(result) > limit and summary["excerpt"]:
            summary["excerpt"] = summary["excerpt"][:len(summary["excerpt"])//2]
            result = json.dumps(summary, ensure_ascii=False)
    event("local.tool_result", path=relative.as_posix(), original_chars=len(content), context_chars=len(result))
    return result


def complete(base: str, payload: dict, timeout: float, on_progress=None) -> tuple[dict, str, dict]:
    def progress(value):
        event("local.progress", **value)
        if on_progress:
            on_progress(value)
    return stream_completion(base, payload, timeout,
                             on_delta=lambda data: event("local.delta", data=data), on_progress=progress)


def parse_tool_arguments(value: str) -> dict:
    def unique(pairs):
        result = {}
        for key, item in pairs:
            if key in result:
                raise ValueError(f"tool arguments repeat JSON key {key!r}; send each field once")
            result[key] = item
        return result
    def invalid_constant(value):
        raise ValueError(f"invalid JSON number {value}")
    result = json.loads(value, object_pairs_hook=unique, parse_constant=invalid_constant)
    if not isinstance(result, dict):
        raise ValueError("tool arguments must be a JSON object")
    return result


def compact(messages: list[dict], context: int, output: int) -> list[dict]:
    """Drop whole old tool exchanges while retaining the task and latest exchange."""
    limit = max(1024, (context - output) * 3)
    while len(json.dumps(messages, ensure_ascii=False)) > limit:
        boundaries = [i for i in range(2, len(messages)) if messages[i]["role"] == "assistant"]
        if len(boundaries) < 2:
            break
        messages = messages[:2] + messages[boundaries[1]:]
    return messages


def drop_oldest_exchange(messages: list[dict]) -> list[dict] | None:
    boundaries = [i for i in range(2, len(messages)) if messages[i]["role"] == "assistant"]
    return messages[:2] + messages[boundaries[1]:] if len(boundaries) >= 2 else None


def fit_messages(base: str, payload: dict, context: int, output: int, timeout: float,
                 tokenizer_available: bool | None, preserve_history: bool = True) -> tuple[list[dict], bool, int]:
    messages = payload["messages"]
    deadline = time.monotonic() + timeout
    if tokenizer_available is not False:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("local prompt sizing deadline reached")
            try:
                count = request_json(base, "chat/completions/input_tokens", {**payload, "messages": messages}, timeout=min(30, remaining))
                tokens = count.get("input_tokens")
                if type(tokens) is not int:
                    break
            except LocalAPIError as exc:
                if exc.status not in (404, 405, 501):
                    raise
                break
            if tokens + output + 64 <= context:
                return messages, True, output
            available = context - tokens - 64
            if preserve_history and available >= min(output, 2048):
                event("local.context", action="reduce_output_budget", input_tokens=tokens,
                      max_output_tokens=available, context_tokens=context)
                return messages, True, available
            reduced = drop_oldest_exchange(messages)
            if reduced is None:
                if available >= min(output, 1024):
                    event("local.context", action="reduce_output_budget", input_tokens=tokens,
                          max_output_tokens=available, context_tokens=context)
                    return messages, True, available
                raise RuntimeError(f"local prompt needs {tokens} tokens plus {output} output tokens; increase the server context and agents.local.context_tokens")
            messages = reduced
            event("local.context", action="drop_oldest_exchange", input_tokens=tokens, context_tokens=context)
    tool_tokens = (len(json.dumps(payload.get("tools", []), ensure_ascii=False)) + 2) // 3
    return compact(messages, max(1024, context-tool_tokens), output), False, output


def complete_with_context_recovery(base: str, payload: dict, deadline: float, on_progress=None):
    """Recover a server-confirmed overflow without replaying any tool call."""
    rejected_seconds, retries = 0.0, 0
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("local model session deadline reached")
        try:
            started = time.monotonic()
            message, finish, usage = complete(base, payload, remaining, on_progress)
            if retries:
                usage["local_context_overflow_retries"] = retries
                for key in ("local_request_seconds", "local_output_seconds", "local_first_token_seconds"):
                    if key in usage:
                        usage[key] += rejected_seconds
            return message, finish, usage
        except LocalAPIError as exc:
            if not exc.context_overflow:
                raise
            rejected_seconds += time.monotonic() - started
            retries += 1
            reduced = drop_oldest_exchange(payload["messages"])
            if reduced is None:
                raise RuntimeError("local server rejected the remaining task and latest tool exchange as too large; "
                    "increase the server context and agents.local.context_tokens, or reduce agents.local.max_output_tokens") from exc
            payload["messages"] = reduced
            event("local.context", action="retry_server_context_overflow", messages=len(reduced))


async def run(ctx_path: Path) -> int:
    from fastmcp import Client
    from fastmcp.client.transports import StdioTransport
    from fbv3.runtime.auth import scrubbed_env

    ctx = json.loads(ctx_path.read_text())
    cfg = ctx["local_model"]
    from fbv3.runtime.local_api import validate_sampling
    validate_sampling(cfg.get("sampling", {}))
    root = Path(ctx["session_dir"])
    deadline = min(ctx.get("session_deadline") or float("inf"), time.monotonic() + ctx["session_timeout_s"])
    model = resolve_model(cfg["base_url"], ctx.get("model") or cfg.get("model", ""), timeout=min(60, max(1, deadline-time.monotonic())))
    from fbv3.runtime.local_models import model_options
    identity, request_options = model_options(model, cfg)
    from fbv3.files import atomic_text
    atomic_text(root / "model.json", json.dumps({"model": model, "base_url": cfg["base_url"], **identity,
                "server": server_info(cfg["base_url"], timeout=min(15, max(1, deadline-time.monotonic())))}) + "\n")
    event("local.model", model=model, base_url=cfg["base_url"], **identity)
    transport = StdioTransport(sys.executable, [str(Path(__file__).resolve().parents[1] / "tools/server.py"), "--ctx", str(ctx_path)],
                               env=scrubbed_env(), cwd=str(root / "work"))
    messages = [{"role": "system", "content": (root / "system.md").read_text()},
                {"role": "user", "content": (root / "prompt.md").read_text()}]
    tokenizer_available = None
    truncated_repairs = 0
    missing_submission_repairs = 0
    condition_kind = ctx.get("condition_kind", "") if ctx.get("condition_task_id") else ""
    submission_role = ctx.get("submission_role", ctx["role"])
    required = terminal_submission(submission_role, ctx.get("language", ""), condition_kind)
    submission_tools = terminal_submission_tools(submission_role, ctx.get("language", ""), condition_kind)
    closing_tools = finalization_tools(submission_role, ctx.get("language", ""), condition_kind)
    finalization_started = False
    repeated_calls = {}
    async with Client(transport, timeout=max(1, deadline-time.monotonic())) as client:
        listed = await client.list_tools()
        allowed = set(ctx["tools"])
        tools = [{"type": "function", "function": {"name": t.name, "description": t.description or "",
                  "parameters": {**t.input_schema, "additionalProperties": False}}}
                 for t in listed if t.name in allowed]
        if {t["function"]["name"] for t in tools} != allowed:
            raise RuntimeError("local MCP tool list does not match the role's allowed tools")
        reserve = (min(6, ctx["max_turns"] // 2) if ctx["role"] == "triager" else
                   min(4, ctx["max_turns"] // 4)) if submission_tools & allowed else 0
        for turn in range(ctx["max_turns"]):
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError("local model session deadline reached")
            remaining_turns = ctx["max_turns"] - turn
            closing = bool(reserve and remaining_turns <= reserve)
            allowed_closing_tools = closing_tools if remaining_turns > 2 else submission_tools
            if reserve and remaining_turns == min(12, ctx["max_turns"] // 2):
                messages.append({"role": "user", "content":
                    f"{remaining_turns} agent turns remain. Reuse the source evidence already gathered; "
                    f"perform only checks needed to submit a valid {required[0]} result. "
                    "Keep unresolved questions explicit and do not invent evidence."})
            if closing and not finalization_started:
                finalization_started = True
                messages.append({"role": "user", "content":
                    f"The final {remaining_turns} turns are reserved for {required[0]} and corrections to its validation errors. "
                    + ("Use exec and verify_reproducer only to finish or repair the production reproducer if needed; "
                       "the final two turns allow only submit_triage. "
                       if ctx["role"] == "triager" else "") +
                    "Submit the source-backed result now. Every evidence requirement still applies; "
                    "missing evidence must remain explicit and cannot justify a positive verdict."})
                event("local.context", action="reserve_submission_turns", tool=required[0], turns=remaining_turns)
            request_tools = [t for t in tools if not closing or t["function"]["name"] in allowed_closing_tools]
            event("item.started", item={"type": "reasoning", "text": f"Local model generating turn {turn+1}"})
            payload = {**cfg.get("sampling", {}), **request_options, "model": model, "messages": messages, "tools": request_tools, "tool_choice": "auto",
                       "parallel_tool_calls": False, "max_tokens": cfg["max_output_tokens"]}
            messages, tokenizer_available, output_budget = await asyncio.to_thread(
                fit_messages, cfg["base_url"], payload, cfg["context_tokens"], cfg["max_output_tokens"], left, tokenizer_available)
            payload["messages"] = messages
            payload["max_tokens"] = output_budget
            activity = {"tool": "local_inference", "state": "running", "started_at": time.time()}
            activity_path = root / "activity" / "local-inference.json"
            atomic_text(activity_path, json.dumps(activity) + "\n")
            atomic_text(root / "activity.json", json.dumps(activity) + "\n")
            def progress(value):
                data = {**activity, **value, "updated_at": time.time()}
                atomic_text(activity_path, json.dumps(data) + "\n")
                atomic_text(root / "activity.json", json.dumps(data) + "\n")
            try:
                usage = {}
                for attempt in range(2):
                    message, finish, used = await asyncio.to_thread(complete_with_context_recovery,
                                                                  cfg["base_url"], payload, deadline, progress)
                    messages = payload["messages"]
                    event("local.response", message=message, finish_reason=finish, usage=used)
                    for key, value in used.items():
                        usage[key] = usage.get(key, 0) + value if isinstance(value, (int, float)) else value
                    refused = finish == "content_filter" or message.get("refusal") or security_refusal(message.get("content") or "")
                    if finish != "length" or refused or attempt or output_budget >= cfg["max_output_tokens"]:
                        break
                    retry_messages, tokenizer_available, retry_output = await asyncio.to_thread(
                        fit_messages, cfg["base_url"], payload, cfg["context_tokens"], cfg["max_output_tokens"],
                        max(0.1, deadline-time.monotonic()), tokenizer_available, False)
                    if retry_output <= output_budget:
                        break
                    messages, output_budget = retry_messages, retry_output
                    payload.update(messages=messages, max_tokens=output_budget)
                    event("local.context", action="retry_truncated_output", max_output_tokens=output_budget)
                    progress({"output_chunks": 0, "pending_tool": ""})
            finally:
                activity_path.unlink(missing_ok=True)
                atomic_text(root / "activity.json", json.dumps({**activity, "state": "completed"}) + "\n")
            text = message.get("content") or ""
            if finish == "content_filter" or message.get("refusal") or security_refusal(text):
                event("item.completed", item={"type": "refusal", "text": message.get("refusal") or text or "Provider returned a refusal."})
                return 1
            calls = message.get("tool_calls") or []
            if finish == "length":
                if truncated_repairs >= 2:
                    raise RuntimeError("local model repeatedly exceeded max_output_tokens; increase agents.local.max_output_tokens")
                truncated_repairs += 1
                names = ", ".join(dict.fromkeys(call["function"]["name"] for call in calls))
                file_hint = ("Write the complete submit_jvm_build arguments as a JSON file under /ws/coverage "
                    "in smaller exec calls, then call submit_jvm_build_file with its recipe_file path. "
                    "You can also put Java/shell sources in files and use harness_code_file/build_sh_file. "
                    if ctx.get("language") in ("java", "jvm") and "submit_jvm_build" in names and not closing else "")
                messages.append({"role": "user", "content":
                    "Your last response exceeded the output limit and was discarded. No tools from that response were executed. "
                    + (f"Regenerate the {names} call. " if names else "Regenerate the response. ")
                    + file_hint
                    + "Use concise evidence and source citations. Send each JSON field once and omit unnecessary optional fields. "
                    "Keep every required check; do not replace missing evidence with a positive verdict."})
                event("local.context", action="repair_truncated_response", attempt=truncated_repairs)
                event("turn.completed", usage=usage)
                continue
            messages.append(message)
            if not calls:
                event("item.completed", item={"type": "agent_message", "text": text})
                if required:
                    if missing_submission_repairs >= 2:
                        raise RuntimeError(f"local model ended without an accepted {required[0]} submission")
                    missing_submission_repairs += 1
                    messages.append({"role": "user", "content":
                        f"The required submission has not been accepted. Continue the task using the available tools, "
                        f"then call {required[0]} to submit {required[1]}. Preserve every required evidence check; "
                        "state missing evidence or incomplete work honestly."})
                    event("local.context", action="repair_missing_submission", tool=required[0],
                          attempt=missing_submission_repairs)
                    event("turn.completed", usage=usage)
                    continue
                event("turn.completed", usage=usage, final=True)
                return 0
            for call in calls:
                name = call["function"]["name"]
                identity = None
                event("item.started", item={"type": "mcp_tool_call", "server": "fb", "tool": name})
                try:
                    if name not in allowed:
                        raise ValueError(f"tool {name!r} is not available to this role")
                    if closing and name not in allowed_closing_tools:
                        raise ValueError(f"the remaining turns are reserved for {required[0]}; no additional execution was performed")
                    args = parse_tool_arguments(call["function"]["arguments"])
                    identity = (name, hashlib.sha256(json.dumps(args, sort_keys=True, ensure_ascii=False).encode()).hexdigest())
                    repeated_calls[identity] = repeated_calls.get(identity, 0) + 1
                    result = await client.call_tool(name, args, timeout=max(0.1, deadline-time.monotonic()), raise_on_error=False)
                    content = json.dumps(result.structured_content, ensure_ascii=False) if result.structured_content is not None else "\n".join(getattr(c, "text", "") for c in result.content)
                except (ValueError, KeyError) as exc:
                    content = json.dumps({"ok": False, "error": str(exc)})
                submitted = accepted_submission(submission_role, name, content, root, language=ctx.get("language", ""),
                    condition_kind=condition_kind, condition_task_id=ctx.get("condition_task_id", ""))
                if not submitted:
                    content = bounded_tool_result(content, root, cfg["context_tokens"], cfg["max_output_tokens"])
                    if required:
                        try:
                            value = json.loads(content)
                            if isinstance(value, dict):
                                value["session_turns_remaining"] = remaining_turns - 1
                                value["required_submission"] = required[0]
                                if identity and repeated_calls.get(identity, 0) > 1:
                                    value["identical_call_count"] = repeated_calls[identity]
                                content = json.dumps(value, ensure_ascii=False)
                        except ValueError:
                            pass
                messages.append({"role": "tool", "tool_call_id": call["id"], "name": name, "content": content})
                event("item.completed", item={"type": "mcp_tool_call", "server": "fb", "tool": name})
                if submitted:
                    event("local.submission", tool=name, artifact=required[1])
                    event("turn.completed", usage=usage, final=True)
                    return 0
            event("turn.completed", usage=usage)
    return 0


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--ctx", type=Path, required=True)
    args = parser.parse_args()
    try:
        return asyncio.run(run(args.ctx))
    except Exception as exc:
        message = str(exc)
        if isinstance(exc, LocalAPIError) and exc.status == 429:
            message = "rate limit: " + message
        event("error", message=message)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
