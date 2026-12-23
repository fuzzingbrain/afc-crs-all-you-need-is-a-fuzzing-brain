"""FBv3's own agent program: one session on a model or a cloud API, supervised like every other session."""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import sys
import time
import urllib.error
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from fbv3.common import constants  # noqa: E402
from fbv3.agent.agents import DEFINED  # noqa: E402
from fbv3.agent.chat_api import ChatAPIError, request_json, resolve_model, server_info, stream_completion, validate_url  # noqa: E402
from fbv3.agent.session import security_refusal  # noqa: E402

TASK = "task"  # the ``name`` of every message that carries a session's task


def terminal_submission(role: str, language: str = "", condition_kind: str = ""):
    step = DEFINED.step(role, language, condition_kind)
    return (step.submit, step.saves) if step.submit else None


def terminal_submission_tools(role: str, language: str = "", condition_kind: str = "") -> set[str]:
    if role == "builder":  # it may ask for another base instead of submitting a recipe
        return {"submit_recipe", "submit_base"}
    expected = terminal_submission(role, language, condition_kind)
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
    from fbv3.common.files import atomic_create_text
    limit = min(12000, max(1024, (context - output) // 3))
    if len(content) <= limit:
        return content
    relative = Path(".fbv3-tool-results") / (uuid.uuid4().hex + ".json")
    saved = root / "work" / relative
    work = root / "work"
    work.mkdir(parents=True, exist_ok=True)
    saved.parent.mkdir(exist_ok=True)
    if work.is_symlink() or saved.parent.is_symlink() or not saved.resolve().is_relative_to(work.resolve()):
        raise RuntimeError("tool result directory leaves the session work directory")
    atomic_create_text(saved, content)
    try:
        original = json.loads(content)
    except ValueError:
        original = {"text": content}
    if not isinstance(original, dict):
        original = {"result": original}
    metadata = {"full_tool_result_path": relative.as_posix(),
                "full_tool_result_sha256": hashlib.sha256(content.encode()).hexdigest(),
                "tool_result_note": "Output shortened to save context. Use exec to read selected fields or lines from this file in your current work directory."}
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
    event("chat.tool_result", path=relative.as_posix(), original_chars=len(content), context_chars=len(result))
    return result


def complete(base: str, payload: dict, timeout: float, on_progress=None) -> tuple[dict, str, dict]:
    def progress(value):
        event("chat.progress", **value)
        if on_progress:
            on_progress(value)
    return stream_completion(base, payload, timeout,
                             on_delta=lambda data: event("chat.delta", data=data), on_progress=progress)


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


def load_history(path: Path) -> list[dict]:
    """A saved chat, with any tool call its last session never answered closed."""
    messages = json.loads(path.read_text())
    answered = {m.get("tool_call_id") for m in messages if m["role"] == "tool"}
    last = next((m for m in reversed(messages) if m["role"] == "assistant"), {})
    for call in last.get("tool_calls") or []:
        if call["id"] not in answered:
            messages.append({"role": "tool", "tool_call_id": call["id"], "name": call["function"]["name"],
                             "content": json.dumps({"ok": False, "error": "the session ended before this call ran"})})
    return messages


def without_oldest_exchange(messages: list[dict]) -> list[dict] | None:
    """Keep the system prompt, the first and the current task, and the latest exchange.

    A continued chat has one task per session; the current one is the last. A task is
    marked by ``name`` so that it is never confused with the worker's own reminders.
    """
    boundaries = [i for i in range(2, len(messages)) if messages[i]["role"] == "assistant"]
    if len(boundaries) < 2:
        return None
    current = max((i for i, m in enumerate(messages) if m.get("name") == TASK), default=0)
    kept = [messages[current]] if 2 <= current < boundaries[1] else []
    return messages[:2] + kept + messages[boundaries[1]:]


def compact(messages: list[dict], context: int, output: int) -> list[dict]:
    """Drop whole old tool exchanges while retaining the tasks and latest exchange."""
    limit = max(1024, (context - output) * 3)
    while len(json.dumps(messages, ensure_ascii=False)) > limit:
        reduced = without_oldest_exchange(messages)
        if reduced is None:
            break
        messages = reduced
    return messages


def fit_messages(base: str, payload: dict, context: int, output: int, timeout: float,
                 tokenizer_available: bool | None) -> tuple[list[dict], bool, int]:
    """Make room for a full reply: the oldest exchanges go before the reply is cut short."""
    messages = payload["messages"]
    deadline = time.monotonic() + timeout
    if tokenizer_available is not False:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("prompt sizing deadline reached")
            try:
                count = request_json(base, "chat/completions/input_tokens", {**payload, "messages": messages}, timeout=min(30, remaining))
                tokens = count.get("input_tokens")
                if type(tokens) is not int:
                    break
            except ChatAPIError as exc:
                if exc.status not in (404, 405, 501):
                    raise
                break
            if tokens + output + 64 <= context:
                return messages, True, output
            reduced = without_oldest_exchange(messages)
            if reduced is None:
                available = context - tokens - 64
                if available >= min(output, 1024):
                    event("chat.context", action="reduce_output_budget", input_tokens=tokens,
                          max_output_tokens=available, context_tokens=context)
                    return messages, True, available
                raise RuntimeError(f"prompt needs {tokens} tokens plus {output} output tokens; increase the context of the server")
            messages = reduced
            event("chat.context", action="drop_oldest_exchange", input_tokens=tokens, context_tokens=context)
    tool_tokens = (len(json.dumps(payload.get("tools", []), ensure_ascii=False)) + 2) // 3
    return compact(messages, max(1024, context-tool_tokens), output), False, output


class ServiceUnusable(RuntimeError):
    """The picked model cannot be reached or refuses this account; asking again does not help."""


def adapt(payload: dict, unsupported: set[str]) -> dict:
    """The request without the fields this model has refused before."""
    if "max_tokens" in unsupported and "max_tokens" in payload:
        payload["max_completion_tokens"] = payload.pop("max_tokens")
    if "reasoning_effort" in unsupported:
        payload["reasoning_effort"] = "none"
    return payload


def complete_with_context_recovery(base: str, payload: dict, deadline: float, on_progress=None, unsupported=None):
    """One answer. A busy service, an unsupported field or a full context is handled here:
    no tool call is replayed and the session keeps its work."""
    unsupported = set() if unsupported is None else unsupported
    rejected_seconds, failures = 0.0, 0
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("model session deadline reached")
        started = time.monotonic()
        wait = 0.0
        try:
            event("chat.request", input_chars=len(json.dumps([payload["messages"], payload.get("tools")], ensure_ascii=False)))
            message, finish, usage = complete(base, adapt(payload, unsupported), remaining, on_progress)
            if rejected_seconds:
                for key in ("chat_request_seconds", "chat_output_seconds", "chat_first_token_seconds"):
                    if key in usage:
                        usage[key] += rejected_seconds
            return message, finish, usage
        except ChatAPIError as exc:
            event("chat.refused", status=exc.status)
            if exc.unusable:
                raise ServiceUnusable(str(exc)) from exc
            if exc.parameter in ("max_tokens", "reasoning_effort") and exc.parameter not in unsupported:
                unsupported.add(exc.parameter)
                event("chat.context", action="leave_out_" + exc.parameter)
            elif exc.busy and failures < constants.MODEL_RETRIES:
                failures += 1
                wait = max(exc.retry_after, 2.0 ** failures)
            elif exc.context_overflow:
                reduced = without_oldest_exchange(payload["messages"])
                if reduced is None:
                    raise RuntimeError("the model service rejected the remaining task and latest tool exchange as too large; "
                                       "increase the context of the server") from exc
                payload["messages"] = reduced
                event("chat.context", action="retry_server_context_overflow", messages=len(reduced))
            else:
                raise
        except urllib.error.URLError as exc:
            if isinstance(exc.reason, TimeoutError):
                raise
            event("chat.refused", status=0)
            if failures >= constants.MODEL_RETRIES:
                raise ServiceUnusable(f"the model service at {base} does not answer: {exc.reason}") from exc
            failures += 1
            wait = 2.0 ** failures
        rejected_seconds += time.monotonic() - started
        if wait:
            if wait >= deadline - time.monotonic():
                raise TimeoutError("model session deadline reached while the service was busy")
            time.sleep(wait)
            rejected_seconds += wait


async def run(ctx_path: Path) -> int:
    from fastmcp import Client
    from fastmcp.client.transports import StdioTransport
    from fbv3.agent.auth import scrubbed_env

    ctx = json.loads(ctx_path.read_text())
    cfg = ctx["chat_model"]
    from fbv3.agent.chat_api import validate_sampling
    validate_sampling(cfg.get("sampling", {}))
    root = Path(ctx["session_dir"])
    deadline = min(ctx.get("session_deadline") or float("inf"), time.monotonic() + ctx["session_timeout_s"])
    validate_url(cfg["base_url"], cfg["service"])  # what the user picked, checked again before every session
    from fbv3.common.files import atomic_text
    if cfg["service"] == "api":
        model, request_options, info = cfg["model"], {}, {"family": "", "reasoning_format": ""}
    else:
        model = resolve_model(cfg["base_url"], ctx.get("model") or cfg.get("model", ""), timeout=min(60, max(1, deadline-time.monotonic())))
        from fbv3.agent.dialects import model_options
        info, request_options = model_options(model, cfg)
        info = {**info, "server": server_info(cfg["base_url"], timeout=min(15, max(1, deadline-time.monotonic())))}
    atomic_text(root / "model.json", json.dumps({"model": model, "base_url": cfg["base_url"], **info}) + "\n")
    event("chat.model", model=model, base_url=cfg["base_url"], family=info["family"], reasoning_format=info["reasoning_format"])
    transport = StdioTransport(sys.executable, [str(Path(__file__).resolve().parent / "tools/server.py"), "--ctx", str(ctx_path)],
                               env=scrubbed_env(), cwd=str(root / "work"))
    task = {"role": "user", "name": TASK, "content": (root / "prompt.md").read_text()}
    history = load_history(Path(ctx["history"])) if ctx.get("history") else []
    messages = [{"role": "system", "content": (root / "system.md").read_text()}, *history[1:], task]

    def save():
        atomic_text(root / "messages.json", json.dumps(messages, ensure_ascii=False) + "\n")
    tokenizer_available = False if cfg["service"] == "api" else None
    unsupported: set[str] = set()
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
            raise RuntimeError("MCP tool list does not match the role's allowed tools")
        reserve = (min(6, ctx["max_turns"] // 2) if ctx["role"] == "triager" else
                   min(4, ctx["max_turns"] // 4)) if submission_tools & allowed else 0
        for turn in range(ctx["max_turns"]):
            save()
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError("model session deadline reached")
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
                event("chat.context", action="reserve_submission_turns", tool=required[0], turns=remaining_turns)
            request_tools = [t for t in tools if not closing or t["function"]["name"] in allowed_closing_tools]
            event("item.started", item={"type": "reasoning", "text": f"Model generating turn {turn+1}"})
            payload = {**cfg.get("sampling", {}), **request_options, "model": model, "messages": messages, "tools": request_tools, "tool_choice": "auto",
                       "parallel_tool_calls": False, "max_tokens": cfg["max_output_tokens"]}
            messages, tokenizer_available, output_budget = await asyncio.to_thread(
                fit_messages, cfg["base_url"], payload, cfg["context_tokens"], cfg["max_output_tokens"], left, tokenizer_available)
            payload["messages"] = messages
            payload["max_tokens"] = output_budget
            activity = {"tool": "model_inference", "state": "running", "started_at": time.time()}
            activity_path = root / "activity" / "model-inference.json"
            atomic_text(activity_path, json.dumps(activity) + "\n")
            atomic_text(root / "activity.json", json.dumps(activity) + "\n")
            def progress(value):
                data = {**activity, **value, "updated_at": time.time()}
                atomic_text(activity_path, json.dumps(data) + "\n")
                atomic_text(root / "activity.json", json.dumps(data) + "\n")
            try:
                message, finish, usage = await asyncio.to_thread(complete_with_context_recovery,
                                                                 cfg["base_url"], payload, deadline, progress, unsupported)
                messages = payload["messages"]
                event("chat.response", message=message, finish_reason=finish, usage=usage)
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
                    raise RuntimeError("model repeatedly exceeded max_output_tokens")
                truncated_repairs += 1
                names = ", ".join(dict.fromkeys(call["function"]["name"] for call in calls))
                messages.append({"role": "user", "content":
                    "Your last response exceeded the output limit and was discarded. No tools from that response were executed. "
                    + (f"Regenerate the {names} call. " if names else "Regenerate the response. ")
                    + "Use concise evidence and source citations. When the tool accepts parts, send a smaller part. Send each JSON field once and omit unnecessary optional fields. "
                    "Keep every required check; do not replace missing evidence with a positive verdict."})
                event("chat.context", action="repair_truncated_response", attempt=truncated_repairs)
                event("turn.completed", usage=usage)
                continue
            truncated_repairs = 0
            messages.append(message)
            if not calls:
                event("item.completed", item={"type": "agent_message", "text": text})
                if required:
                    if missing_submission_repairs >= 2:
                        raise RuntimeError(f"model ended without an accepted {required[0]} submission")
                    missing_submission_repairs += 1
                    messages.append({"role": "user", "content":
                        f"The required submission has not been accepted. Continue the task using the available tools, "
                        f"then call {required[0]} to submit {required[1]}. Preserve every required evidence check; "
                        "state missing evidence or incomplete work honestly."})
                    event("chat.context", action="repair_missing_submission", tool=required[0],
                          attempt=missing_submission_repairs)
                    event("turn.completed", usage=usage)
                    continue
                save()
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
                    save()
                    event("chat.submission", tool=name, artifact=required[1])
                    event("turn.completed", usage=usage, final=True)
                    return 0
            event("turn.completed", usage=usage)
        save()
    return 0


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--ctx", type=Path, required=True)
    args = parser.parse_args()
    try:
        return asyncio.run(run(args.ctx))
    except ServiceUnusable as exc:
        event("chat.unusable", message=str(exc))
        return 1
    except Exception as exc:
        message = str(exc)
        if isinstance(exc, ChatAPIError) and exc.status == 429:
            message = "rate limit: " + message
        event("error", message=message)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
