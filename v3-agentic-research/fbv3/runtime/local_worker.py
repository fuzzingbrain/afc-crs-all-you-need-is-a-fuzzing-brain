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

from fbv3.runtime.local_api import LocalAPIError, open_request, request_json, resolve_model, server_info  # noqa: E402
from fbv3.runtime.session import security_refusal  # noqa: E402

TERMINAL_SUBMISSIONS = {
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


def accepted_submission(role: str, name: str, content: str, root: Path) -> bool:
    expected = TERMINAL_SUBMISSIONS.get(role)
    if not expected or expected[0] != name:
        return False
    try:
        accepted = json.loads(content).get("ok") is True
    except (ValueError, AttributeError):
        return False
    return accepted and (root / "out" / expected[1]).is_file()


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
    """Accumulate SSE deltas without losing fragmented tool arguments."""
    message = {"role": "assistant", "content": ""}
    calls: dict[int, dict] = {}
    finish, usage, last_progress, chunks, pending = "", {}, time.monotonic(), 0, ""
    with open_request(base, "chat/completions", {**payload, "stream": True, "stream_options": {"include_usage": True}}, timeout=timeout) as response:
        for raw in response:
            if not raw.startswith(b"data:"):
                continue
            line = raw[5:].strip()
            if line == b"[DONE]":
                break
            if not line:
                continue
            data = json.loads(line)
            event("local.delta", data=data)
            if data.get("error"):
                raise RuntimeError(str(data["error"]))
            usage.update(data.get("usage") or {})
            previous_pending = pending
            for choice in data.get("choices") or []:
                delta = choice.get("delta") or {}
                if delta:
                    chunks += 1
                finish = choice.get("finish_reason") or finish
                for key in ("content", "reasoning_content", "refusal"):
                    if isinstance(delta.get(key), str):
                        message[key] = message.get(key, "") + delta[key]
                for item in delta.get("tool_calls") or []:
                    call = calls.setdefault(item.get("index", 0), {"id": "", "type": "function", "function": {"name": "", "arguments": ""}})
                    if item.get("id"):
                        call["id"] = item["id"]
                    for key in ("name", "arguments"):
                        call["function"][key] += (item.get("function") or {}).get(key) or ""
                    pending = call["function"]["name"] or pending
            if pending != previous_pending or time.monotonic() - last_progress >= 10:
                progress = {"output_chunks": chunks, "pending_tool": pending}
                event("local.progress", **progress)
                if on_progress:
                    on_progress(progress)
                last_progress = time.monotonic()
    if calls:
        message["tool_calls"] = [calls[i] for i in sorted(calls)]
        if any(not c["id"] or not c["function"]["name"] for c in message["tool_calls"]):
            raise RuntimeError("local model returned an incomplete tool call")
    if not finish:
        raise RuntimeError("local model stream ended before a finish reason")
    return message, finish, usage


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
    if tokenizer_available is not False:
        while True:
            try:
                count = request_json(base, "chat/completions/input_tokens", {**payload, "messages": messages}, timeout=min(30, timeout))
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
    from fbv3.files import atomic_text
    atomic_text(root / "model.json", json.dumps({"model": model, "base_url": cfg["base_url"],
                "server": server_info(cfg["base_url"], timeout=min(15, max(1, deadline-time.monotonic())))}) + "\n")
    event("local.model", model=model, base_url=cfg["base_url"])
    transport = StdioTransport(sys.executable, [str(Path(__file__).resolve().parents[1] / "tools/server.py"), "--ctx", str(ctx_path)],
                               env=scrubbed_env(), cwd=str(root / "work"))
    messages = [{"role": "system", "content": (root / "system.md").read_text()},
                {"role": "user", "content": (root / "prompt.md").read_text()}]
    tokenizer_available = None
    truncated_repairs = 0
    missing_submission_repairs = 0
    async with Client(transport, timeout=max(1, deadline-time.monotonic())) as client:
        listed = await client.list_tools()
        allowed = set(ctx["tools"])
        tools = [{"type": "function", "function": {"name": t.name, "description": t.description or "",
                  "parameters": {**t.input_schema, "additionalProperties": False}}}
                 for t in listed if t.name in allowed]
        if {t["function"]["name"] for t in tools} != allowed:
            raise RuntimeError("local MCP tool list does not match the role's allowed tools")
        for turn in range(ctx["max_turns"]):
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError("local model session deadline reached")
            event("item.started", item={"type": "reasoning", "text": f"Local model generating turn {turn+1}"})
            payload = {**cfg.get("sampling", {}), "model": model, "messages": messages, "tools": tools, "tool_choice": "auto",
                       "parallel_tool_calls": False, "max_tokens": cfg["max_output_tokens"]}
            if cfg.get("reasoning_effort"):
                payload["chat_template_kwargs"] = {"reasoning_effort": cfg["reasoning_effort"], "preserve_thinking": True,
                                                   "enable_thinking": cfg["reasoning_effort"] != "off"}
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
                    message, finish, used = await asyncio.to_thread(complete, cfg["base_url"], payload,
                                                                  max(0.1, deadline-time.monotonic()), progress)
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
                messages.append({"role": "user", "content":
                    "Your last response exceeded the output limit and was discarded. No tools from that response were executed. "
                    + (f"Regenerate the {names} call. " if names else "Regenerate the response. ")
                    + "Use concise evidence and source citations. Send each JSON field once and omit unnecessary optional fields. "
                    "Keep every required check; do not replace missing evidence with a positive verdict."})
                event("local.context", action="repair_truncated_response", attempt=truncated_repairs)
                event("turn.completed", usage=usage)
                continue
            messages.append(message)
            if not calls:
                event("item.completed", item={"type": "agent_message", "text": text})
                required = TERMINAL_SUBMISSIONS.get(ctx["role"])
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
                event("item.started", item={"type": "mcp_tool_call", "server": "fb", "tool": name})
                try:
                    if name not in allowed:
                        raise ValueError(f"tool {name!r} is not available to this role")
                    args = parse_tool_arguments(call["function"]["arguments"])
                    result = await client.call_tool(name, args, timeout=max(0.1, deadline-time.monotonic()), raise_on_error=False)
                    content = json.dumps(result.structured_content, ensure_ascii=False) if result.structured_content is not None else "\n".join(getattr(c, "text", "") for c in result.content)
                except (ValueError, KeyError) as exc:
                    content = json.dumps({"ok": False, "error": str(exc)})
                submitted = accepted_submission(ctx["role"], name, content, root)
                if not submitted:
                    content = bounded_tool_result(content, root, cfg["context_tokens"], cfg["max_output_tokens"])
                messages.append({"role": "tool", "tool_call_id": call["id"], "content": content})
                event("item.completed", item={"type": "mcp_tool_call", "server": "fb", "tool": name})
                if submitted:
                    event("local.submission", tool=name, artifact=TERMINAL_SUBMISSIONS[ctx["role"]][1])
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
