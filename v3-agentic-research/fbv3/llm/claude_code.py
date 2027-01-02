"""Claude Code: on the subscription it is logged in with, or on a model of this machine.

It runs ``--restricted`` with read-only navigation plus our tools; everything that
executes goes through the MCP tools, which run in the workspace container.
"""

from __future__ import annotations

import json
import os
import shutil
import time
import uuid
from pathlib import Path

from fbv3.common import constants
from fbv3.common.display import login_command
from fbv3.llm import access, local
from fbv3.llm.access import SubscriptionError
from fbv3.llm.backend import Backend, Heard, ModelError
from fbv3.llm.refusals import security_refusal

READONLY_TOOLS = ("Read", "Grep", "Glob")


class Claude(Backend):
    name = "claude"
    label = "claude login"
    fix = f"Run `{login_command('claude')}`."

    def check(self, agents, timeout: float) -> str:
        """The login must be a subscription, never an API key."""
        rc, out = access.run_program(["claude", "auth", "status", "--json"], min(constants.LOGIN_CHECK_SECONDS, timeout))
        try:
            info = json.loads(out[out.index("{"):])
        except ValueError:
            raise SubscriptionError(f"claude auth status gave no JSON (exit {rc}): {out[-300:]!r}")
        if not info.get("loggedIn"):
            raise SubscriptionError("claude is not logged in")
        method = str(info.get("authMethod", ""))
        if method not in ("claude.ai", "oauth"):
            raise SubscriptionError(f"claude is logged in with {method!r}, not a claude.ai subscription")
        return f"claude: {method}, {info.get('subscriptionType', '?')} plan"

    def model(self, session) -> str:
        return session.model

    def argv(self, session, ctx_path: Path, mcp_path: Path) -> list[str]:
        allowed = [*READONLY_TOOLS, *(f"mcp__fb__{tool}" for tool in session.tools)]
        argv = [
            "claude", "-p", session.budgeted_task(),
            "--restricted",
            "--strict-mcp-config", "--mcp-config", str(mcp_path),
            "--setting-sources", "",
            "--append-system-prompt", session.system_prompt,
            "--allowedTools", ",".join(allowed),
            "--permission-mode", "acceptEdits",
            "--add-dir", str(session.work_dir),
            *self._history(session),
            "--disable-slash-commands",
            "--output-format", "stream-json", "--verbose",
            "--max-turns", str(session.max_turns),
        ]
        return argv + (["--model", self.model(session)] if self.model(session) else [])

    def _history(self, session) -> list[str]:
        if session.conversation is None:
            return ["--no-session-persistence"]
        if session.conversation.started:
            return ["--resume", session.conversation.history_id]
        return ["--session-id", str(uuid.UUID(session.session_id))]

    def hear(self, session, event: dict, heard: Heard) -> None:
        kind, result = event.get("type"), heard.result
        if kind == "system" and event.get("subtype") == "init":
            result.auth_source = str(event.get("apiKeySource", ""))
            if result.auth_source not in ("", "none"):
                heard.unusable(f"claude session authenticated with {result.auth_source!r}, not the subscription login")
        elif kind == "rate_limit_event" and (event.get("rate_limit_info") or {}).get("isUsingOverage"):
            result.usage["extra_usage"] = True
            if session.on_extra_usage is not None:
                session.on_extra_usage()
        elif kind == "assistant":
            heard.history_id = str(event.get("session_id") or "") or heard.history_id
            result.turns += 1
            content = (event.get("message") or {}).get("content") or []
            for block in content if isinstance(content, list) else ():
                if not isinstance(block, dict):
                    continue
                text = str(block.get("text") or block.get("refusal") or "")
                if block.get("type") == "refusal" or security_refusal(text):
                    heard.refused(text)
        elif kind == "result":
            result.final_text = str(event.get("result", ""))[-4000:]
            result.usage.update({key: event[key] for key in ("total_cost_usd", "usage", "num_turns", "duration_ms")
                                 if event.get(key) is not None})
            if event.get("subtype") == "error_max_turns":
                heard.hit_max_turns = True
            elif event.get("is_error"):
                heard.errors.append(str(event.get("result") or event.get("subtype") or "error"))


class ClaudeLocal(Claude):
    """Claude Code with every request going to the local model, and with a home of its own that knows no login."""
    name = "claude-local"
    label = "Claude Code with the local model"
    fix = local.FIX
    on_this_machine = True

    def check(self, agents, timeout: float) -> str:
        from fbv3.common.config import ConfigError
        cfg = agents.chat
        if not shutil.which("claude"):
            raise ConfigError("Claude Code is not installed; use --backend local, which needs no other program")
        started = time.monotonic()
        detail = local.check_local(cfg, timeout=timeout)
        try:
            local.request_json(cfg.base_url, "messages", {"model": local.resolve_model(cfg.base_url, cfg.model), "max_tokens": 1,
                                                          "messages": [{"role": "user", "content": "hi"}]},
                               timeout=max(1, timeout - (time.monotonic() - started)))
        except ModelError as exc:
            raise ConfigError(f"the server at {cfg.base_url} does not speak Claude Code's protocol (/v1/messages): {exc}; "
                              "use --backend local") from exc
        return "Claude Code with " + detail

    def chat(self, cfg) -> dict:
        settings = local.settings(cfg)
        return {**settings, "model": settings["model"] or local.resolve_model(cfg.base_url)}  # Claude Code wants a name

    def model(self, session) -> str:
        return session.chat_config["model"]

    def env(self, chat: dict, home: Path) -> dict[str, str]:
        model, here = chat["model"], "127.0.0.1,localhost,::1"
        return {**access.scrubbed_env(),
                "CLAUDE_CONFIG_DIR": str(home),
                "ANTHROPIC_BASE_URL": chat["base_url"].rstrip("/").removesuffix("/v1"),
                "ANTHROPIC_AUTH_TOKEN": os.environ.get(access.API_KEY_ENV) or "local",
                **{name: model for name in ("ANTHROPIC_MODEL", "ANTHROPIC_DEFAULT_HAIKU_MODEL", "ANTHROPIC_DEFAULT_SONNET_MODEL",
                                            "ANTHROPIC_DEFAULT_OPUS_MODEL", "CLAUDE_CODE_SUBAGENT_MODEL")},
                "CLAUDE_CODE_MAX_CONTEXT_TOKENS": str(chat["context_tokens"]),
                "CLAUDE_CODE_MAX_OUTPUT_TOKENS": str(chat["max_output_tokens"]),
                "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
                "ENABLE_TOOL_SEARCH": "false",  # only Anthropic's own service understands tools that are looked up later
                "NO_PROXY": here, "no_proxy": here}
