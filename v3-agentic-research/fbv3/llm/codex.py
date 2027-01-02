"""Codex, on the ChatGPT plan it is logged in with. It runs ``--sandbox read-only``."""

from __future__ import annotations

import json
import re
from pathlib import Path

from fbv3.agent.agents import DEFINED
from fbv3.common import constants
from fbv3.common.display import login_command
from fbv3.llm import access
from fbv3.llm.access import SubscriptionError
from fbv3.llm.backend import SERVER_SCRIPT, Heard, ItemEvents

DAYBREAK_VERSION = (0, 163, 0)


class Codex(ItemEvents):
    name = "codex"
    label = "codex login"
    fix = f"Run `{login_command('codex')}`."

    def check(self, agents, timeout: float) -> str:
        rc, out = access.run_program(["codex", "login", "status"], min(constants.LOGIN_CHECK_SECONDS, timeout))
        if "ChatGPT" not in out:
            raise SubscriptionError(f"codex is not logged in with a ChatGPT plan: {out.strip()[-300:]!r}")
        # Codex sessions do not report it when a plan starts to use bought credits, so say it here.
        return "codex: " + out.strip().splitlines()[-1] + "; credits bought for this account are used when the plan runs out"

    def argv(self, session, ctx_path: Path, mcp_path: Path) -> list[str]:
        chat = session.conversation
        resuming = chat is not None and chat.started
        argv = [
            "codex", "exec",
            "--cd", str(session.work_dir),
            "--sandbox", "read-only",
            *(["resume"] if resuming else []),
            "--skip-git-repo-check", *([] if chat else ["--ephemeral"]), "--ignore-user-config",
            "--json",
            "-c", 'forced_login_method="chatgpt"',  # codex itself refuses to run on an API key
            "-c", "daybreak=" + str(session.daybreak).lower(),
            "-c", f"mcp_servers.fb.command={json.dumps(str(session.tool_python))}",
            "-c", "mcp_servers.fb.args=" + json.dumps([str(SERVER_SCRIPT), "--ctx", str(ctx_path)]),
            "-c", "mcp_servers.fb.startup_timeout_sec=60",
            "-c", "mcp_servers.fb.tool_timeout_sec=1000",
            "-c", 'mcp_servers.fb.default_tools_approval_mode="approve"',
        ]
        if model := DEFINED.codex_daybreak_model if session.daybreak else session.model:
            argv += ["-c", f"model={json.dumps(model)}"]
        if resuming:
            argv.append(chat.history_id)
        argv.append(f"{session.system_prompt}\n\n---\n\n{session.budgeted_task()}")
        return argv

    def hear(self, session, event: dict, heard: Heard) -> None:
        if event.get("type") == "thread.started":
            heard.history_id = str(event.get("session_id") or event.get("thread_id") or "")
        else:
            super().hear(session, event, heard)


def check_daybreak(timeout: float = constants.LOGIN_CHECK_SECONDS) -> str:
    rc, out = access.run_program(["codex", "--version"], min(constants.LOGIN_CHECK_SECONDS, timeout))
    match = re.search(r"\b(\d+)\.(\d+)\.(\d+)\b", out)
    if rc or not match or tuple(map(int, match.groups())) < DAYBREAK_VERSION:
        raise SubscriptionError("Daybreak requires Codex CLI 0.163.0 or later; update Codex or rebuild the toolbox")
    return f"{out.strip()}; Daybreak requested with {DEFINED.codex_daybreak_model} (provider verifies account access)"
