"""One supervised agent process: Claude Code, Codex, or FBv3's own agent program.

A session runs one role (harness writer, build agent, seed agent, VH finder,
...) against one workspace. It

* writes ``ctx.json`` (what the MCP tool server needs), the system prompt and
  the task prompt into its session directory;
* launches the CLI on the host, in ``work/``, with every API-key variable
  removed, so it bills the subscription the CLI is logged in with;
* gives the CLI our MCP tool server and nothing of the host's (no user
  settings, CLAUDE.md, hooks, plugins or other MCP servers);
* streams the CLI's events to ``trajectory.jsonl`` as they arrive, so a
  crashed or killed session still leaves its record;
* enforces a wall-clock limit (both CLIs) and a turn limit (Claude natively,
  Codex by counting turns and stopping the process);
* returns what happened; what the agent *submitted* is in ``out/``, written
  by the tool server, and the caller reads it from there.

A session belongs to a ``Conversation`` when its caller wants to continue the
chat later. Each continuation is a new session with its own directory, tools
and submissions; only the chat history and the working directory carry over.

The CLIs' own shells would run on the host, so they are not given one: Claude
runs ``--restricted`` with read-only navigation plus our tools, Codex runs
``--sandbox read-only``. Everything that executes goes through the MCP
``exec`` / ``run_*`` tools, which run in the workspace container.
"""

from __future__ import annotations

import json
import logging
import re
import subprocess
import sys
import threading
import time
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Callable

from fbv3.agent import auth
from fbv3.agent.agents import DEFINED
from fbv3.common.files import atomic_text

logger = logging.getLogger(__name__)
PROGRESS_INTERVAL_S = 60.0
CHARS_PER_TOKEN = 3  # a careful estimate, for answers that never came

V3_ROOT = Path(__file__).resolve().parents[2]
SERVER_SCRIPT = V3_ROOT / "fbv3/agent/tools/server.py"

CLAUDE_READONLY_TOOLS = ("Read", "Grep", "Glob")

RATE_LIMIT_MARKERS = (
    "rate limit", "rate_limit", "429", "usage limit", "quota", "insufficient_quota",
    "resource_exhausted", "overloaded", "too many requests", "limit reached",
)
# Named policy refusals: unambiguous, so they are recognised wherever they appear.
CONTENT_FILTER_MARKERS = (
    "flagged for possible cybersecurity", "content was flagged", "access_programs.cyber",
    "safeguards flagged",
)
# Generic policy words are meaningful on the error channel. In ordinary prose,
# require an explicit first-person refusal instead of matching isolated words.
REFUSAL_MARKERS = (
    "usage policy", "[cyber]", "refusal", "content_policy",
    "safety policy", "safety guidelines", "blocked by safety", "security policy violation",
    "unable to assist", "can't assist with", "cannot assist with", "won't assist with",
    "unable to help with", "can't help with that", "cannot help with that",
)


def security_refusal(text: str, *, error_channel: bool = False) -> bool:
    value = text.lower().replace("’", "'")
    return (any(marker in value for marker in CONTENT_FILTER_MARKERS)
            or (error_channel and any(marker in value for marker in REFUSAL_MARKERS))
            or bool(re.search(r"\bi (?:am unable to|cannot|can't|will not|won't|am not able to) "
                              r"(?:assist|help|provide|create|generate|develop)\b", value)))



@dataclass
class Conversation:
    """A saved chat that later sessions continue. Its backend never changes."""

    backend: str = ""
    model: str = ""
    history_id: str = ""  # the backend's own id for the saved chat; empty until its first session ran
    work_dir: str = ""  # the CLIs find a saved chat by its working directory
    sessions: list[str] = field(default_factory=list)

    @property
    def started(self) -> bool:
        return bool(self.history_id)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class SessionResult:
    session_id: str
    role: str
    backend: str
    status: str  # completed | max_turns | timeout | rate_limited | content_filtered | auth_error | error | skipped | cancelled
    error: str = ""
    duration_s: float = 0.0
    turns: int = 0
    auth_source: str = ""
    final_text: str = ""
    usage: dict = field(default_factory=dict)
    session_dir: str = ""

    @property
    def ok(self) -> bool:
        """The session ran to an end of its own (its submissions are usable)."""
        return self.status in ("completed", "max_turns")

    @property
    def out_dir(self) -> Path:
        return Path(self.session_dir) / "out"

    def to_dict(self) -> dict:
        d = asdict(self)
        d["ok"] = self.ok
        return d


@dataclass
class Session:
    role: str
    backend: str  # claude | codex | local | claude-local | api
    session_root: Path  # sessions/ of the workspace
    system_prompt: str
    task_prompt: str
    tools: tuple[str, ...]  # MCP tool names this role may call
    ctx: dict  # handed to the tool server
    tool_python: Path
    model: str = ""
    daybreak: bool = False
    chat_config: dict = field(default_factory=dict)
    timeout_s: int = 900
    max_turns: int = 60
    stop_event: threading.Event | None = field(default=None, repr=False)
    on_spawn: Callable[[int], None] | None = field(default=None, repr=False)
    on_extra_usage: Callable[[], None] | None = field(default=None, repr=False)
    on_usage: Callable[[dict], None] | None = field(default=None, repr=False)  # the tokens of every answer, as they come
    session_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    conversation: Conversation | None = None
    _history_id: str = field(default="", init=False, repr=False)

    @property
    def own_agent(self) -> bool:
        return self.backend in auth.OWN_AGENT

    @property
    def claude_code(self) -> bool:
        return self.backend in ("claude", "claude-local")

    # -- files ----------------------------------------------------------------

    @property
    def dir(self) -> Path:
        return (Path(self.session_root) / f"{self.role}-{self.session_id[:12]}").resolve()

    @property
    def work_dir(self) -> Path:
        if self.conversation is not None and self.conversation.started:
            return Path(self.conversation.work_dir)
        return self.dir / "work"

    def budgeted_task(self) -> str:
        own = (f"Model limits: {self.chat_config.get('context_tokens')} context tokens; "
                 f"{self.chat_config.get('max_output_tokens')} output tokens per turn. "
                 "Keep source reads bounded, combine related inspection commands, and reuse source already read. "
                 "A shortened tool response includes full_tool_result_path; read selected fields or lines from that file with exec when needed. "
                 "Your complete prior tool calls and their results are in ../mcp_calls.jsonl relative to the current work directory; retrieve only relevant evidence if earlier context was dropped. "
                 "Submit the required structured result as soon as its evidence is sufficient.\n\n"
                 if self.own_agent else "")
        return (f"Session limits: {self.timeout_s} seconds of wall-clock time; "
                f"at most {self.max_turns} agent turns. Tool responses include "
                "session_seconds_remaining. Prioritize the requested work and submit valid evidence "
                "as soon as it is ready. Finish the required submission before the time limit; "
                "keep unresolved questions explicit.\n\n" + own + self.task_prompt)

    def _prepare(self) -> tuple[Path, Path]:
        d = self.dir
        (d / "work").mkdir(parents=True, exist_ok=True)
        (d / "out").mkdir(parents=True, exist_ok=True)
        atomic_text(d / "system.md", self.system_prompt)
        atomic_text(d / "prompt.md", self.budgeted_task())
        ctx = {
            **self.ctx,
            "role": self.role,
            "backend": self.backend,
            "model": self.model,
            "tools": list(self.tools),
            "session_id": self.session_id,
            "session_dir": str(d),
            "session_timeout_s": self.timeout_s,
            **({"chat_model": self.chat_config, "model": self.model, "max_turns": self.max_turns,
                "history": self.conversation.history_id if self.conversation else ""}
               if self.own_agent else {}),
            "session_deadline": min(float(self.ctx.get("session_deadline") or float("inf")), time.monotonic() + self.timeout_s),
        }
        ctx_path = d / "ctx.json"
        atomic_text(ctx_path, json.dumps(ctx, indent=2, default=str) + "\n")
        mcp = {"mcpServers": {"fb": {"command": str(self.tool_python),
                                     "args": [str(SERVER_SCRIPT), "--ctx", str(ctx_path)]}}}
        mcp_path = d / "mcp.json"
        atomic_text(mcp_path, json.dumps(mcp, indent=2) + "\n")
        return ctx_path, mcp_path

    # -- command lines ----------------------------------------------------------

    def claude_argv(self, mcp_path: Path) -> list[str]:
        allowed = list(CLAUDE_READONLY_TOOLS) + [f"mcp__fb__{t}" for t in self.tools]
        argv = [
            "claude", "-p", self.budgeted_task(),
            "--restricted",
            "--strict-mcp-config", "--mcp-config", str(mcp_path),
            "--setting-sources", "",
            "--append-system-prompt", self.system_prompt,
            "--allowedTools", ",".join(allowed),
            "--permission-mode", "acceptEdits",
            "--add-dir", str(self.work_dir),
            *self._claude_history(),
            "--disable-slash-commands",
            "--output-format", "stream-json", "--verbose",
            "--max-turns", str(self.max_turns),
        ]
        model = self.chat_config["model"] if self.backend == "claude-local" else self.model
        if model:
            argv += ["--model", model]
        return argv

    def _claude_history(self) -> list[str]:
        if self.conversation is None:
            return ["--no-session-persistence"]
        if self.conversation.started:
            return ["--resume", self.conversation.history_id]
        return ["--session-id", str(uuid.UUID(self.session_id))]

    def codex_argv(self, ctx_path: Path) -> list[str]:
        resuming = self.conversation is not None and self.conversation.started
        argv = [
            "codex", "exec",
            "--cd", str(self.work_dir),
            "--sandbox", "read-only",
            *(["resume"] if resuming else []),
            "--skip-git-repo-check", *([] if self.conversation else ["--ephemeral"]), "--ignore-user-config",
            "--json",
            "-c", 'forced_login_method="chatgpt"',  # codex itself refuses to run on an API key
            "-c", "daybreak=" + str(self.daybreak).lower(),
            "-c", f"mcp_servers.fb.command={json.dumps(str(self.tool_python))}",
            "-c", "mcp_servers.fb.args=" + json.dumps([str(SERVER_SCRIPT), "--ctx", str(ctx_path)]),
            "-c", "mcp_servers.fb.startup_timeout_sec=60",
            "-c", "mcp_servers.fb.tool_timeout_sec=1000",
            "-c", 'mcp_servers.fb.default_tools_approval_mode="approve"',
        ]
        if model := DEFINED.codex_daybreak_model if self.daybreak else self.model:
            argv += ["-c", f"model={json.dumps(model)}"]
        if resuming:
            argv.append(self.conversation.history_id)
        argv.append(f"{self.system_prompt}\n\n---\n\n{self.budgeted_task()}")
        return argv

    # -- run --------------------------------------------------------------------

    def run(self) -> SessionResult:
        ctx_path, mcp_path = self._prepare()
        if self.claude_code:
            argv = self.claude_argv(mcp_path)
        elif self.backend == "codex":
            argv = self.codex_argv(ctx_path)
        elif self.own_agent:
            argv = [str(self.tool_python), str(V3_ROOT / "fbv3/agent/own_agent.py"), "--ctx", str(ctx_path)]
        else:
            raise ValueError(f"unknown backend {self.backend!r}")
        atomic_text(self.dir / "cmd.json", json.dumps(
            {"backend": self.backend, "argv": argv, "cwd": str(self.work_dir),
             "env_removed": [name for name in auth.API_ENV_VARS
                             if not self.own_agent or name != auth.API_KEY_ENV]}, indent=2) + "\n")
        started = time.monotonic()
        result = self._spawn(argv)
        result.duration_s = round(time.monotonic() - started, 2)
        result.session_dir = str(self.dir)
        self._keep_history()
        atomic_text(self.dir / "result.json", json.dumps(result.to_dict(), indent=2) + "\n")
        return result

    def _keep_history(self) -> None:
        """Point the conversation at the chat this session left behind, if it left one."""
        chat = self.conversation
        if chat is None:
            return
        chat.sessions.append(self.session_id)
        saved = str(self.dir / "messages.json") if self.own_agent else self._history_id
        if self.own_agent and not Path(saved).is_file():
            return
        if saved:
            chat.work_dir = str(self.work_dir)
            chat.backend, chat.model, chat.history_id = self.backend, self.model, saved

    def _spawn(self, argv: list[str]) -> SessionResult:
        res = SessionResult(self.session_id, self.role, self.backend, "error")
        try:
            proc = subprocess.Popen(
                argv, cwd=str(self.work_dir), env=auth.agent_env(self.backend, self.chat_config, Path(self.session_root).resolve() / "claude-home"),
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL,
                text=True, bufsize=1, start_new_session=True,
            )
        except FileNotFoundError as exc:
            res.error = f"{argv[0]} not installed: {exc}"
            return res
        done = threading.Event()
        try:
            if self.on_spawn is not None:
                self.on_spawn(proc.pid)
            return self._collect(proc, res, done)
        finally:
            done.set()
            if proc.poll() is None:
                _kill_group(proc)
                proc.wait(timeout=10)
            if self.ctx.get("run_id") and set(self.tools) & {"verify_reproducer", "reach_probe"}:
                try:
                    from fbv3.common.sandbox.docker import kill_session_containers
                    kill_session_containers(self.ctx["run_id"], self.session_id)
                except Exception as exc:  # noqa: BLE001 -- preserve the agent result
                    logger.warning("session container cleanup failed for %s: %s", self.session_id, exc)

    def _collect(self, proc, res: SessionResult, done: threading.Event) -> SessionResult:
        stop_reason = {"why": ""}
        refusal = {"message": ""}

        def stop(why: str) -> None:
            if not stop_reason["why"]:
                stop_reason["why"] = why
            _kill_group(proc)

        def watchdog() -> None:
            started = time.monotonic()
            deadline = started + self.timeout_s
            next_progress = started + PROGRESS_INTERVAL_S
            while not done.is_set():
                if self.stop_event is not None and self.stop_event.is_set():
                    stop("cancelled")
                    return
                now = time.monotonic()
                left = deadline - now
                if left <= 0:
                    stop("timeout")
                    return
                if now >= next_progress:
                    logger.info("%s: %s session running (%ds elapsed, %ds left)",
                                self.role, self.backend, int(now - started), max(1, int(left)))
                    next_progress = now + PROGRESS_INTERVAL_S
                if done.wait(min(0.1, left)):
                    return

        stderr_tail: list[str] = []

        def drain_err() -> None:
            assert proc.stderr is not None
            for line in proc.stderr:
                stderr_tail.append(line)
                del stderr_tail[:-60]
                if security_refusal(line, error_channel=True):
                    refusal["message"] = refusal["message"] or line.strip()
                    stop("content_filtered")

        threading.Thread(target=watchdog, daemon=True).start()
        err_t = threading.Thread(target=drain_err, daemon=True)
        err_t.start()

        errors: list[str] = []
        auth_error = ""
        asked: dict | None = None  # an estimate of the request that is not answered yet
        hit_max_turns = False
        with (self.dir / "trajectory.jsonl").open("w", encoding="utf-8") as log:
            assert proc.stdout is not None
            for line in proc.stdout:
                log.write(line)
                log.flush()
                ev = _parse(line)
                if ev is None:
                    continue
                kind = ev.get("type")
                if self.claude_code and kind == "assistant" or self.backend == "codex" and kind == "thread.started":
                    self._history_id = str(ev.get("session_id") or ev.get("thread_id") or "") or self._history_id
                if self.claude_code:
                    if kind == "system" and ev.get("subtype") == "init":
                        res.auth_source = str(ev.get("apiKeySource", ""))
                        auth_error = auth.claude_init_error(ev)
                        if auth_error:
                            stop("auth")
                    elif kind == "rate_limit_event" and (ev.get("rate_limit_info") or {}).get("isUsingOverage"):
                        res.usage["extra_usage"] = True
                        if self.on_extra_usage is not None:
                            self.on_extra_usage()
                    elif kind == "assistant":
                        res.turns += 1
                        content = (ev.get("message") or {}).get("content") or []
                        if isinstance(content, list):
                            for block in content:
                                if not isinstance(block, dict):
                                    continue
                                text = str(block.get("text") or block.get("refusal") or "")
                                if block.get("type") == "refusal" or security_refusal(text):
                                    refusal["message"] = refusal["message"] or text or "Provider returned a refusal."
                                    stop("content_filtered")
                    elif kind == "result":
                        res.final_text = str(ev.get("result", ""))[-4000:]
                        res.usage.update({k: ev.get(k) for k in ("total_cost_usd", "usage", "num_turns", "duration_ms")
                                          if ev.get(k) is not None})
                        if ev.get("subtype") == "error_max_turns":
                            hit_max_turns = True
                        elif ev.get("is_error"):
                            errors.append(str(ev.get("result") or ev.get("subtype") or "error"))
                else:
                    if self.own_agent and kind == "chat.model":
                        res.auth_source = self.backend
                        res.usage["model"] = str(ev.get("model") or "")
                        res.usage["base_url"] = str(ev.get("base_url") or "")
                        if res.usage["base_url"] != self.chat_config.get("base_url"):
                            auth_error = f"the session reached {res.usage['base_url']!r}, not the model that was picked"
                            stop("auth")
                    elif self.own_agent and kind == "chat.unusable":
                        auth_error = str(ev.get("message") or "the model cannot be used")
                        stop("auth")
                    elif self.own_agent and kind == "chat.request":
                        asked = {"prompt_tokens": int(ev.get("input_chars") or 0) // CHARS_PER_TOKEN, "completion_tokens": 0}
                    elif self.own_agent and kind == "chat.refused":
                        asked = None
                    elif self.own_agent and kind == "chat.delta" and asked:
                        asked["completion_tokens"] += 1
                    elif self.own_agent and kind == "chat.response":
                        # A completed inference costs time/tokens even when its
                        # tool handling or terminal submission later fails.
                        from fbv3.agent.inference_metrics import observe
                        observe(res.usage, ev)
                        u = ev.get("usage") or {}
                        if self.on_usage is not None:
                            self.on_usage(u if type(u.get("prompt_tokens")) is int else asked or {})
                        asked = None
                        for k, v in u.items():
                            if isinstance(v, (int, float)):
                                res.usage[k] = res.usage.get(k, 0) + v
                    elif self.own_agent and kind in ("chat.context", "chat.tool_result"):
                        from fbv3.agent.inference_metrics import observe
                        observe(res.usage, ev)
                    elif self.own_agent and kind == "chat.submission":
                        res.final_text = f"FBv3 accepted {ev.get('tool')}: {ev.get('artifact')}"
                    elif kind == "turn.completed":
                        res.turns += 1
                        # The own agent program reports usage with every response,
                        # including a discarded truncated one.
                        u = {} if self.own_agent else ev.get("usage") or {}
                        for k, v in u.items():
                            if isinstance(v, (int, float)):
                                res.usage[k] = res.usage.get(k, 0) + v
                        if res.turns >= self.max_turns and not (self.own_agent and ev.get("final")):
                            hit_max_turns = True
                            stop("max_turns")
                    elif kind == "item.completed":
                        item = ev.get("item") or {}
                        if item.get("type", item.get("item_type")) == "refusal":
                            refusal["message"] = refusal["message"] or str(item.get("text") or item.get("refusal") or "Provider returned a refusal.")
                            stop("content_filtered")
                        if item.get("type", item.get("item_type")) in ("agent_message", "assistant_message"):
                            res.final_text = str(item.get("text", ""))[-4000:] or res.final_text
                        if item.get("type") == "mcp_tool_call" or item.get("item_type") == "mcp_tool_call":
                            pass
                    elif kind in ("error", "turn.failed"):
                        msg = ev.get("message") or (ev.get("error") or {}).get("message") or json.dumps(ev)[:500]
                        errors.append(str(msg))
                message = next((message for message in reversed(errors)
                                if security_refusal(message, error_channel=True)), "")
                if not message and security_refusal(res.final_text):
                    message = res.final_text
                if message:
                    refusal["message"] = refusal["message"] or message
                    stop("content_filtered")
        proc.wait()
        done.set()
        if asked and self.on_usage is not None:
            self.on_usage(asked)  # stopped while it was answering: the service charges for it all the same
        err_t.join(timeout=5)
        stderr_text = "".join(stderr_tail)
        blob = "\n".join([stderr_text, *errors, res.final_text]).lower()
        error_blob = "\n".join([stderr_text, *errors]).lower()

        if auth_error:
            res.status, res.error = "auth_error", auth_error
        elif refusal["message"]:
            res.status, res.error = "content_filtered", refusal["message"][-800:]
        elif stop_reason["why"] == "cancelled":
            res.status, res.error = "cancelled", "session cancelled by the run"
        elif stop_reason["why"] == "timeout":
            res.status, res.error = "timeout", f"session exceeded {self.timeout_s}s"
        elif security_refusal(error_blob, error_channel=True) or security_refusal(res.final_text):
            res.status, res.error = "content_filtered", ("\n".join(errors) or stderr_text or res.final_text)[-800:]
        elif hit_max_turns:
            res.status = "max_turns"
        elif (proc.returncode != 0 or errors) and any(m in blob for m in RATE_LIMIT_MARKERS):
            res.status, res.error = "rate_limited", ("\n".join(errors) or stderr_text)[-800:]
        elif errors:
            res.status, res.error = "error", "\n".join(errors)[-800:]
        elif proc.returncode != 0:
            res.status, res.error = "error", stderr_text[-800:] or f"exit {proc.returncode}"
        else:
            res.status = "completed"
        return res


def _parse(line: str) -> dict | None:
    line = line.strip()
    if not line.startswith("{"):
        return None
    try:
        return json.loads(line)
    except ValueError:
        return None


def _kill_group(proc: subprocess.Popen) -> None:
    import os
    import signal

    if os.name == "nt":
        try:
            subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                           capture_output=True, timeout=10, check=False)
        except (OSError, subprocess.TimeoutExpired):
            pass
        if proc.poll() is None:
            try:
                proc.kill()
            except ProcessLookupError:
                pass
        return
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        try:
            proc.kill()
        except ProcessLookupError:
            pass


def default_tool_python() -> Path:
    """The Python the tool server runs under: this interpreter (it has fastmcp)."""
    return Path(sys.executable)
