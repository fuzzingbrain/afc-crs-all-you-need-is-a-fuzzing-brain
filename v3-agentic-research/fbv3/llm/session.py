"""One supervised agent process, whichever backend it runs on.

A session runs one role (harness writer, build agent, seed agent, VH finder,
...) against one workspace. It

* writes ``ctx.json`` (what the MCP tool server needs), the system prompt and
  the task prompt into its session directory;
* launches the backend's program on the host, in ``work/``, with only the
  credentials that backend may have;
* gives it our MCP tool server and nothing of the host's (no user
  settings, CLAUDE.md, hooks, plugins or other MCP servers);
* streams its events to ``trajectory.jsonl`` as they arrive, so a
  crashed or killed session still leaves its record;
* enforces a wall-clock limit and a turn limit;
* returns what happened; what the agent *submitted* is in ``out/``, written
  by the tool server, and the caller reads it from there.

A session belongs to a ``Conversation`` when its caller wants to continue the
chat later. Each continuation is a new session with its own directory, tools
and submissions; only the chat history and the working directory carry over.

A shell of the program itself would run on the host, so none is given one.
Everything that executes goes through the MCP ``exec`` / ``run_*`` tools, which
run in the workspace container.
"""

from __future__ import annotations

import json
import logging
import re
import subprocess
import threading
import time
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Callable

from fbv3.common.files import atomic_text
from fbv3.llm.access import API_ENV_VARS
from fbv3.llm.backend import SERVER_SCRIPT, Backend, Heard
from fbv3.llm.refusals import security_refusal
from fbv3.llm.routing import BACKENDS

logger = logging.getLogger(__name__)
PROGRESS_INTERVAL_S = 60.0

RATE_LIMITED = re.compile(  # 429 on its own: a hash in an error message can hold the same digits
    r"rate[ _]limit|(?<![0-9a-z])429(?![0-9a-z])|usage limit|quota|resource_exhausted|overloaded|too many requests|limit reached")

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
    backend: str  # one of routing.BACKENDS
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

    @property
    def route(self) -> Backend:
        if self.backend not in BACKENDS:
            raise ValueError(f"unknown backend {self.backend!r}")
        return BACKENDS[self.backend]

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
                 if self.route.own_agent else "")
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
               if self.route.own_agent else {}),
            "session_deadline": min(float(self.ctx.get("session_deadline") or float("inf")), time.monotonic() + self.timeout_s),
        }
        ctx_path = d / "ctx.json"
        atomic_text(ctx_path, json.dumps(ctx, indent=2, default=str) + "\n")
        mcp = {"mcpServers": {"fb": {"command": str(self.tool_python),
                                     "args": [str(SERVER_SCRIPT), "--ctx", str(ctx_path)]}}}
        mcp_path = d / "mcp.json"
        atomic_text(mcp_path, json.dumps(mcp, indent=2) + "\n")
        return ctx_path, mcp_path

    # -- run --------------------------------------------------------------------

    def run(self) -> SessionResult:
        ctx_path, mcp_path = self._prepare()
        argv, env = self.route.argv(self, ctx_path, mcp_path), self._env()
        atomic_text(self.dir / "cmd.json", json.dumps(
            {"backend": self.backend, "argv": argv, "cwd": str(self.work_dir),
             "env_removed": [name for name in API_ENV_VARS if name not in env]}, indent=2) + "\n")
        started = time.monotonic()
        result = self._spawn(argv)
        result.duration_s = round(time.monotonic() - started, 2)
        result.session_dir = str(self.dir)
        atomic_text(self.dir / "result.json", json.dumps(result.to_dict(), indent=2) + "\n")
        return result

    def _env(self) -> dict[str, str]:
        return self.route.env(self.chat_config, Path(self.session_root).resolve() / "claude-home")

    def _keep_history(self, history_id: str) -> None:
        """Point the conversation at the chat this session left behind, if it left one."""
        chat = self.conversation
        if chat is None:
            return
        chat.sessions.append(self.session_id)
        messages = self.dir / "messages.json"
        saved = (str(messages) if messages.is_file() else "") if self.route.own_agent else history_id
        if saved:
            chat.work_dir = str(self.work_dir)
            chat.backend, chat.model, chat.history_id = self.backend, self.model, saved

    def _spawn(self, argv: list[str]) -> SessionResult:
        res = SessionResult(self.session_id, self.role, self.backend, "error")
        try:
            proc = subprocess.Popen(
                argv, cwd=str(self.work_dir), env=self._env(),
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

        def stop(why: str) -> None:
            if not stop_reason["why"]:
                stop_reason["why"] = why
            _kill_group(proc)

        heard = Heard(res, stop)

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
                    heard.refused(line.strip())

        threading.Thread(target=watchdog, daemon=True).start()
        err_t = threading.Thread(target=drain_err, daemon=True)
        err_t.start()

        errors = heard.errors
        with (self.dir / "trajectory.jsonl").open("w", encoding="utf-8") as log:
            assert proc.stdout is not None
            for line in proc.stdout:
                log.write(line)
                log.flush()
                ev = _parse(line)
                if ev is None:
                    continue
                self.route.hear(self, ev, heard)
                message = next((message for message in reversed(errors)
                                if security_refusal(message, error_channel=True)), "")
                if not message and security_refusal(res.final_text):
                    message = res.final_text
                if message:
                    heard.refused(message)
        proc.wait()
        done.set()
        if heard.asked is not None and self.on_usage is not None:
            self.on_usage(heard.estimate())  # stopped while it was answering: the service charges for it all the same
        err_t.join(timeout=5)
        self._keep_history(heard.history_id)
        stderr_text = "".join(stderr_tail)
        blob = "\n".join([stderr_text, *errors, res.final_text]).lower()
        error_blob = "\n".join([stderr_text, *errors]).lower()

        if heard.auth_error:
            res.status, res.error = "auth_error", heard.auth_error
        elif heard.refusal:
            res.status, res.error = "content_filtered", heard.refusal[-800:]
        elif stop_reason["why"] == "cancelled":
            res.status, res.error = "cancelled", "session cancelled by the run"
        elif stop_reason["why"] == "timeout":
            res.status, res.error = "timeout", f"session exceeded {self.timeout_s}s"
        elif security_refusal(error_blob, error_channel=True) or security_refusal(res.final_text):
            res.status, res.error = "content_filtered", ("\n".join(errors) or stderr_text or res.final_text)[-800:]
        elif heard.hit_max_turns:
            res.status = "max_turns"
        elif (proc.returncode != 0 or errors) and RATE_LIMITED.search(blob):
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
