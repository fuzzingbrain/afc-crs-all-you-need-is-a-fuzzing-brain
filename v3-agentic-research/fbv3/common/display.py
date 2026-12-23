"""Copyable command hints for native and portable terminals."""

from __future__ import annotations

import ntpath
import os
import posixpath
import re
import shlex
import logging
import sys
import textwrap
import threading
import time
from contextlib import contextmanager
from pathlib import Path, PurePosixPath


def absolute_path(value: object) -> str:
    """Display a local artifact using the host's path outside the toolbox."""
    value = str(value)
    if ntpath.splitdrive(value)[0]:
        return ntpath.normpath(value)
    host = os.environ.get("FBV3_HOST_WORKSPACE", "")
    container_path = posixpath.normpath(value.replace("\\", "/") if host else value)
    if host and (container_path == "/workspace" or container_path.startswith("/workspace/")):
        parts = PurePosixPath(container_path).relative_to("/workspace").parts
        return ntpath.join(host, *parts) if ntpath.splitdrive(host)[0] else posixpath.join(host, *parts)
    return str(Path(value).absolute())


def extra_usage_notice(detail: dict) -> str:
    name = str(detail.get("backend", "?")).capitalize()
    return (f"EXTRA CHARGES: the {name} plan's allowance is used up and the account now pays for extra usage. "
            f"The scan goes on. Stop it with Ctrl-C, or turn extra usage off in your {name} account.")


def cost_line(detail: dict) -> str:
    """What a cloud API charged for the run, in one sentence."""
    if not detail.get("known"):
        return f"The price of {detail.get('model', 'the model')} is unknown; look up what this run cost at the service"
    limit = f" of at most ${detail['limit']:g}" if detail.get("limit") else ""
    return (f"${detail.get('dollars', 0):.2f}{limit} for {detail.get('model', 'the model')} "
            f"(LiteLLM prices of {detail.get('prices_of') or 'an unknown date'})")


def cost_notice(detail: dict) -> str:
    return (f"COST LIMIT REACHED: {cost_line(detail)}. Every agent was stopped and none will start; fuzzing goes on until "
            "the time limit. Crashes found from now on stay unreviewed; review them later with `fbv3 triage`.")


def refusal_notice(detail: dict) -> str:
    message = re.sub(r"[\x00-\x1f\x7f]", " ", str(detail.get("message") or "The provider declined this security request."))
    access = ("Codex access: https://chatgpt.com/cyber. Approved accounts can start a new run with --daybreak.\n"
              if detail.get("backend") == "codex" else "")
    return ("\nSCAN STOPPED · SECURITY REFUSAL\n"
            f"Provider: {detail.get('backend', '?')}   Role: {detail.get('role', '?')}\n"
            + textwrap.fill(message, width=88) + "\n"
            "Existing evidence and reports are preserved. Review the saved session before starting another run.\n" + access)


class ConsoleFormatter(logging.Formatter):
    def format(self, record):
        phase = "progress" if record.name.endswith(".progress") else record.name.removeprefix("fbv3.").split(".")[0]
        phase = {"core": "fuzz", "run": "scan"}.get(phase, phase)
        label = record.levelname.lower() if record.levelno >= logging.WARNING else phase
        message = record.getMessage()
        message = re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", "", message)
        return f"{self.formatTime(record, '%H:%M:%S')}  {label:>8}  {message}"


def configure_logging(*, verbose=False, quiet=False) -> None:
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)-7s %(name)-28s %(message)s", "%H:%M:%S")
                         if verbose else ConsoleFormatter())
    logging.basicConfig(level=logging.DEBUG if verbose else logging.WARNING if quiet else logging.INFO,
                        handlers=[handler])


@contextmanager
def console_activity(label: str, *, interval: float = 15):
    """Keep a long startup check observable before a run database exists."""
    logger = logging.getLogger("fbv3.prepare")
    if not logger.isEnabledFor(logging.INFO):
        yield
        return
    started = time.monotonic()
    stopped = threading.Event()
    logger.info("%s", label)
    def heartbeat():
        while not stopped.wait(interval):
            logger.info("%s · %ds elapsed", label, max(0, int(time.monotonic() - started)))
    thread = threading.Thread(target=heartbeat, name="fbv3-prepare-progress", daemon=True)
    thread.start()
    try:
        yield
    finally:
        stopped.set()
        thread.join(timeout=1)


def time_progress(remaining: float, budget: float) -> str:
    fraction = min(1.0, max(0.0, 1.0 - remaining / max(1.0, budget)))
    filled = int(fraction * 16)
    return "[" + "=" * filled + "." * (16 - filled) + f"] {fraction:.0%}"


def cli_command(*arguments: object) -> str:
    launcher = os.environ.get("FBV3_COMMAND_LAUNCHER", "")
    host = os.environ.get("FBV3_HOST_WORKSPACE", "")
    prefix = [launcher, "--workspace", host] if launcher and host else ["fbv3"]
    if launcher and host:
        for flag, variable in (("--instance", "FBV3_COMMAND_INSTANCE"), ("--profile", "FBV3_COMMAND_PROFILE")):
            if os.environ.get(variable):
                prefix.extend((flag, os.environ[variable]))
    parts = [*prefix, *(str(value) for value in arguments)]
    shell = os.environ.get("FBV3_COMMAND_SHELL", "")
    powershell = shell == "powershell" or (not shell and
        (os.name == "nt" or bool(ntpath.splitdrive(os.environ.get("FBV3_HOST_WORKSPACE", ""))[0])))
    if not powershell:
        return shlex.join(parts)
    # PowerShell literal strings double embedded apostrophes. POSIX's adjacent
    # single/double-quoted escape sequence does not work in Windows PowerShell.
    return ("& " if launcher and host else "") + " ".join(
        value if re.fullmatch(r"[A-Za-z0-9_@%+=:,./-]+", value) else
        "'" + value.replace("'", "''") + "'" for value in parts)
