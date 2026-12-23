"""Time limits: how a user writes them, and one monotonic deadline for every operation and tool."""

from __future__ import annotations

import math
import os
import re
import signal
import time
import subprocess


UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400}


class TimeLimitReached(RuntimeError):
    pass


def seconds(value: str, name: str = "the time") -> int:
    """``90s``, ``20m``, ``2h`` or ``1d`` in seconds; a number without a unit is an error."""
    from fbv3.common.config import ConfigError
    match = re.fullmatch(r"(\d+(?:\.\d+)?)([smhd])", value.strip()) if isinstance(value, str) else None
    if match is None:
        number = isinstance(value, (int, float)) or re.fullmatch(r"\d+(\.\d+)?", str(value).strip())
        problem = f"{value} has no unit" if number else f"{value!r} is not a time"
        raise ConfigError(f"{name}: {problem}; write it like 90s, 20m, 2h or 1d")
    result = float(match[1]) * UNITS[match[2]]
    if result < 1:
        raise ConfigError(f"{name} must be at least 1s")
    return math.floor(result)


def written(value: float) -> str:
    """Seconds the way a user writes them."""
    unit = next(unit for unit in ("h", "m", "s") if value % UNITS[unit] == 0 or unit == "s")
    return f"{int(value // UNITS[unit])}{unit}"


def argument(value: str) -> int:
    """``seconds`` as an argparse type."""
    import argparse
    try:
        return seconds(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from None


class StageIncomplete(RuntimeError):
    """A stage could not produce what the next one needs; the work done so far is kept."""


class ProviderRefusal(TimeLimitReached):
    """The provider declined security work; the whole operation must stop."""

    def __init__(self, detail: dict):
        self.detail = detail
        super().__init__(f"provider security refusal: {detail['backend']} / {detail['role']}")


def remaining_timeout(limit: int, deadline: float | None = None, stopped=None) -> int:
    remaining = deadline - time.monotonic() if deadline is not None else limit
    if (stopped is not None and stopped.is_set()) or remaining <= 0 or limit <= 0:
        raise TimeLimitReached("the time limit was reached")
    return min(limit, max(1, int(remaining)))


def pool_timeout(pool, limit: int) -> int:
    return remaining_timeout(limit, getattr(pool, "deadline", None), getattr(pool, "stopped", None))


def run_process(argv: list[str], *, timeout: float, stopped=None, text: bool = False, env=None) -> subprocess.CompletedProcess:
    """Cancel the isolated subprocess group, including Git transport helpers."""
    deadline = time.monotonic() + timeout
    remaining_timeout(1, deadline, stopped)
    job = None
    if os.name == "nt":
        from fbv3.common.windows_job import popen
        proc, job = popen(argv, text=text, env=env)
    else:
        proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=text,
                                env=env, start_new_session=True)
    failure, finished = None, False
    try:
        while True:
            if stopped is not None and stopped.is_set():
                raise TimeLimitReached("the operation was stopped")
            left = deadline - time.monotonic()
            if left <= 0:
                raise subprocess.TimeoutExpired(argv, timeout)
            try:
                stdout, stderr = proc.communicate(timeout=min(0.25, left))
                finished = True
                return subprocess.CompletedProcess(argv, proc.returncode, stdout, stderr)
            except subprocess.TimeoutExpired:
                pass
    except (TimeLimitReached, subprocess.TimeoutExpired) as exc:
        failure = exc
        raise
    finally:
        running = proc.poll() is None
        if job is not None:
            job.close()
        elif running or not finished:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        if running or failure is not None:
            stdout, stderr = proc.communicate()
            if failure is not None:
                failure.stdout, failure.stderr = stdout, stderr
