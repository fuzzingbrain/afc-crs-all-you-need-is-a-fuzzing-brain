"""One monotonic deadline for orchestrator operations and agent tools."""

from __future__ import annotations

import time
import os
import signal
import subprocess


class BudgetExpired(RuntimeError):
    pass


class StageIncomplete(RuntimeError):
    """A stage could not produce what the next one needs; the work done so far is kept."""


class ProviderRefusal(BudgetExpired):
    """The provider declined security work; the whole operation must stop."""

    def __init__(self, detail: dict):
        self.detail = detail
        super().__init__(f"provider security refusal: {detail['backend']} / {detail['role']}")


def remaining_timeout(limit: int, deadline: float | None = None, stopped=None) -> int:
    remaining = deadline - time.monotonic() if deadline is not None else limit
    if (stopped is not None and stopped.is_set()) or remaining <= 0 or limit <= 0:
        raise BudgetExpired("the operation's wall-clock budget was exhausted")
    return min(limit, max(1, int(remaining)))


def pool_timeout(pool, limit: int) -> int:
    return remaining_timeout(limit, getattr(pool, "deadline", None), getattr(pool, "stopped", None))


def run_process(argv: list[str], *, timeout: float, stopped=None, text: bool = False, env=None) -> subprocess.CompletedProcess:
    """Cancel the isolated subprocess group, including Git transport helpers."""
    deadline = time.monotonic() + timeout
    remaining_timeout(1, deadline, stopped)
    job = None
    if os.name == "nt":
        from fbv3.windows_job import popen
        proc, job = popen(argv, text=text, env=env)
    else:
        proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=text,
                                env=env, start_new_session=True)
    failure, finished = None, False
    try:
        while True:
            if stopped is not None and stopped.is_set():
                raise BudgetExpired("the operation was stopped")
            left = deadline - time.monotonic()
            if left <= 0:
                raise subprocess.TimeoutExpired(argv, timeout)
            try:
                stdout, stderr = proc.communicate(timeout=min(0.25, left))
                finished = True
                return subprocess.CompletedProcess(argv, proc.returncode, stdout, stderr)
            except subprocess.TimeoutExpired:
                pass
    except (BudgetExpired, subprocess.TimeoutExpired) as exc:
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
