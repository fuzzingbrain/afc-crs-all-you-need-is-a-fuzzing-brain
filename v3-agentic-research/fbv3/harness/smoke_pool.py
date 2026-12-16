"""Run several harness smoke fuzzes at once without exhausting the machine's memory.

One smoke is a libFuzzer run of ``harness.smoke_seconds`` that cannot be shortened:
the gate waits the full time. Run one after another, twenty harnesses cost an hour
of an idle machine. They are independent, so they run together, with two limits:

* each runs in its own container with its own memory cap, so a runaway harness is
  killed alone and cannot take another smoke, or the shared workspace, with it;
* a new one starts only while the memory budget and the memory the host reports
  as available both have room for its cap.

A container cap is a ceiling, not a reservation. The budget therefore counts
caps, which is the conservative reading, and the host check reads what is free
right now, which catches the rest of the machine's load.
"""

from __future__ import annotations

import logging
import math
import os
import threading
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Callable

from fbv3.sandbox import docker

logger = logging.getLogger(__name__)
HOST_SHARE = 0.5  # of the memory the host can give, at most this much for smoke runs
MARGIN_MB = 2048  # kept free for the host and for everything else running
POLL_S = 2.0


def host_available_mb() -> int | None:
    """What the kernel says can be allocated now; None where that cannot be read."""
    try:
        with open("/proc/meminfo") as stream:
            for line in stream:
                if line.startswith("MemAvailable:"):
                    return int(line.split()[1]) // 1024
    except (OSError, ValueError, IndexError):
        pass
    return None


def engine_memory_mb() -> int | None:
    try:
        return int(docker.engine_info(timeout=15)["memory_bytes"]) // 1048576
    except (RuntimeError, ValueError, KeyError, TypeError, OSError):
        return None


@dataclass(frozen=True)
class SmokePlan:
    slots: int  # smokes that may run at once
    cap_mb: int  # memory cap of each smoke container
    cpus: float
    budget_mb: int  # total the running smokes' caps may add up to
    limited_by: str  # what set ``slots``: parallelism | targets | memory | cpus


def plan(task, count: int, *, available_mb: Callable[[], int | None] = host_available_mb,
         engine_mb: Callable[[], int | None] = engine_memory_mb) -> SmokePlan:
    """How many of ``count`` smokes may run together on this machine."""
    hc = task.harness
    requested = max(64, int(task.directed.rss_limit_mb))
    # docker.rss_limit gives a process three quarters of its container, so this cap
    # leaves each smoke the same RSS limit it has when it runs alone.
    cap_mb, cpus = docker.effective_limits(math.ceil(requested / 0.75), float(task.directed.fuzzer_cpus))
    if hc.smoke_memory_mb > 0:
        budget = int(hc.smoke_memory_mb)
    else:
        known = [value for value in (available_mb(), engine_mb()) if value]
        budget = int(min(known) * HOST_SHARE) if known else cap_mb
    by_memory = max(1, budget // cap_mb)
    by_cpu = max(1, int((os.cpu_count() or 1) // max(cpus, 0.01)))
    limits = {"parallelism": max(1, hc.smoke_parallelism), "targets": max(1, count),
              "memory": by_memory, "cpus": by_cpu}
    reason = min(limits, key=lambda name: limits[name])
    return SmokePlan(slots=limits[reason], cap_mb=cap_mb, cpus=cpus, budget_mb=budget, limited_by=reason)


class Admission:
    """Lets a smoke start only while the budget and the host both have room for it."""

    def __init__(self, smoke_plan: SmokePlan, *, stopped=None,
                 available_mb: Callable[[], int | None] = host_available_mb, margin_mb: int = MARGIN_MB):
        self.plan, self.stopped = smoke_plan, stopped
        self.available_mb, self.margin_mb = available_mb, margin_mb
        self._running_mb = 0
        self._cond = threading.Condition()
        self.waited = 0

    def _room(self) -> bool:
        if self._running_mb == 0:
            return True  # something must always be allowed to run, or nothing finishes
        if self._running_mb + self.plan.cap_mb > self.plan.budget_mb:
            return False
        free = self.available_mb()
        return free is None or free >= self.plan.cap_mb + self.margin_mb

    @contextmanager
    def slot(self):
        with self._cond:
            waiting = False
            while not self._room():
                if self.stopped is not None and self.stopped.is_set():
                    break
                waiting = True
                self._cond.wait(POLL_S)
            self.waited += waiting
            self._running_mb += self.plan.cap_mb
        try:
            yield
        finally:
            with self._cond:
                self._running_mb -= self.plan.cap_mb
                self._cond.notify_all()

    @property
    def running_mb(self) -> int:
        with self._cond:
            return self._running_mb


def container_runner(ws, smoke_plan: SmokePlan, *, run_id: str, env: dict, pids: int, stopped=None,
                     deadline: float | None = None):
    """``run(script, timeout) -> (exit_code, output)`` in a fresh container of the workspace image."""
    from fbv3.budget import BudgetExpired, remaining_timeout
    inspected = docker.run(["docker", "inspect", "--format", "{{.Image}}", ws.container], timeout=15)
    image = inspected.stdout.decode().strip()
    if inspected.returncode or not image:
        raise RuntimeError("could not identify the workspace image: " +
                           inspected.stderr.decode(errors="replace")[-300:])
    root = ws.root

    def run(script: str, timeout: int) -> tuple[int, str]:
        try:
            limit = remaining_timeout(timeout, deadline)
        except BudgetExpired:
            return 124, "[timeout: workspace budget exhausted]"
        command = ["docker", "run", "--rm", "--pull", "never", "--network", "none", "--entrypoint", "bash",
                   *docker.label_args(run_id, "smoke"), "--user", docker.uid_gid(), "-e", "HOME=/tmp",
                   *[arg for key, value in env.items() for arg in ("-e", f"{key}={value}")], "-w", "/ws",
                   *docker.resource_args(smoke_plan.cap_mb, smoke_plan.cpus, pids), *docker.sanitizer_args(),
                   *docker.bind_mount(root, "/ws", "ro"), *docker.bind_mount(root / "logs", "/ws/logs", "rw"),
                   *docker.bind_mount(root / "src", "/src", "ro"),
                   *[arg for host, cpath, mode in getattr(ws, "extra_mounts", ()) for arg in docker.bind_mount(host, cpath, mode)],
                   image, "-lc", script]
        result = docker.run_container(command, timeout=limit, stopped=stopped)
        return result.returncode, (result.stdout + result.stderr).decode("utf-8", "replace")

    return run
