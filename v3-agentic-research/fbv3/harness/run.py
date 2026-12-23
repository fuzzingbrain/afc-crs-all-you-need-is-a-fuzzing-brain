"""Run the harness stage for a task: the same flow, with the toolchain of its language."""

from __future__ import annotations

import logging
import threading
import time

from fbv3.harness.agents import HarnessAgents
from fbv3.harness.model import Harness
from fbv3.harness.stage import HarnessStage

logger = logging.getLogger(__name__)


def directed_reserve(task, store, deadline: float) -> float:
    """Once a harness is finished, keep part of the remaining time for directed work."""
    remaining = max(0.0, deadline - time.monotonic())
    triage = task.triage.reserve_seconds if task.triage.enabled else 0
    reserve = min(remaining / 2, task.directed.duration_seconds + triage)
    store.emit("harness_budget", available_seconds=round(remaining - reserve, 2),
               directed_reserve_seconds=round(reserve, 2))
    logger.info("harness budget: %.0fs available; %.0fs reserved for directed", remaining - reserve, reserve)
    return deadline - reserve


def write_harnesses(task, store, pool, ws, harnesses: list[Harness], toolchain, *, run_id: str) -> list[Harness]:
    from fbv3.triage import harness_faults
    agents = HarnessAgents(task, store, pool, ws, toolchain, run_id=run_id, deadline=pool.deadline)
    lock, reserved = threading.Lock(), []

    def accepted(stage):
        with lock:
            if reserved or pool.deadline is None or "directed" not in task.stages:
                return
            reserved.append(directed_reserve(task, store, pool.deadline))
            stage.deadline = agents.deadline = toolchain.deadline = reserved[0]

    return HarnessStage(task.harness, store, agents, toolchain, deadline=pool.deadline, stopped=pool.stopped,
                        faults=lambda harness: harness_faults(store, harness), accepted=accepted).run(harnesses)
