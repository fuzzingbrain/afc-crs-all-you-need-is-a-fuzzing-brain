"""One monotonic deadline for orchestrator operations and agent tools."""

from __future__ import annotations

import time


class BudgetExpired(RuntimeError):
    pass


def remaining_timeout(limit: int, deadline: float | None = None, stopped=None) -> int:
    remaining = deadline - time.monotonic() if deadline is not None else limit
    if (stopped is not None and stopped.is_set()) or remaining <= 0 or limit <= 0:
        raise BudgetExpired("the operation's wall-clock budget was exhausted")
    return min(limit, max(1, int(remaining)))


def pool_timeout(pool, limit: int) -> int:
    return remaining_timeout(limit, getattr(pool, "deadline", None), getattr(pool, "stopped", None))
