"""Language-neutral exploration rules.

Every language runs its own exploration loop with its own tools (LLVM or
JaCoCo coverage, libFuzzer or Jazzer, ...). What must not differ is when a harness
may give up its slot, how long the breaker rests between failed attempts, and
how the shared time is divided. Those rules live here and take plain numbers,
so no loop can drift from them. A new language provides a worker that follows
``LgWorker`` and calls these functions; the scheduler in ``run.py`` is unchanged.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

MAX_BREAKER_PAUSE_FACTOR = 10


class LgWorker(Protocol):
    """What the scheduler needs from the exploration of one harness."""

    def run(self) -> dict:
        """Explore until the deadline, a plateau handoff, or a stop; return the harness summary."""

    def extend_deadline(self, end: float) -> bool:
        """Take time that no waiting harness needs; True when the deadline moved."""


@dataclass(frozen=True)
class Plateau:
    """Measured state of one harness, in plain numbers."""
    breaker_no_progress: int  # consecutive measured breaker attempts without coverage gain
    flat_seconds: float  # time between the last coverage gain and the latest complete measurement
    measurement_age_seconds: float  # how long ago that measurement was taken
    measurement_complete: bool  # replay finished, nothing timed out or exited non-zero
    analysed_all: bool  # every queued and every reached function has a finished analysis
    work_pending: bool  # a hypothesis, PoC, repair, seed or measurement is still in flight


def breaker_pause(no_progress: int, rounds: int, interval_s: float) -> float:
    """Seconds the breaker rests before its next attempt.

    The breaker never stops. Below ``rounds`` failures it retries at once; past
    that it backs off linearly, up to ten measurement intervals.
    """
    if not rounds or no_progress < rounds:
        return 0.0
    return interval_s * min(no_progress - rounds + 1, MAX_BREAKER_PAUSE_FACTOR)


def plateaued(state: Plateau, *, rounds: int, stagnation_s: float, interval_s: float) -> bool:
    """True when a harness has measurably nothing left to find and its slot can be reused."""
    if not rounds or not stagnation_s or state.work_pending or not state.measurement_complete:
        return False
    return (state.breaker_no_progress >= rounds and state.analysed_all
            and state.flat_seconds >= stagnation_s
            and state.measurement_age_seconds <= interval_s + 5)


def share_seconds(end: float | None, now: float, turns: int, ceiling: float) -> float:
    """Time for the harness starting now: an equal share of what is left, capped by ``ceiling``."""
    if end is None:
        return float(ceiling)
    return min(float(ceiling), (end - now) / max(1, turns))
