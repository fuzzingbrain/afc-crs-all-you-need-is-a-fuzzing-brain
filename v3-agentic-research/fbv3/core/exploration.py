"""Language-neutral exploration rules.

Every language runs its own exploration loop with its own tools (LLVM or
JaCoCo coverage, libFuzzer or Jazzer, ...). What must not differ is when a harness
may give up its slot, when breaker starts, and
how the shared time is divided. Those rules live here and take plain numbers,
so no loop can drift from them. A new language provides a worker that follows
``LgWorker`` and calls these functions; the scheduler in ``run.py`` is unchanged.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from fbv3.llm.routing import LOCAL_MODEL
from fbv3.common import constants

MIN_SESSION_SECONDS = 40.0  # below this a session cannot reach its first submit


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


class GrowthWatch:
    """Tells when fuzzing alone no longer gets further, which is when breaker is worth its price.

    After many rounds of breaker without new code, the next ones come ever more rarely, until there is new code."""

    def __init__(self):
        self._samples: list[tuple[float, int]] = []  # (when, covered branches)
        self._grown = True  # new code since the last round of breaker
        self._fruitless = 0  # rounds of breaker in a row without new code
        self._wait_until = 0.0

    def measured(self, branches: int, now: float) -> None:
        if self._samples and branches > self._samples[-1][1]:
            self._grown, self._fruitless, self._wait_until = True, 0, 0.0
        self._samples.append((now, branches))
        old = [when for when, _ in self._samples if now - when >= constants.BREAKER_STALL_SECONDS]
        self._samples = [sample for sample in self._samples if not old or sample[0] >= old[-1]]

    def restart(self, now: float) -> None:
        """Fuzzing gets the whole time again, from what is covered now."""
        self._samples = [(now, branches) for _, branches in self._samples[-1:]]
        self._fruitless = 0 if self._grown else self._fruitless + 1
        self._grown = False
        if (extra := self._fruitless - constants.BREAKER_PATIENT_ROUNDS) > 0:
            self._wait_until = now + constants.BREAKER_STALL_SECONDS * 2 ** extra

    def stalled(self) -> bool:
        if not self._samples:
            return False
        (start, before), (end, after) = self._samples[0], self._samples[-1]
        return (end >= self._wait_until and end - start >= constants.BREAKER_STALL_SECONDS
                and (after == before or after - before < before * constants.BREAKER_STALL_GROWTH))


def plateaued(state: Plateau, *, rounds: int, stagnation_s: float, interval_s: float) -> bool:
    """True when a harness has measurably nothing left to find and its slot can be reused."""
    if not rounds or not stagnation_s or state.work_pending or not state.measurement_complete:
        return False
    return (state.breaker_no_progress >= rounds and state.analysed_all
            and state.flat_seconds >= stagnation_s
            and state.measurement_age_seconds <= interval_s + 5)


def session_seconds(role, stage_seconds: float) -> float:
    """How long one session of this role may run in a stage this long.

    The timeout of agents.yaml is written for a full-length stage. In a short
    one a single session could spend everything, and nothing that follows it
    would start at all. SESSION_SHARE leaves room for the rest.
    """
    allowance = stage_seconds * constants.SESSION_SHARE
    if role.backend in LOCAL_MODEL:
        # CPU inference can spend a minute just reading the first prompt.
        # Give a short local hunt one useful analysis instead of repeatedly
        # cutting off two unfinished sessions. Longer hunts retain the
        # ordinary share, and every session still obeys the stage deadline.
        allowance = max(allowance, min(300.0, stage_seconds * 0.8))
    return min(float(role.timeout_s), max(MIN_SESSION_SECONDS, allowance))


def share_seconds(end: float | None, now: float, turns: int, ceiling: float) -> float:
    """Time for the harness starting now: an equal share of what is left, capped by ``ceiling``."""
    if end is None:
        return float(ceiling)
    return min(float(ceiling), (end - now) / max(1, turns))
