"""Finished harnesses for tests that start after the harness stage."""

import threading
from pathlib import Path

from fbv3.harness.model import ACCEPTED, Harness


def finished(name="fuzz", binary="fuzz", runtime="/out", *, coverage="", sources=(), root="", entries=(), about="",
             sanitizer="address", corpus=(), recipe="", versions=1,
             image="img", build_image="") -> Harness:
    harness = Harness(name, status=ACCEPTED, sanitizer=sanitizer, about=about, entry_names=tuple(entries))
    sources = [str(s) for s in sources]
    for _ in range(versions):
        harness.add_version(
            path=Path(sources[0]).name if sources else "", binary=binary, qualified=True, recipe=str(recipe),
            source_path=sources[0] if sources else "", extra_sources=sources[1:], source_root=str(root) if root else "",
            builds={sanitizer: str(runtime), **({"coverage": str(coverage)} if coverage else {})},
            corpus_dirs=[str(d) for d in corpus], image=image, build_image=build_image)
    harness.last_good_build = versions
    return harness


class PoolState:
    """What a stage asks a pool besides running an agent: whether any may still run."""
    deadline, over_reason = None, ""

    def __init__(self, stopped=None, deadline=None):
        self.stopped, self.agents_over = stopped or threading.Event(), threading.Event()
        self.deadline = deadline

    @property
    def over(self) -> bool:
        return self.stopped.is_set() or self.agents_over.is_set()
