"""Every way to reach a model, by the name the user picks with ``--backend``."""

from __future__ import annotations

from fbv3.llm.claude_code import Claude, ClaudeLocal
from fbv3.llm.cloud import Cloud
from fbv3.llm.codex import Codex
from fbv3.llm.local import Local

BACKENDS = {backend.name: backend for backend in (Claude(), Codex(), Local(), ClaudeLocal(), Cloud())}
OWN_AGENT = tuple(name for name, backend in BACKENDS.items() if backend.own_agent)
LOCAL_MODEL = tuple(name for name, backend in BACKENDS.items() if backend.on_this_machine)
SUBSCRIPTIONS = tuple(name for name in BACKENDS if name not in (*OWN_AGENT, *LOCAL_MODEL))


def check(name: str, agents, timeout: float) -> str:
    """One line about the model that will be used; raise when it cannot be."""
    return BACKENDS[name].check(agents, timeout)
