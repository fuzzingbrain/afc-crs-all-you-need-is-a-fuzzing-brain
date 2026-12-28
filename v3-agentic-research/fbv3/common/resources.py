"""Resource profiles shared by native and portable FBv3 commands."""

from __future__ import annotations

import os
import logging
import subprocess
from contextlib import contextmanager

PROFILES = ("auto", "standard", "small", "large")


def automatic() -> str:
    """Resolve an explicit automatic choice once, using the active engine."""
    from fbv3.commands import _effective_engine_resources
    from fbv3.common.sandbox import docker
    try:
        memory, cpus = _effective_engine_resources(docker.engine_info(timeout=10))
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
        logging.getLogger(__name__).info("Docker capacity is unavailable; using the small profile: %s", exc)
        return "small"
    return "small" if memory < 8 * 1024 ** 3 or cpus < 2 else "standard"


def selected(value: str | None = None) -> str:
    from fbv3.common.config import ConfigError
    name = value or os.environ.get("FBV3_RESOURCE_PROFILE", "standard")
    if name == "auto":
        return automatic()
    if name not in PROFILES:
        raise ConfigError("resource profile must be auto, standard, small, or large")
    return name


@contextmanager
def environment(value: str | None):
    if value is None and os.environ.get("FBV3_RESOURCE_PROFILE") == "auto":
        value = "auto"
    if value is None:
        yield
        return
    name = selected(value)
    old = os.environ.get("FBV3_RESOURCE_PROFILE")
    os.environ["FBV3_RESOURCE_PROFILE"] = name
    try:
        yield
    finally:
        if old is None:
            os.environ.pop("FBV3_RESOURCE_PROFILE", None)
        else:
            os.environ["FBV3_RESOURCE_PROFILE"] = old


def apply(task) -> None:
    """The small profile is a ceiling; keep any stricter task limits."""
    task.resource_profile = selected(task.resource_profile)
    if selected() != "small" and task.resource_profile != "small":
        return
    task.resource_profile = "small"
    if not task.max_agents:  # the user did not choose a number
        from fbv3.agent.agents import DEFINED
        task.agents.max_agents = min(task.agents.max_agents, DEFINED.max_agents["small"])
    caps = {
        "harness": {"parallelism": 1, "smoke_parallelism": 1, "build_memory_mb": 1024, "build_cpus": 1.0},
        "limits": {"ws_memory_mb": 768, "ws_cpus": 1.0, "ws_pids": 512},
        "directed": {"parallelism": 1, "fuzzer_memory_mb": 768, "fuzzer_cpus": 1.0, "rss_limit_mb": 512,
            "global_fork": 1},
        "triage": {"memory_mb": 1024, "cpus": 1.0},
    }
    for section, values in caps.items():
        target = getattr(task, section)
        for key, limit in values.items():
            setattr(target, key, min(getattr(target, key), limit))
    task.max_lgs = min(task.max_lgs, 1)

