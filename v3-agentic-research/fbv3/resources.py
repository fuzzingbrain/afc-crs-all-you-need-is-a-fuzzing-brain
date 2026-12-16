"""Resource profiles shared by native and portable FBv3 commands."""

from __future__ import annotations

import os
import logging
import subprocess
from contextlib import contextmanager

PROFILES = ("auto", "standard", "small")


def automatic() -> str:
    """Resolve an explicit automatic choice once, using the active engine."""
    from fbv3.commands import _effective_engine_resources
    from fbv3.sandbox import docker
    try:
        memory, cpus = _effective_engine_resources(docker.engine_info(timeout=10))
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
        logging.getLogger(__name__).info("Docker capacity is unavailable; using the small profile: %s", exc)
        return "small"
    return "small" if memory < 8 * 1024 ** 3 or cpus < 2 else "standard"


def selected(value: str | None = None) -> str:
    from fbv3.config import ConfigError
    name = value or os.environ.get("FBV3_RESOURCE_PROFILE", "standard")
    if name == "auto":
        return automatic()
    if name not in PROFILES:
        raise ConfigError("resource profile must be auto, standard, or small")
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
    caps = {
        "analysis": {"max_candidates": 4},
        "integrate": {"build_memory_mb": 1024, "build_cpus": 1.0},
        "harness": {"parallelism": 1, "smoke_parallelism": 1, "build_memory_mb": 1024, "build_cpus": 1.0},
        "discovery": {"max_targets": 1},
        "limits": {"ws_memory_mb": 768, "ws_cpus": 1.0, "ws_pids": 512},
        "directed": {"lg_parallelism": 1, "fuzzer_memory_mb": 768, "fuzzer_cpus": 1.0, "rss_limit_mb": 512,
            "global_fork": 1, "finder_slots": 1, "verifier_slots": 1,
            "poc_slots": 1, "fp_seed_slots": 1},
        "triage": {"memory_mb": 1024, "cpus": 1.0},
    }
    for section, values in caps.items():
        target = getattr(task, section)
        for key, limit in values.items():
            setattr(target, key, min(getattr(target, key), limit))


def command(args) -> int:
    import json
    from fbv3.commands import _effective_engine_resources
    from fbv3.config import Task
    from fbv3.sandbox import docker
    memory, cpus = _effective_engine_resources(docker.engine_info())
    limit_mb, limit_cpus = docker.effective_limits(4096, 2.0)
    defaults = Task(name="resources", project="resources", resource_profile=selected())
    apply(defaults)
    fuzzer_mb, fuzzer_cpus = docker.effective_limits(defaults.directed.fuzzer_memory_mb,
                                                    defaults.directed.fuzzer_cpus)
    value = {"profile": selected(), "available_memory_mb": memory // 1048576,
             "available_cpus": cpus, "container_memory_mb": limit_mb,
             "container_cpus": limit_cpus, "fuzzer_memory_mb": fuzzer_mb,
             "fuzzer_cpus": fuzzer_cpus,
             "fuzzer_rss_limit_mb": docker.fuzzer_rss_limit(fuzzer_mb, defaults.directed.rss_limit_mb,
                                                           defaults.directed.global_fork),
             "suggested_profile": "small" if memory < 8 * 1024 ** 3 or cpus < 2 else "standard"}
    if args.json:
        print(json.dumps(value, indent=2))
    else:
        print(f"Profile: {value['profile']}\nAvailable: {value['available_memory_mb']} MiB, {cpus:g} CPU\n"
              f"Job ceiling: {limit_mb} MiB, {limit_cpus:g} CPU\n"
              f"Fuzzer ceiling: {fuzzer_mb} MiB, {fuzzer_cpus:g} CPU; RSS {value['fuzzer_rss_limit_mb']} MiB\n"
              f"Suggested profile: {value['suggested_profile']}")
    return 0
