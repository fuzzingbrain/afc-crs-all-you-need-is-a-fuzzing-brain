"""Resume a JVM campaign from an identified source and runtime bundle."""
from __future__ import annotations

import json
import time
from pathlib import Path

from fbv3.config import ConfigError, Task
from fbv3.jvm.evidence import bundle_manifest, recipe_artifacts_match, validate_recipe
from fbv3.provenance import source_fingerprint


def prepare(root: Path, row: dict, *, targets=None, overrides=(), output="", duration=None,
            budget=20, mode="", backend="", no_triage=False, restart=False) -> Task:
    from fbv3.cli import _apply_set, _budget_seconds, _select_backend
    from fbv3.config import resolve_task_paths
    data = json.loads(row["task"])
    source, group = root / "source", root / "lg/jvm"
    if not source.is_dir():
        raise ConfigError("the saved JVM source snapshot is missing")
    if targets and (set(targets) != {"jvm"} or restart):
        raise ConfigError("JVM resume accepts only --target jvm; --restart cannot select targets")
    initial, runtime = "", ""
    if not restart:
        try:
            recipe = validate_recipe(json.loads((group / "jvm-build.json").read_text()))
            saved = json.loads((group / "jvm-runtime.json").read_text())
            valid = (saved["recipe"] == recipe and saved["source_sha256"] == source_fingerprint(source)
                     and saved["files"] == bundle_manifest(group / "out/address")
                     and recipe_artifacts_match(group, recipe))
        except (OSError, ValueError, KeyError):
            valid = False
        if not valid:
            raise ConfigError("saved JVM build is missing or changed; use resume --restart to rebuild and review it")
        initial, runtime = str(group / "jvm-build.json"), str(group)
        data.setdefault("jvm", {})["image"] = saved["image"]
    else:
        candidates = sorted((root / "recipes").glob("*.json"), key=lambda p: p.stat().st_mtime_ns, reverse=True)
        for path in candidates:
            try:
                validate_recipe(json.loads(path.read_text()))
            except (OSError, ValueError):
                continue
            initial = str(path)
            break
    destination = Path(output).resolve() if output else root.with_name(root.name + "-continue-" + time.strftime("%Y%m%d-%H%M%S", time.gmtime()))
    if destination.is_relative_to(root):
        raise ConfigError("write the continuation outside the previous run directory")
    data.update(name=data["name"] + "-continued", parent_run_id=row["id"],
                parent_run_dir="" if restart else str(root), output=str(destination),
                source_dir=str(source), repository_submodules={}, prebuilt=[])
    data.setdefault("jvm", {}).update(initial_build=initial, initial_runtime=runtime)
    data.setdefault("integrate", {})["initial_build"] = ""
    data.setdefault("agents", {})["max_sessions"] = 1
    data.setdefault("limits", {})["wall_time_seconds"] = _budget_seconds(budget)
    data.setdefault("directed", {})["corpus_dirs"] = [str(p) for p in sorted((root / "shared/fuzz/jvm").glob("*/corpus")) if p.is_dir()]
    if duration is not None:
        data["directed"]["duration_seconds"] = duration
    if mode:
        data["directed"]["mode"] = mode
    if no_triage:
        data.setdefault("triage", {})["enabled"] = False
    if backend:
        _select_backend(data, backend)
    for item in overrides:
        _apply_set(data, item)
    import os
    if os.environ.get("FBV3_HOST_WORKSPACE"):
        from fbv3.container_cli import map_task_config
        data = map_task_config(data, os.environ["FBV3_HOST_WORKSPACE"], Path.cwd())
    else:
        data = resolve_task_paths(data, Path.cwd())
    return Task.from_dict(data)
