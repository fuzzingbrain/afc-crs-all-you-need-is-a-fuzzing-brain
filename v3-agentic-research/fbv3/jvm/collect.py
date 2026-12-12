"""Collect a saved Jazzer campaign without starting a model session."""
from __future__ import annotations

import json
import re
import shutil
import time
from pathlib import Path

from fbv3 import report
from fbv3.budget import BudgetExpired, remaining_timeout
from fbv3.config import ConfigError
from fbv3.jvm.evidence import digest, save
from fbv3.jvm.recovery import accepted_campaign, publish_campaign, recover_progress
from fbv3.jvm.replay import artifacts, replay
from fbv3.sandbox import docker


def _restore_inputs(root, campaign):
    path = root / "results/jvm/inputs.json"
    if not path.is_file():
        return
    known = artifacts(campaign)
    for row in json.loads(path.read_text()):
        sha, kind = row.get("sha256", ""), row.get("kind", "")
        if (not re.fullmatch(r"[0-9a-f]{64}", sha) or kind not in ("crash", "timeout", "oom", "leak", "slow")
                or row.get("path") != "raw-inputs/" + sha):
            raise ConfigError("invalid saved JVM raw input")
        saved = root / "results/jvm/raw-inputs" / sha
        if saved.is_symlink() or not saved.is_file() or digest(saved) != sha:
            raise ConfigError("saved JVM raw input changed: " + sha)
        if sha not in known:
            destination = campaign / "crashes" / (kind + "-" + sha)
            shutil.copyfile(saved, destination)
            known[sha] = destination


def collect(root, store, task, old, *, deadline, stopped, workers, retry_all, operation):
    from fbv3.operations import progress
    from fbv3.policy_cli import refresh_report
    from fbv3.triage import package_pending, preserve_environment, resolve_image
    store._x("INSERT OR REPLACE INTO run_metadata (key,value) VALUES ('finalization_state','pending')")
    resolved = accepted_campaign(root)
    if resolved is None:
        raise ConfigError("no accepted JVM runtime to replay; resume --restart to finish building")
    campaign, runtime, _ = resolved
    _restore_inputs(root, campaign)
    try:
        image = resolve_image({"id": runtime["image"], "reference": runtime["image"]}, runtime["image"],
                              deadline=deadline)["reference"]
    except BudgetExpired:
        image = ""
    build = root / "lg/jvm/out/address"
    def execute(args, name, timeout):
        if not image:
            raise BudgetExpired("JVM image resolution exceeded the collection budget")
        result = docker.run_container(["docker", "run", "--rm", *docker.label_args(store.run_id, "jvm-collect"),
            "--user", docker.uid_gid(), "-e", "HOME=/tmp", "--network", "none", "--entrypoint", "/out/fbv3-jvm",
            "-w", "/campaign", *docker.resource_args(task.directed.fuzzer_memory_mb, task.directed.fuzzer_cpus),
            *docker.bind_mount(build, "/out", "ro"), *docker.bind_mount(campaign, "/campaign"), image,
            "-use_value_profile=1", f"-timeout={task.directed.per_input_timeout_s}",
            f"-rss_limit_mb={task.directed.rss_limit_mb}", *args],
            timeout=remaining_timeout(timeout, deadline, stopped), stopped=stopped)
        (campaign / name).write_bytes(result.stdout + result.stderr)
        return result
    def updated(attempted, replayed, total):
        value = {"phase": "replay", "target": "jvm", "total": total, "attempted": attempted,
                 "replayed": replayed, "remaining": total - replayed, "workers": workers}
        progress(store, operation, value)
        store.emit("crash_collection_progress", **value)
    result = replay(root, campaign, runtime["recipe"], store, execute,
        attempts=task.triage.replay_attempts, timeout_s=task.triage.reproduce_timeout_s,
        deadline=deadline, stopped=stopped, workers=workers, retry_all=retry_all, on_progress=updated)
    publish_campaign(root, campaign)
    previous = next((g for g in old.get("logic_groups", []) if g.get("lg") == "jvm"), {})
    group = recover_progress(root, store, previous=previous)
    for field in ("status", "stage_status"):
        if field in previous:
            group[field] = previous[field]
    groups = [g for g in old.get("logic_groups", []) if g.get("lg") != "jvm"] + [group]
    context_rows = store._rows("SELECT value FROM run_metadata WHERE key='finalization_context'")
    context = json.loads(context_rows[0]["value"]) if context_rows else {"stages": old.get("stages", [])}
    context["logic_groups"] = groups
    store._x("INSERT OR REPLACE INTO run_metadata (key,value) VALUES ('finalization_context',?)", (json.dumps(context),))
    measured_path = root / "results/jvm.json"
    measured = json.loads(measured_path.read_text())
    measured["findings"] = result["records"]
    save(measured_path, measured)
    preserve_environment(task, root, root / "source")
    packaged = package_pending(task, store, root, root / "source", logic_groups=groups)
    exhausted = time.monotonic() >= deadline
    status = ("cancelled" if stopped.is_set() else "budget_exhausted" if exhausted
              else "incomplete" if result["pending"] else "completed")
    refresh_report(store, root, packaged=report.package(store, root), logic_groups=groups,
        operation={"kind": "collect-crashes", "status": status, "running": False})
    response = {"run_id": store.run_id, "attempted": result["attempted"], "replayed": result["replayed"],
        "pending": result["pending"], "deferred": result["attempted"] - result["replayed"], "workers": workers,
        "new_findings": packaged, "budget_exhausted": exhausted, "cancelled": stopped.is_set(), "directory": str(root)}
    store.emit("crash_collection", **response)
    return response, status
