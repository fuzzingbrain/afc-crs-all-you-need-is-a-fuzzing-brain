"""Carry independently checked positive replay evidence into a continuation."""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from pathlib import Path, PureWindowsPath

from fbv3.config import ConfigError
from fbv3.files import _sync_directory
from fbv3.jvm.evidence import digest, fault_format, save
from fbv3.jvm.replay import artifacts, complete, records, unused_log
from fbv3.jvm.seeding import _read


def _settings(task):
    return {"resource_profile": task.get("resource_profile", "standard"),
        "directed": {key: task.get("directed", {}).get(key) for key in
            ("per_input_timeout_s", "rss_limit_mb", "fuzzer_memory_mb", "fuzzer_cpus")},
        "triage": {key: task.get("triage", {}).get(key) for key in
            ("replay_attempts", "reproduce_timeout_s")}}


def restore(root: Path, campaign: Path, task, runtime: dict) -> list[str]:
    """Reuse stable positive observations, never a prior security verdict."""
    parent = Path(task.parent_run_dir).resolve()
    try:
        from fbv3.jvm.recovery import accepted_campaign
        with sqlite3.connect((parent / "fbv3.sqlite").as_uri() + "?mode=ro", uri=True) as db:
            row = db.execute("SELECT id,status,task FROM runs ORDER BY started_at DESC LIMIT 1").fetchone()
        if (not row or row[0] != task.parent_run_id or row[1] == "running"
                or _settings(json.loads(row[2])) != _settings(task.to_dict())):
            return []
        accepted = accepted_campaign(parent)
        identity = hashlib.sha256(json.dumps(runtime, sort_keys=True).encode()).hexdigest()
        if not accepted or accepted[2] != identity:
            return []
        previous = accepted[0]
        source = _read(parent, previous / "findings.json", 16 * 1024 * 1024)
        candidates = json.loads(source)
        if not isinstance(candidates, list):
            return []
        old_inputs, inputs = artifacts(previous), artifacts(campaign)
        saved = {item["input_sha256"]: item for item in records(campaign)
                 if isinstance(item, dict) and isinstance(item.get("input_sha256"), str)}
        restored = []
        for item in candidates:
            if not isinstance(item, dict):
                continue
            sha = item.get("input_sha256")
            if (not isinstance(sha, str) or sha not in inputs or sha not in old_inputs or sha in saved
                    or item.get("stable_replay") is not True
                    or item.get("input") != str(old_inputs[sha].relative_to(parent))
                    or not isinstance(item.get("replays"), list)
                    or len(item["replays"]) != task.triage.replay_attempts):
                continue
            logs = []
            try:
                for record in item["replays"]:
                    name = record["path"]
                    if (not isinstance(name, str) or name in ("", ".", "..")
                            or Path(name).name != name or PureWindowsPath(name).name != name):
                        raise ValueError("invalid retained replay name")
                    raw = _read(parent, previous / name, 32 * 1024 * 1024)
                    if hashlib.sha256(raw).hexdigest() != record["sha256"]:
                        raise ValueError("retained replay changed")
                    logs.append((record, raw))
            except (OSError, ValueError, TypeError, KeyError):
                continue
            if not complete(item, previous, task.triage.replay_attempts,
                            runtime["recipe"]["target_class"], fault_format(runtime["recipe"])):
                continue
            copied = []
            for index, (record, raw) in enumerate(logs):
                name = unused_log(campaign, sha, "continued-" + str(index))
                with (campaign / name).open("xb") as stream:
                    stream.write(raw)
                    stream.flush()
                    os.fsync(stream.fileno())
                copied.append({**record, "path": name})
            _sync_directory(campaign)
            transferred = {**item, "input": str(inputs[sha].relative_to(root)), "replays": copied,
                "status": "needs_review", "reportable": False,
                "blockers": ["independent production reproduction", "security impact", "upstream status"],
                "continued_replay": {"run_id": task.parent_run_id, "runtime_sha256": identity,
                    "findings_sha256": hashlib.sha256(source).hexdigest()}}
            if (digest(inputs[sha]) == sha and complete(transferred, campaign, task.triage.replay_attempts,
                    runtime["recipe"]["target_class"], fault_format(runtime["recipe"]))):
                saved[sha] = transferred
                restored.append(sha)
        if restored:
            save(campaign / "findings.json", list(saved.values()))
        return restored
    except (OSError, ValueError, TypeError, KeyError, AttributeError, sqlite3.Error, ConfigError):
        return []
