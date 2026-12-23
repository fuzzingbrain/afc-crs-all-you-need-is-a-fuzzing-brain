"""Identify live CLI work before replacing a portable toolbox."""

from __future__ import annotations

import json
import os
import time
import uuid
from contextlib import contextmanager
from pathlib import Path

from fbv3.common.files import atomic_text
from fbv3.agent.process import identity, owner_state


def directory() -> Path:
    return Path.home() / ".local/state/fbv3/commands"


@contextmanager
def track(command: str):
    root = directory()
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = root / (uuid.uuid4().hex + ".json")
    atomic_text(path, json.dumps({"command": command, "owner": identity(os.getpid()), "started_at": time.time()}))
    try:
        yield
    finally:
        path.unlink(missing_ok=True)


def active() -> list[dict]:
    result = []
    for path in sorted(directory().glob("*.json")):
        try:
            value = json.loads(path.read_text(encoding="utf-8"))
            if owner_state(value.get("owner") or {}) == "owned":
                result.append({"command": value["command"], "pid": value["owner"]["pid"],
                               "elapsed_seconds": round(max(0, time.time() - value["started_at"]), 1)})
            else:
                path.unlink(missing_ok=True)
        except (OSError, ValueError, TypeError, KeyError):
            continue
    return result
