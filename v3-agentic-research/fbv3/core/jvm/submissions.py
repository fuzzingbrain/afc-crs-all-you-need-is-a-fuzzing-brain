"""Read complete, independently identifiable JVM finder submissions."""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import stat
from pathlib import Path

MAX_SUBMISSIONS_BYTES = 16 * 1024 * 1024


def read(path: Path) -> tuple[list[dict], dict]:
    if not path.exists():
        return [], {}
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_SUBMISSIONS_BYTES:
            raise ValueError("JVM finder submissions are not a bounded regular file")
        raw = stream.read(MAX_SUBMISSIONS_BYTES + 1)
    if len(raw) > MAX_SUBMISSIONS_BYTES:
        raise ValueError("JVM finder submissions grew beyond the size limit")
    rows, truncated = [], False
    lines = raw.splitlines(keepends=True)
    for index, line in enumerate(lines):
        if not line.strip():
            continue
        try:
            value = json.loads(line)
        except ValueError:
            if index == len(lines) - 1 and not line.endswith(b"\n"):
                truncated = True
                break
            raise ValueError("invalid complete JVM finder submission at line " + str(index + 1)) from None
        if not isinstance(value, dict):
            raise ValueError("JVM finder submission must be an object")
        rows.append(value)
    return rows, {"sha256": hashlib.sha256(raw).hexdigest(), "incomplete_tail": truncated}


def fields(value: dict, function: dict, *, require_identity: bool = True) -> dict:
    local_id = value.get("local_id", "")
    if ((require_identity or local_id) and (not isinstance(local_id, str)
            or not re.fullmatch(r"[0-9a-f]{12}", local_id))):
        raise ValueError("JVM finder submission has no valid local identity")
    score = value.get("finder_score", .5)
    if (isinstance(score, bool) or not isinstance(score, (float, int))
            or not math.isfinite(score) or not 0 <= score <= 1):
        raise ValueError("invalid JVM finder score")
    text = {key: value.get(key, "") for key in ("description", "important_controlflow", "sink_code")}
    if any(not isinstance(item, str) for item in text.values()) or type(value.get("sink_line", 0)) is not int:
        raise ValueError("invalid JVM finder evidence")
    return {"function_name": function["name"], "function_file": function["file"],
            **text, "finder_score": float(score), "sink_line": value.get("sink_line", 0)}
