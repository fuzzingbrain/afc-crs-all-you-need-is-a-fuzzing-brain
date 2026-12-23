"""Evidence that a finder finished the function it was assigned."""

from __future__ import annotations

import json
from pathlib import Path


def validate(status: str, evidence: str, citations: list[str], remaining: str,
             source: Path, function: dict, *, harness: Path | None = None) -> dict:
    from fbv3.common.citations import source_citation
    if status not in ("complete", "incomplete"):
        raise ValueError("status must be complete or incomplete")
    if not evidence.strip():
        raise ValueError("describe the memory operations and control flow actually examined")
    if status == "complete" and not citations:
        raise ValueError("a complete assessment needs source citations")
    if status == "complete" and remaining.strip():
        raise ValueError('remaining must be "" for complete; use incomplete if assigned-function work remains, '
                         'or put optional follow-up observations in evidence')
    if status == "incomplete" and not remaining.strip():
        raise ValueError("an incomplete assessment must explain the remaining work")
    if not isinstance(citations, list) or any(not isinstance(item, str) for item in citations):
        raise ValueError("citations must be a list of source locations")
    def checked(item):
        if item.startswith("/ws/harness/") and harness is not None:
            return "/ws/harness/" + source_citation(harness, item.removeprefix("/ws/harness/"))[0]
        return source_citation(source, item)[0]
    locations = list(dict.fromkeys(checked(item) for item in citations))
    if not function.get("name"):
        raise ValueError("the session has no assigned function")
    if status == "complete" and function.get("file") and function.get("start_line", 0) > 0:
        first = int(function["start_line"])
        last = max(first, int(function.get("end_line") or first))
        target = source_citation(source, f"{function['file']}:{first}")[0].rsplit(":", 1)[0]
        def covers_target(location):
            name, lines = location.rsplit(":", 1)
            bounds = [int(item) for item in lines.split("-")]
            return name == target and bounds[0] <= last and bounds[-1] >= first
        if not any(covers_target(location) for location in locations):
            raise ValueError("cite at least one inspected location in the assigned function")
    return {"version": 1, "status": status, "function": function.get("name", ""),
            "file": function.get("file", ""), "evidence": evidence.strip(),
            "citations": locations, "remaining": remaining.strip()}


def read(path: Path, *, function: str = "") -> dict:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
        if (value.get("version") != 1 or value.get("status") not in ("complete", "incomplete")
                or not isinstance(value.get("function"), str) or not value["function"].strip()
                or not isinstance(value.get("evidence"), str) or not value["evidence"].strip()
                or not isinstance(value.get("citations"), list)
                or any(not isinstance(item, str) or not item for item in value["citations"])
                or (function and value.get("function") != function)):
            return {}
        if value["status"] == "complete" and (not value.get("citations") or value.get("remaining")):
            return {}
        return value
    except (OSError, ValueError, AttributeError):
        return {}
