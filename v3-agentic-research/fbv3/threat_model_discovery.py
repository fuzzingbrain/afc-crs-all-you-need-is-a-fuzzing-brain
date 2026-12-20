"""threat_model_discovery: the entries worth exploring in this run.

The task's ``lgs`` are kept exactly as written. Otherwise the configured method
chooses them; lg_discovery is the only one. Either way the LGs are written to
results/threat_model/lgs.json and back into ``task.lgs``, so a continuation
reuses them, and each becomes one harness ``Target``. A run without an LG stops
here: no other stage picks an entry instead.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from fbv3.config import Target
from fbv3.files import atomic_text


def _directory(name: str, taken: set[str]) -> str:
    base = re.sub(r"[^A-Za-z0-9_.-]+", "_", name).strip("_.")[:56] or "lg"
    slug, number = base, 2
    while slug.casefold() in taken:
        slug, number = f"{base}_{number}", number + 1
    taken.add(slug.casefold())
    return slug


def targets(task) -> list[Target]:
    """One harness Target per LG; a directory name already taken gets a suffix."""
    taken = {p.name.casefold() for p in task.prebuilt}
    out = []
    for lg in task.lgs:
        entries = lg["entry_functions"]
        lines = [lg["description"], "", "Logic group: " + lg["name"],
                 "Entry functions (call them together in one harness): " + ", ".join(entries)]
        if lg["core_functions"]:
            lines.append("Core functions: " + ", ".join(lg["core_functions"]))
        if lg["related_file_paths"]:
            lines += ["Related files:"] + [f"- /src/{path}: {role}" for path, role in lg["related_file_paths"].items()]
        out.append(Target(function=entries[0], description="\n".join(lines).strip(), entries=tuple(entries[1:]),
                          name=_directory(lg["name"], taken)))
    return out


def run(task, store, pool, workspace, *, run_id: str, run_dir: Path) -> dict:
    """Settle ``task.lgs``; the result carries ``status``, ``end_reason``, ``lgs`` and ``targets``."""
    if task.lgs:
        result = {"status": "completed", "end_reason": "", "source": "lgs", "lgs": list(task.lgs)}
    else:
        from fbv3 import lg_discovery
        result = {**lg_discovery.run(task, store, pool, workspace, run_id=run_id, run_dir=run_dir),
                  "source": "lg_discovery"}
        task.lgs = list(result["lgs"])
    result["targets"] = targets(task)
    destination = Path(run_dir) / "results/threat_model"
    destination.mkdir(parents=True, exist_ok=True)
    atomic_text(destination / "lgs.json", json.dumps({
        "project": task.project, "method": task.threat_model_discovery.method, "source": result["source"],
        "status": result["status"], "end_reason": result["end_reason"],
        "lgs": [{**lg, "lg": t.name} for lg, t in zip(task.lgs, result["targets"])],
    }, indent=2, ensure_ascii=False) + "\n")
    store.emit("threat_model_discovery", source=result["source"], lgs=[t.name for t in result["targets"]])
    return result
