"""threat_model_discovery: the entries worth exploring in this run.

The task's ``lgs`` are kept exactly as written. Otherwise the configured method
chooses them; lg_discovery is the only one. Either way the LGs are written to
results/threat_model/lgs.json and back into ``task.lgs``, so a continuation
reuses them, and each gets one ``Harness``. A run without an LG stops
here: no other stage picks an entry instead.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from fbv3.files import atomic_text
from fbv3.harness.model import Harness, LogicGroup


def _directory(name: str, taken: set[str]) -> str:
    base = re.sub(r"[^A-Za-z0-9_.-]+", "_", name).strip("_.")[:56] or "lg"
    slug, number = base, 2
    while slug.casefold() in taken:
        slug, number = f"{base}_{number}", number + 1
    taken.add(slug.casefold())
    return slug


def harnesses(task) -> list[Harness]:
    """One pending Harness per LG; a directory name already taken gets a suffix."""
    taken = {p.name.casefold() for p in task.prebuilt}
    return [Harness(_directory(lg["name"], taken), LogicGroup.from_dict(lg), sanitizer=task.directed.sanitizer)
            for lg in task.lgs]


def run(task, store, pool, workspace, *, run_id: str, run_dir: Path) -> dict:
    """Settle ``task.lgs``; the result carries ``status``, ``end_reason``, ``lgs`` and ``harnesses``."""
    if task.lgs:
        result = {"status": "completed", "end_reason": "", "source": "lgs", "lgs": list(task.lgs)}
    else:
        from fbv3 import lg_discovery
        result = {**lg_discovery.run(task, store, pool, workspace, run_id=run_id, run_dir=run_dir),
                  "source": "lg_discovery"}
        task.lgs = list(result["lgs"])
    result["harnesses"] = harnesses(task)
    destination = Path(run_dir) / "results/threat_model"
    destination.mkdir(parents=True, exist_ok=True)
    atomic_text(destination / "lgs.json", json.dumps({
        "project": task.project, "method": task.threat_model_discovery.method, "source": result["source"],
        "status": result["status"], "end_reason": result["end_reason"],
        "lgs": [{**lg, "harness": h.name} for lg, h in zip(task.lgs, result["harnesses"])],
    }, indent=2, ensure_ascii=False) + "\n")
    store.emit("threat_model_discovery", source=result["source"], lgs=[h.name for h in result["harnesses"]])
    return result
