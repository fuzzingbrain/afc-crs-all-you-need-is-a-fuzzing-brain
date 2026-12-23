"""Share retained JVM hypotheses without silently merging distinct defects."""
from __future__ import annotations

from collections import Counter
from pathlib import Path

from fbv3.core.jvm.evidence import digest, save

FORMAT = "fbv3-jvm-hypothesis-history-v1"
FIELDS = ("id", "function_name", "function_file", "status", "finder_score", "score", "description",
          "important_controlflow", "sink_code", "sink_line", "evidence", "verification_notes", "poc_guidance",
          "crash_id", "created_at", "updated_at")


def snapshot(rows: list[dict], method: dict, runtime_sha256: str, path: Path, *, limit: int = 6) -> dict:
    complete = [{key: row.get(key) for key in FIELDS} for row in rows]
    save(path, {"format": FORMAT, "runtime_sha256": runtime_sha256, "hypotheses": complete})
    def owner(name):
        return (name or "").partition("(")[0].rpartition(".")[0]
    ranked = sorted(complete, key=lambda row: (
        row.get("function_file") != method.get("file"), owner(row.get("function_name")) != owner(method.get("name")),
        -float(row.get("score") if row.get("score") is not None else row.get("finder_score") or 0),
        -float(row.get("updated_at") or 0), row["id"]))
    selected = []
    for row in ranked[:limit]:
        item = {key: row[key] for key in ("id", "function_name", "function_file", "status", "finder_score", "score", "sink_line")}
        for key, maximum in (("description", 700), ("important_controlflow", 250), ("sink_code", 160), ("verification_notes", 500)):
            text = str(row.get(key) or "")
            item[key] = text[:maximum]
            if len(text) > maximum:
                item[key + "_truncated"] = True
        selected.append(item)
    return {"format": FORMAT, "runtime_sha256": runtime_sha256, "snapshot_sha256": digest(path),
            "path": "/ws/state/jvm-hypotheses.json", "total": len(complete),
            "by_status": dict(sorted(Counter(row["status"] for row in complete).items())),
            "hypotheses": selected, "omitted": len(complete) - len(selected)}
