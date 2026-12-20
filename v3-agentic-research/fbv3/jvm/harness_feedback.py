"""Carry checked harness defects into a same-source JVM continuation or rebuild."""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from pathlib import Path

from fbv3.files import atomic_bytes
from fbv3.jvm.evidence import MAX_INPUT, fault_format, save
from fbv3.jvm.seeding import _inside, _read

FORMAT = "fbv3-jvm-harness-feedback-v1"


def _inherit(result, task, source_sha256, workspace, seen, history_limit):
    ancestor, ancestor_id = task.get("parent_run_dir"), task.get("parent_run_id")
    if isinstance(ancestor, str) and ancestor and isinstance(ancestor_id, str) and ancestor_id and len(result["issues"]) < 16:
        prior = _previous(Path(ancestor), ancestor_id, source_sha256, workspace, seen, history_limit)
        present = {(row["runtime_sha256"], row["input_sha256"], row["finding_id"]) for row in result["issues"]}
        for row in prior["issues"]:
            key = (row["runtime_sha256"], row["input_sha256"], row["finding_id"])
            if key not in present and len(result["issues"]) < 16:
                result["issues"].append(row)
                present.add(key)
    return result


def previous(root: Path, parent_id: str, source_sha256: str, workspace: Path, *, history_limit=32) -> dict:
    """Read finished audit evidence; never turn its conclusions into approval."""
    if type(history_limit) is not int or not 1 <= history_limit <= 128:
        raise ValueError("review history limit must be between 1 and 128")
    result = _previous(root, parent_id, source_sha256, workspace, frozenset(), history_limit)
    if result["issues"]:
        save(workspace / "state/prior-harness-feedback.json", result)
    return result


def _previous(root, parent_id, source_sha256, workspace, seen, history_limit):
    result = {"format": FORMAT, "origin_run_id": parent_id, "source_sha256": source_sha256, "issues": []}
    root = root.resolve()
    if root in seen or len(seen) >= history_limit:
        return result
    seen = seen | {root}
    try:
        from fbv3.jvm.recovery import accepted_campaign
        from fbv3.jvm.replay import complete, records
        from fbv3.jvm.source_encoding import source as source_encoding, harness as harness_encoding
        from fbv3.citations import source_citation
        with sqlite3.connect(_inside(root, root / "fbv3.sqlite").as_uri() + "?mode=ro", uri=True) as db:
            parent = db.execute("SELECT id,status,task FROM runs ORDER BY started_at DESC LIMIT 1").fetchone()
            if not parent or parent[0] != parent_id or parent[1] == "running":
                return result
            task = json.loads(parent[2])
            rows = db.execute("SELECT id,data FROM triage WHERE lg='jvm' AND status='harness_issue' ORDER BY updated_at DESC LIMIT 16").fetchall()
        accepted = accepted_campaign(root)
        if not accepted:
            from fbv3.provenance import source_fingerprint
            if (root / "source").is_dir() and source_fingerprint(root / "source") == source_sha256:
                return _inherit(result, task, source_sha256, workspace, seen, history_limit)
            return result
        if accepted[1].get("source_sha256") != source_sha256:
            return result
        campaign, runtime, identity = accepted
        replayed = {row.get("input_sha256"): row for row in records(campaign) if isinstance(row, dict)}
        for identifier, raw in rows:
            try:
                if not re.fullmatch(r"jvm-[0-9a-f]{16}", identifier):
                    continue
                record = json.loads(raw)
                directory = root / "results/findings" / identifier
                report = _read(root, directory / "triage.json", 4 * 1024 * 1024)
                audit_raw = _read(root, directory / "path_audit.json", 4 * 1024 * 1024)
                audit = json.loads(audit_raw)
                if (record != json.loads(report) or record.get("id") != identifier
                        or record.get("status") != "harness_issue" or record.get("triage_state") != "finished"
                        or record.get("path_audit") != audit):
                    continue
                data = _read(root, directory / "crash_input.bin", MAX_INPUT)
                sha = hashlib.sha256(data).hexdigest()
                witness = replayed.get(sha, {})
                if (sha != record.get("input_sha256") or not witness.get("stable_replay")
                        or not complete(witness, campaign, task["triage"]["replay_attempts"],
                                        runtime["recipe"]["target_class"], fault_format(runtime["recipe"]))
                        or witness["fault"]["signature"] not in record.get("signatures", [])):
                    continue
                failed = {}
                for name, item in audit.get("principles", {}).items():
                    if name not in ("P1", "P2", "P3", "P4") or item.get("verdict") != "fail":
                        continue
                    citations = []
                    for citation in item.get("citations", []):
                        try:
                            if citation.startswith("/src/"):
                                relative = citation.removeprefix("/src/").removeprefix(task["project"] + "/")
                                checked = source_citation(root / "source", relative, encoding=source_encoding(runtime["recipe"]))[0]
                                citations.append("/src/" + task["project"] + "/" + checked)
                            elif citation.startswith("/ws/harness/"):
                                checked = source_citation(root / "lg/jvm/harness", citation.removeprefix("/ws/harness/"),
                                                    encoding=harness_encoding(runtime["recipe"]))[0]
                                source_file = checked.rsplit(":", 1)[0]
                                retained = workspace / "state/prior-harnesses" / identity / source_file
                                atomic_bytes(retained, _read(root, root / "lg/jvm/harness" / source_file, 4 * 1024 * 1024))
                                citations.append("/ws/state/prior-harnesses/" + identity + "/" + checked)
                        except (OSError, ValueError, TypeError):
                            continue
                    if citations:
                        failed[name] = {"evidence": str(item.get("evidence", ""))[:8000], "citations": citations[:32]}
                if not failed:
                    continue
                destination = workspace / "state/prior-harness-inputs" / sha
                atomic_bytes(destination, data)
                result["issues"].append({"finding_id": identifier, "runtime_sha256": identity,
                    "origin_run_id": parent_id,
                    "prior_harness_root": "/ws/state/prior-harnesses/" + identity,
                    "input_sha256": sha, "input_path": "/ws/" + destination.relative_to(workspace).as_posix(),
                    "fault": witness["fault"], "reason": str(record.get("reason", ""))[:1000],
                    "failed_principles": failed, "triage_sha256": hashlib.sha256(report).hexdigest(),
                    "audit_sha256": hashlib.sha256(audit_raw).hexdigest()})
            except (OSError, ValueError, TypeError, KeyError, AttributeError):
                continue
    except (OSError, ValueError, TypeError, KeyError, AttributeError, sqlite3.Error):
        return result
    # A repaired harness can have no new located finding. Keep older verified
    # regression inputs across another rebuild by re-reading the actual parent
    # audit, rather than trusting a copied summary of its conclusion.
    return _inherit(result, task, source_sha256, workspace, seen, history_limit)
