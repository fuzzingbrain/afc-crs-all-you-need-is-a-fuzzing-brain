"""Publish complete triage evidence behind a compact, immutable starting index."""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from fbv3.files import atomic_bytes


def _bytes(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")) + "\n").encode()


def publish(workspace, value: dict) -> dict:
    raw = _bytes(value)
    identity = hashlib.sha256(raw).hexdigest()
    root = workspace.path("state") / "triage-evidence" / identity
    atomic_bytes(root / "complete.json", raw)
    fields = {}
    for name, item in value.items():
        if not re.fullmatch(r"[a-z][a-z0-9_]*", name):
            raise ValueError("invalid triage evidence field")
        data = _bytes(item)
        path = root / "fields" / (name + ".json")
        atomic_bytes(path, data)
        fields[name] = {"path": workspace.to_container(path), "sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)}
    manifest = {"format": "fbv3-triage-evidence-fields-v1", "complete_sha256": identity, "fields": fields}
    manifest_bytes = _bytes(manifest)
    atomic_bytes(root / "index.json", manifest_bytes)
    # Retain naturally small fields such as input paths, accepted runtime
    # manifests and previous bundle locations. Every omitted field remains
    # independently readable and hash-bound in the index.
    result = {name: item for name, item in value.items() if len(_bytes(item)) <= 1024}
    crash = value.get("crash") or {}
    result["crash"] = {name: crash[name] for name in ("crash_class", "signature", "signature_short",
        "top_frames", "semantic_property", "jvm_fault_format") if name in crash}
    if crash.get("source_frames"):
        result["crash"].update(source_frames=crash["source_frames"][:12],
            source_frame_count=len(crash["source_frames"]))
    if isinstance(value.get("path_audit"), dict):
        result["path_audit"] = {"principles": {name: {"verdict": item.get("verdict")}
            for name, item in value["path_audit"].get("principles", {}).items()}}
    if isinstance(value.get("stable_replay"), dict):
        replay = value["stable_replay"]
        result["stable_replay"] = {"passed": replay.get("passed"), "attempt_count": len(replay.get("attempts", []))}
    if isinstance(value.get("security_proxy"), dict):
        proxy = value["security_proxy"]
        result["security_proxy"] = {"active_rule_ids": [row["id"] for row in proxy.get("active_rules", [])],
                                    "inactive_rule_ids": [row["id"] for row in proxy.get("inactive_rules", [])]}
    for name in ("upstream_feedback", "project_feedback"):
        if isinstance(value.get(name), list):
            result[name] = [{key: row[key] for key in ("id", "decision", "url", "source") if key in row}
                            for row in value[name]]
    if isinstance(value.get("upstream_lookup"), dict):
        lookup = value["upstream_lookup"]
        candidates = []
        for row in lookup.get("candidates", []):
            item = {key: row[key] for key in ("url", "state", "kind", "verified_maintainer") if key in row}
            item.update(title=str(row.get("title", ""))[:200], context_truncated=True)
            if isinstance(row.get("advisory"), dict):
                item["advisory"] = {key: row["advisory"][key] for key in ("ghsa_id", "cve_id") if key in row["advisory"]}
                description = str(row.get("body", ""))
                item["description_excerpt"] = description[:800]
                item["description_truncated"] = len(description) > 800
            candidates.append(item)
        result["upstream_lookup"] = {**{key: lookup[key] for key in ("repository", "error", "disabled") if key in lookup},
                                     "context_index_only": True, "candidates": candidates}
    if isinstance(value.get("previous_triage_sessions"), list):
        result["previous_triage_sessions"] = [{key: row[key] for key in ("id", "status", "directory") if key in row}
                                               for row in value["previous_triage_sessions"]]
    result.update(format="fbv3-triage-evidence-index-v2", complete_evidence_path=workspace.to_container(root / "complete.json"),
        complete_evidence_sha256=identity, evidence_index_path=workspace.to_container(root / "index.json"),
        evidence_index_sha256=hashlib.sha256(manifest_bytes).hexdigest(),
        detail_directory=workspace.to_container(root / "fields"), detail_fields=sorted(fields),
        evidence_instruction="Read the relevant complete field files at detail_directory/<field>.json before deciding. "
            "The hashed evidence_index_path records every field's path, size and hash. Read all active security rules, "
            "maintainer feedback, previous reproduction work and upstream candidates; the summaries are only an index. "
            "No omitted or shortened evidence establishes a negative result.")
    return result


def retain(workspace, index: dict, destination: Path) -> dict:
    """Copy the exact indexed context into the portable finding evidence."""
    identity = index.get("complete_evidence_sha256", "")
    if not re.fullmatch(r"[0-9a-f]{64}", identity):
        raise ValueError("invalid triage context identity")
    source = workspace.path("state") / "triage-evidence" / identity
    if source.is_symlink() or not source.resolve().is_relative_to(workspace.path("").resolve()):
        raise ValueError("triage context directory leaves its workspace")
    def read(name):
        path = source / name
        if path.is_symlink() or not path.resolve().is_relative_to(source.resolve()):
            raise ValueError("triage context file leaves its retained directory")
        return path.read_bytes()
    complete, manifest = read("complete.json"), read("index.json")
    value, details = json.loads(complete), json.loads(manifest)
    if index.get("format") == "fbv3-triage-evidence-index-v2":
        index_valid = (hashlib.sha256(manifest).hexdigest() == index.get("evidence_index_sha256")
                       and index.get("detail_directory") == workspace.to_container(source / "fields")
                       and index.get("detail_fields") == sorted(details.get("fields", {})))
    else:
        index_valid = details.get("fields") == index.get("detail_files")
    if (hashlib.sha256(complete).hexdigest() != identity or not index_valid
            or details.get("complete_sha256") != identity
            or set(details["fields"]) != set(value)):
        raise ValueError("triage context manifest changed")
    files = {"complete.json": complete, "index.json": manifest}
    for name, field in details["fields"].items():
        if not re.fullmatch(r"[a-z][a-z0-9_]*", name):
            raise ValueError("invalid triage evidence field")
        relative = "fields/" + name + ".json"
        data = read(relative)
        if (field.get("path") != workspace.to_container(source / relative)
                or field.get("sha256") != hashlib.sha256(data).hexdigest()
                or field.get("bytes") != len(data) or json.loads(data) != value[name]):
            raise ValueError("triage context field changed")
        files[relative] = data
    for name, data in files.items():
        atomic_bytes(destination / identity / name, data)
    hashes = {name: hashlib.sha256(data).hexdigest() for name, data in files.items()}
    receipt = {"format": "fbv3-retained-triage-context-v1", "complete_sha256": identity,
               "workspace_path": workspace.to_container(source), "files": hashes}
    atomic_bytes(destination / identity / "receipt.json", _bytes(receipt))
    return {"directory": destination.name + "/" + identity, "complete_sha256": identity, "files": hashes}
