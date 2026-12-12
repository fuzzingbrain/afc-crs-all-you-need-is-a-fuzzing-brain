"""Reuse an independent approval only for an unchanged, fully reviewed contract."""
from __future__ import annotations

import dataclasses
import hashlib
import json
import re
from pathlib import Path

from fbv3.files import atomic_bytes
from fbv3.jvm.evidence import digest, save
from fbv3.jvm.seeding import _read

FORMAT = "fbv3-jvm-review-policy-v1"
ORIGIN_FILES = ("ctx.json", "result.json", "tool.json", "review-policy.json")


def contract(analysis: dict, targets, chain: dict, harness_feedback: dict, rejected_feedback: dict,
             agents) -> str:
    value = {"format": FORMAT, "targets": [dataclasses.asdict(target) for target in targets],
        "reviewer": {"role": dataclasses.asdict(agents.roles["reviewer"]),
            "fallback": agents.fallback, "alternate": "reviewer" in agents.alternate,
            "codex_daybreak": agents.codex_daybreak,
            "local": dataclasses.asdict(agents.local) if agents.roles["reviewer"].backend == "local" else None},
        "analysis": analysis, "required_processing_chain": chain["required_processing_chain"],
        "processing_chain_resolution": chain["processing_chain_resolution"],
        "harness_issues": sorted((item["origin_run_id"], item["runtime_sha256"], item["finding_id"],
            item["input_sha256"], item["audit_sha256"], item["triage_sha256"])
            for item in harness_feedback.get("issues", [])),
        "rejected_reviews": sorted((item["origin_run_id"], item["runtime_sha256"], item["review_sha256"])
                                   for item in rejected_feedback.get("reviews", []))}
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()


def record(build: Path, review_path: Path, identity: dict, runtime_sha256: str) -> bool:
    """A missing session receipt merely prevents later reuse of this approval."""
    try:
        ctx = json.loads((review_path.parent.parent / "ctx.json").read_text())
        if (ctx.get("jvm_review_contract") != identity or ctx.get("role") != "reviewer"
                or not re.fullmatch(r"[0-9a-f]{32}", ctx.get("session_id", ""))
                or digest(review_path) != digest(build / "review.json")):
            return False
        save(build / "review-policy.json", {"format": FORMAT, **identity,
            "run_id": ctx["run_id"], "review_session_id": ctx["session_id"],
            "runtime_sha256": runtime_sha256, "review_sha256": digest(review_path)})
        return True
    except (OSError, ValueError, TypeError, KeyError):
        return False


def verified(root: Path, build: Path, ctx: dict, runtime_sha256: str, review_sha256: str) -> dict:
    try:
        value = json.loads(_read(root, build / "review-policy.json", 64 * 1024))
        tool = json.loads(_read(root, root / "results/tool.json", 1024 * 1024))
        identity = ctx.get("jvm_review_contract")
        if (not isinstance(identity, dict) or set(identity) != {"code_sha256", "contract_sha256"}
                or any(not isinstance(v, str) or not re.fullmatch(r"[0-9a-f]{64}", v) for v in identity.values())
                or value != {"format": FORMAT, **identity, "run_id": ctx["run_id"],
                    "review_session_id": ctx["session_id"], "runtime_sha256": runtime_sha256,
                    "review_sha256": review_sha256}
                or tool.get("code_sha256") != identity["code_sha256"]):
            return {}
        return value
    except (OSError, ValueError, TypeError, KeyError):
        return {}


def restore(feedback: dict, workspace: Path, build: Path, identity: dict, runtime_sha256: str,
            *, entry_required: bool, chain_required: bool) -> dict:
    for item in feedback.get("reviews", []):
        receipt = item.get("reuse_receipt") or {}
        if (item.get("runtime_sha256") != runtime_sha256 or receipt.get("format") != FORMAT
                or receipt.get("runtime_sha256") != runtime_sha256
                or receipt.get("review_sha256") != item.get("review_sha256")
                or receipt.get("run_id") != item.get("origin_run_id")
                or receipt.get("review_session_id") != item.get("review_session_id")
                or any(receipt.get(key) != value for key, value in identity.items())):
            continue
        try:
            origin = item["reuse_origin"]
            if set(origin["files"]) != set(ORIGIN_FILES):
                continue
            origin_root = workspace / origin["path"].removeprefix("/ws/")
            evidence = {name: _read(workspace, origin_root / name, 4 * 1024 * 1024) for name in ORIGIN_FILES}
            if any(hashlib.sha256(raw).hexdigest() != origin["files"][name] for name, raw in evidence.items()):
                continue
            ctx, result, tool, policy = (json.loads(evidence[name]) for name in ORIGIN_FILES)
            if (ctx.get("jvm_review_contract") != identity or ctx.get("run_id") != item["origin_run_id"]
                    or ctx.get("session_id") != item["review_session_id"] or ctx.get("role") != "reviewer"
                    or ctx.get("jvm", {}).get("runtime_sha256") != runtime_sha256
                    or result.get("session_id") != item["review_session_id"] or result.get("role") != "reviewer"
                    or result.get("status") != "completed" or tool.get("code_sha256") != identity["code_sha256"]
                    or policy != receipt):
                continue
            raw = _read(workspace, workspace / item["review_path"].removeprefix("/ws/"), 4 * 1024 * 1024)
            review = json.loads(raw)
            if (hashlib.sha256(raw).hexdigest() != item["review_sha256"] or review.get("approved") is not True
                    or entry_required and review.get("entry_setup_preserved") is not True
                    or chain_required and review.get("processing_chain_preserved") is not True):
                continue
            atomic_bytes(build / "review.json", raw)
            for name, data in evidence.items():
                atomic_bytes(build / "review-origin" / name, data)
            value = {"format": "fbv3-jvm-review-reuse-v1", **identity, "runtime_sha256": runtime_sha256,
                "origin_run_id": item["origin_run_id"], "review_session_id": item["review_session_id"],
                "review_sha256": item["review_sha256"], "review_policy": receipt,
                "origin_files": {"review-origin/" + name: sha for name, sha in origin["files"].items()},
                "note": "Reused intact independent approval; no new reviewer session was claimed."}
            save(build / "review-reuse.json", value)
            return value
        except (OSError, ValueError, TypeError, KeyError):
            continue
    return {}
