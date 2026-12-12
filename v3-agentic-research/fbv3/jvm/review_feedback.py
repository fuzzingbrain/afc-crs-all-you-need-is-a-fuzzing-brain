"""Recover intact independent review evidence before rebuilding the same JVM source."""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from pathlib import Path

from fbv3.files import atomic_bytes
from fbv3.jvm.evidence import MAX_INPUT, bundle_manifest, fault, fault_format, recipe_artifacts_match, save
from fbv3.jvm.seeding import _inside, _read

FORMAT = "fbv3-jvm-rejected-review-feedback-v1"
MAX_REVIEWS = 4


def _probes(root, campaign, cfg, session_id, workspace):
    from fbv3.jvm.poc_evidence import PROBE_FORMAT
    from fbv3.jvm.evidence import unclassified_exception
    result = []
    for path in sorted(campaign.glob("probes/*/witness.json")):
        if len(result) >= 8:
            break
        try:
            raw = _read(root, path, 1024 * 1024)
            value = json.loads(raw)
            if (value.get("format") != PROBE_FORMAT or value.get("role") != "reviewer"
                    or value.get("session_id") != session_id
                    or value.get("runtime_sha256") != cfg["runtime_sha256"]
                    or value.get("image") != cfg["image"] or value.get("execution_complete") is not True
                    or type(value.get("exit_code")) is not int or value["exit_code"] in (0, 124)):
                continue
            data = _read(root, path.parent / "input", MAX_INPUT)
            log = _read(root, path.parent / "execution.log", 32 * 1024 * 1024)
            if (hashlib.sha256(data).hexdigest() != value.get("input_sha256")
                    or hashlib.sha256(log).hexdigest() != value.get("log_sha256")):
                continue
            observed = fault(log.decode(errors="replace"), cfg["recipe"]["target_class"],
                             format=fault_format(cfg["recipe"]))
            unclassified = unclassified_exception(log.decode(errors="replace"), value["exit_code"]) if not observed else None
            if observed != value.get("fault") or unclassified != value.get("unclassified_exception"):
                continue
            destination = workspace / "state/prior-build-probes" / cfg["runtime_sha256"] / path.parent.name
            for name, content in (("input", data), ("execution.log", log), ("witness.json", raw)):
                atomic_bytes(destination / name, content)
            visible = "/ws/" + destination.relative_to(workspace).as_posix()
            result.append({"input_sha256": value["input_sha256"], "input_path": visible + "/input",
                "witness_path": visible + "/witness.json", "witness_sha256": hashlib.sha256(raw).hexdigest(),
                "exit_code": value["exit_code"], "fault": observed, "unclassified_exception": unclassified})
        except (OSError, ValueError, TypeError, KeyError, AttributeError):
            continue
    return result


def previous(root: Path, parent_id: str, source_sha256: str, workspace: Path, *, approved=False, history_limit=32) -> dict:
    """Retain prior review claims without carrying an approval or finding forward."""
    from fbv3.jvm.review_citations import checked as checked_citations, property_api_source
    from fbv3.provenance import source_fingerprint
    maximum = 1 if approved else MAX_REVIEWS
    result = {"format": "fbv3-jvm-accepted-review-feedback-v1" if approved else FORMAT,
              "source_sha256": source_sha256, "reviews": []}
    seen, identities = set(), set()
    if type(history_limit) is not int or not 1 <= history_limit <= 128:
        raise ValueError("review history limit must be between 1 and 128")
    while parent_id and len(seen) < history_limit and len(result["reviews"]) < maximum:
        root = Path(root).resolve()
        if root in seen:
            break
        seen.add(root)
        try:
            with sqlite3.connect(_inside(root, root / "fbv3.sqlite").as_uri() + "?mode=ro", uri=True) as db:
                parent = db.execute("SELECT id,status,task FROM runs ORDER BY started_at DESC LIMIT 1").fetchone()
                if not parent or parent[0] != parent_id or parent[1] == "running":
                    break
                task = json.loads(parent[2])
                sessions = db.execute("SELECT id FROM sessions WHERE role='reviewer' AND status='completed' "
                                      "ORDER BY created_at DESC LIMIT 16").fetchall()
            if source_fingerprint(_inside(root, root / "source")) != source_sha256:
                break
            for (session_id,) in sessions:
                if len(result["reviews"]) >= maximum:
                    break
                try:
                    if not re.fullmatch(r"[0-9a-f]{32}", session_id):
                        continue
                    session = root / "shared/sessions" / ("reviewer-" + session_id[:12])
                    context = json.loads(_read(root, session / "ctx.json", 4 * 1024 * 1024))
                    completed = json.loads(_read(root, session / "result.json", 4 * 1024 * 1024))
                    cfg = context["jvm"]
                    number = Path(cfg["build_out"]).parent.name
                    if (context.get("run_id") != parent_id or context.get("session_id") != session_id
                            or context.get("role") != "reviewer" or context.get("language") not in ("java", "jvm")
                            or completed.get("session_id") != session_id or completed.get("role") != "reviewer"
                            or completed.get("status") != "completed" or not re.fullmatch(r"[1-9][0-9]*", number)):
                        continue
                    build = _inside(root, root / "builds" / number)
                    runtime = json.loads(_read(root, build / "runtime.json", 4 * 1024 * 1024))
                    bound = {**runtime, "source_sha256": source_sha256}
                    identity = hashlib.sha256(json.dumps(bound, sort_keys=True).encode()).hexdigest()
                    if (runtime.get("recipe") != cfg.get("recipe") or runtime.get("image") != cfg.get("image")
                            or runtime.get("files") != cfg.get("runtime_files") or identity != cfg.get("runtime_sha256")
                            or bundle_manifest(_inside(root, build / "out")) != runtime["files"]
                            or not recipe_artifacts_match(build, runtime["recipe"])):
                        continue
                    raw = _read(root, session / "out/jvm-review.json", 4 * 1024 * 1024)
                    review = json.loads(raw)
                    if (review.get("approved") is not approved or not str(review.get("evidence", "")).strip()
                            or review != json.loads(_read(root, build / "review.json", 4 * 1024 * 1024))):
                        continue
                    review_sha = hashlib.sha256(raw).hexdigest()
                    if (identity, review_sha) in identities:
                        continue
                    citations = checked_citations(root / "source", task["project"], runtime["recipe"],
                                                  build / "harness", review.get("citations", []),
                                                  runtime_files=runtime["files"])
                    destination = workspace / "state/prior-build-reviews" / review_sha
                    atomic_bytes(destination / "review.json", raw)
                    save(destination / "recipe.json", runtime["recipe"])
                    reuse = {}
                    if approved:
                        from fbv3.jvm.review_reuse import ORIGIN_FILES, verified
                        if receipt := verified(root, build, context, identity, review_sha):
                            save(destination / "review-policy.json", receipt)
                            origin = destination / "origin"
                            source_files = (session / "ctx.json", session / "result.json",
                                            root / "results/tool.json", build / "review-policy.json")
                            hashes = {}
                            for name, path in zip(ORIGIN_FILES, source_files):
                                data = _read(root, path, 4 * 1024 * 1024)
                                atomic_bytes(origin / name, data)
                                hashes[name] = hashlib.sha256(data).hexdigest()
                            reuse = {"reuse_receipt": receipt, "reuse_origin": {
                                "path": "/ws/" + origin.relative_to(workspace).as_posix(), "files": hashes}}
                    from fbv3.jvm.launch import sources
                    for name in sources(runtime["recipe"]):
                        atomic_bytes(destination / "harness" / name, _read(root, build / "harness" / name, 1024 * 1024))
                    from fbv3.jvm.properties import API_DIR
                    if any(value.startswith("/ws/harness/" + API_DIR + "/PropertyChecks.java:") for value in citations):
                        api_path, _ = property_api_source(runtime["recipe"], build / "harness", runtime["files"])
                        atomic_bytes(destination / "harness" / API_DIR / "PropertyChecks.java",
                                     _read(root, api_path, 1024 * 1024))
                    visible = "/ws/" + destination.relative_to(workspace).as_posix()
                    citations = [(visible + "/harness/" + value.removeprefix("/ws/harness/"))
                                 if value.startswith("/ws/harness/") else "/src/" + value for value in citations]
                    capabilities = {}
                    if approved and (runtime["recipe"].get("semantic_properties")
                                     or (build / "review-property-api/identity.json").is_file()):
                        from fbv3.jvm.properties import supported_checks
                        _, implementation = property_api_source(runtime["recipe"], build / "harness", runtime["files"])
                        previous_checks = supported_checks(implementation)
                        capabilities = {"previous_property_checks": previous_checks,
                            "new_property_checks": sorted(set(supported_checks()) - set(previous_checks))}
                    result["reviews"].append({"origin_run_id": parent_id, "review_session_id": session_id,
                        "build_round": int(number), "runtime_sha256": identity, "review_sha256": review_sha,
                        "review_path": visible + "/review.json", "recipe_path": visible + "/recipe.json",
                        "prior_harness_root": visible + "/harness", "citations": citations,
                        "evidence": review["evidence"][:16000], **capabilities, **reuse,
                        "failed_probes": _probes(root, root / "shared/fuzz/jvm" / number, cfg, session_id, workspace),
                        "note": ("A prior independent approval with limitations to reassess against the current checking API; "
                                 "it does not approve this build or establish a finding." if approved else
                                 "A prior independent rejection to recheck; its conclusions are not an approval or confirmed finding.")})
                    identities.add((identity, review_sha))
                except (OSError, ValueError, TypeError, KeyError, AttributeError):
                    continue
            ancestor, parent_id = task.get("parent_run_dir"), task.get("parent_run_id")
            if not isinstance(ancestor, str) or not ancestor or not isinstance(parent_id, str):
                break
            root = Path(ancestor)
        except (OSError, ValueError, TypeError, KeyError, AttributeError, sqlite3.Error):
            break
    if result["reviews"]:
        save(workspace / ("state/prior-accepted-reviews.json" if approved else "state/prior-rejected-reviews.json"), result)
    return result
