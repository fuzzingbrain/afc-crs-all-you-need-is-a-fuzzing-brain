"""Offline integrity checks for saved, reviewed reproduction evidence."""

from __future__ import annotations

import json
from pathlib import Path

from fbv3.report import report
from fbv3.triage import triage
from fbv3.common.config import ConfigError
from fbv3.common.time_limit import remaining_timeout


def _read(path: Path) -> dict:
    try:
        value = json.loads(path.read_text())
        if not isinstance(value, dict):
            raise ValueError("expected an object")
        return value
    except (OSError, ValueError) as exc:
        raise ConfigError(f"cannot read report metadata {path}: {exc}") from exc


def inspect_evidence(directory: Path, *, digest_cache: dict | None = None, deadline: float | None = None) -> dict:
    """Check recorded hashes without treating unrecorded hashes as verified."""
    directory = directory.resolve()
    remaining_timeout(1, deadline)
    cache = digest_cache if digest_cache is not None else {}
    record = _read(directory / "triage.json")
    checks, warnings = {}, []

    def checked(name, operation):
        try:
            value = operation()
            checks[name] = {"ok": bool(value), "error": "" if value else "missing evidence or hash mismatch"}
        except (OSError, ValueError, ConfigError) as exc:
            checks[name] = {"ok": False, "error": str(exc)}

    def digest(path):
        key = str(path.resolve())
        if key not in cache:
            cache[key] = triage.sha256(path, deadline=deadline)
        return cache[key]

    checked("crash_input", lambda: bool(record.get("input_sha256")) and
            digest(directory / "crash_input.bin") == record["input_sha256"])
    environment_path = directory.parent.parent / "environment/manifest.json"
    environment = {}
    try:
        environment = _read(environment_path)
    except ConfigError as exc:
        checks["source_archive"] = {"ok": False, "error": str(exc)}
    else:
        checked("source_archive", lambda: bool(environment.get("source_sha256")) and
                digest(environment_path.parent / "source.tar.gz") == environment["source_sha256"])
    try:
        recipe = _read(directory / "build_recipe.json")
    except ConfigError as exc:
        checks["runtime"] = {"ok": False, "error": str(exc)}
    else:
        binary = recipe.get("binary", "")
        checked("runtime", lambda: bool(binary) and Path(binary).name == binary and
                (directory / "runtime" / binary).is_file())
        checked("runtime_hash", lambda: triage.bundle_fingerprint(directory / "runtime", deadline=deadline) == recipe.get("runtime_sha256"))
        if "compiler_evidence" in recipe:
            def verify_compiler_evidence():
                from fbv3.harness.build import evidence as build_evidence
                saved = build_evidence.read(directory / "runtime", binary, deadline=deadline)
                return saved is not None and recipe["compiler_evidence"] == build_evidence.references(saved, directory, deadline=deadline)
            checked("compiler_evidence", verify_compiler_evidence)
    reviewed = (record.get("production_review") or {}).get("bundle_sha256")
    if reviewed or record.get("production_verified"):
        checked("reviewed_reproducer", lambda: bool(reviewed) and
                (directory / "reproducer/reproduce.sh").is_file() and
                triage.bundle_fingerprint(directory / "reproducer", deadline=deadline) == reviewed)
    else:
        warnings.append("No independently reviewed production reproducer was recorded.")
    impact = record.get("security_impact") or {}
    if impact.get("decision") in ("credible", "demonstrated") or impact.get("bundle_sha256") or impact.get("input_sha256"):
        checked("security_impact_binding", lambda: triage.security_impact_bound(impact,
                input_sha256=record.get("input_sha256"), bundle_sha256=reviewed) and
                triage.bundle_fingerprint(directory / "reproducer", deadline=deadline) == impact["bundle_sha256"])
    def saved_path(name):
        from fbv3.report.bundles import _safe_name
        if not isinstance(name, str) or not _safe_name(name):
            raise ConfigError("invalid saved evidence path")
        path = directory / name
        if not path.resolve().is_relative_to(directory):
            raise ConfigError("saved evidence path leaves the finding")
        return path
    for field in ("production_review", "security_impact"):
        receipt = (record.get(field) or {}).get("evidence_file")
        if receipt is not None:
            def review_evidence_intact(receipt=receipt):
                if not isinstance(receipt, dict) or not isinstance(receipt.get("path"), str):
                    return False
                path = saved_path(receipt["path"])
                return (receipt["path"].startswith("review-evidence/") and not path.is_symlink()
                        and bool(receipt.get("sha256")) and digest(path) == receipt["sha256"])
            checked(field + "_evidence", review_evidence_intact)
    checked("saved_report", lambda: (directory / "report.md").is_file() and (directory / "sanitizer.log").is_file())
    readiness = report.reportability(record)
    if report.pending_refresh(directory.parent.parent.parent):
        readiness["reportable"] = False
        readiness["blocked_by"].append("report_publication")
        warnings.append("The saved run has unpublished report updates; `fbv3 triage` or `fbv3 export` publishes them.")
    return {"finding_id": record.get("id", directory.name), "ok": all(item["ok"] for item in checks.values()),
            "checks": checks, "warnings": warnings, "reportable": readiness["reportable"],
            "blocked_by": readiness["blocked_by"]}

