"""Offline integrity checks for saved, reviewed reproduction evidence."""

from __future__ import annotations

import json
import tempfile
import time
from pathlib import Path

from fbv3 import report, triage
from fbv3.config import ConfigError
from fbv3.budget import remaining_timeout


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
        if recipe.get("runtime_sha256"):
            checked("runtime_hash", lambda: triage.bundle_fingerprint(directory / "runtime", deadline=deadline) == recipe["runtime_sha256"])
        else:
            warnings.append("This older report has no recorded runtime hash; only binary presence was checked.")
        if "compiler_evidence" in recipe:
            def verify_compiler_evidence():
                from fbv3.build import evidence as build_evidence
                saved = build_evidence.read(directory / "runtime", binary, deadline=deadline)
                return saved is not None and recipe["compiler_evidence"] == build_evidence.references(saved, directory, deadline=deadline)
            checked("compiler_evidence", verify_compiler_evidence)
    reviewed = (record.get("production_review") or {}).get("bundle_sha256")
    if reviewed or (record.get("production_verified") and record.get("verification_version") is not None):
        checked("reviewed_reproducer", lambda: bool(reviewed) and
                (directory / "reproducer/reproduce.sh").is_file() and
                triage.bundle_fingerprint(directory / "reproducer", deadline=deadline) == reviewed)
    elif record.get("production_verified"):
        checked("legacy_production_reproducer", lambda: (directory / "reproducer/reproduce.sh").is_file())
        warnings.append("This legacy report has no independent production-review fingerprint; retriage it before submission.")
    else:
        warnings.append("No independently reviewed production reproducer was recorded.")
    impact = record.get("security_impact") or {}
    if impact.get("decision") in ("credible", "demonstrated") or impact.get("bundle_sha256") or impact.get("input_sha256"):
        checked("security_impact_binding", lambda: triage.security_impact_bound(impact,
                input_sha256=record.get("input_sha256"), bundle_sha256=reviewed) and
                triage.bundle_fingerprint(directory / "reproducer", deadline=deadline) == impact["bundle_sha256"])
    fix = (record.get("disclosure") or {}).get("fix") or {}
    def saved_path(name):
        from fbv3.bundles import _safe_name
        if not isinstance(name, str) or not _safe_name(name):
            raise ConfigError("invalid saved disclosure path")
        path = directory / name
        if not path.resolve().is_relative_to(directory):
            raise ConfigError("saved disclosure path leaves the finding")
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
    if fix.get("patch_sha256"):
        checked("disclosure_patch", lambda: digest(saved_path(fix.get("patch_file"))) == fix["patch_sha256"])
    if fix.get("verification_file"):
        def verify_fix():
            from fbv3.verify_fix import inspect_saved
            path = saved_path(fix["verification_file"])
            if not fix.get("verification_sha256") or digest(path) != fix["verification_sha256"]:
                return False
            result = inspect_saved(path.parent, record, environment, deadline=deadline)
            return not fix.get("patch_sha256") or result.get("patch_sha256") == fix["patch_sha256"]
        checked("fix_verification", verify_fix)
    for number, item in enumerate(fix.get("verification_history") or [], 1):
        def verify_historical_fix(item=item):
            from fbv3.verify_fix import inspect_saved
            path = saved_path(item.get("verification_file"))
            binding = item.get("verification_binding") or {}
            old = binding.get("record") or {}
            return (old.get("id") == record.get("id") and bool(item.get("verification_sha256")) and
                digest(path) == item["verification_sha256"] and
                bool(inspect_saved(path.parent, old, binding.get("environment") or {}, deadline=deadline)))
        checked(f"historical_fix_verification_{number}", verify_historical_fix)
    if fix.get("verification_history"):
        warnings.append("Earlier fix tests are retained with their original reviewed reproducer; they do not verify the current reproducer.")
    checked("saved_report", lambda: (directory / "report.md").is_file() and (directory / "sanitizer.log").is_file())
    readiness = report.reportability(record)
    if report.pending_refresh(directory.parent.parent.parent):
        readiness["reportable"] = False
        readiness["blocked_by"].append("report_publication")
        warnings.append("The saved run has unpublished report updates; run recover before submission or export.")
    return {"finding_id": record.get("id", directory.name), "ok": all(item["ok"] for item in checks.values()),
            "checks": checks, "warnings": warnings, "reportable": readiness["reportable"],
            "blocked_by": readiness["blocked_by"]}


def audit_report(path: Path, *, finding_id: str = "", require_reportable: bool = False, deadline: float | None = None) -> dict:
    remaining_timeout(1, deadline)
    path = path.resolve()
    if path.is_file():
        from fbv3.bundles import verify_bundle
        from fbv3.replay import _extract
        verify_bundle(path, deadline=deadline)
        with tempfile.TemporaryDirectory(prefix="fbv3-audit-") as temporary:
            root = Path(temporary) / "report"
            _extract(path, root, deadline=deadline)
            return audit_report(root, finding_id=finding_id, require_reportable=require_reportable, deadline=deadline)
    if (path / "triage.json").is_file():
        directories = [path]
    else:
        directories = sorted(p.parent for p in (path / "results/findings").glob("*/triage.json") if p.is_file())
    if finding_id:
        directories = [directory for directory in directories if _read(directory / "triage.json").get("id") == finding_id]
    if not directories:
        raise ConfigError("no matching saved findings; use `fbv3 findings RUN` to list their IDs")
    cache = {}
    results = [inspect_evidence(directory, digest_cache=cache, deadline=deadline) for directory in directories]
    return {"ok": all(item["ok"] and (item["reportable"] or not require_reportable) for item in results),
            "findings": results}


def command(args) -> int:
    from fbv3.cli import _budget_seconds
    result = audit_report(Path(args.report_path), finding_id=args.finding or "", require_reportable=args.require_reportable,
                          deadline=time.monotonic() + _budget_seconds(args.budget))
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        for finding in result["findings"]:
            print(f"{finding['finding_id']}: integrity {'passed' if finding['ok'] else 'failed'}, "
                  f"reportable {'yes' if finding['reportable'] else 'no'}")
            for name, check in finding["checks"].items():
                print(f"  [{'pass' if check['ok'] else 'FAIL'}] {name}" + (f": {check['error']}" if check["error"] else ""))
            for warning in finding["warnings"]:
                print("  note: " + warning)
            if finding["blocked_by"]:
                from fbv3.findings import CHECK_NAMES
                print("  report held by: " + ", ".join(CHECK_NAMES.get(key, key.replace("_", " "))
                                                       for key in finding["blocked_by"]))
    return 0 if result["ok"] else 2
