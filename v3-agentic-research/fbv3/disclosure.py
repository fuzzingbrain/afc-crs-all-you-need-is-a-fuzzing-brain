"""Local disclosure metadata, separate from technical verification gates."""

from __future__ import annotations

import copy
import datetime
import json
import re
import shutil
import time
import uuid
from pathlib import Path
from urllib.parse import urlparse

from fbv3.config import ConfigError


def verification_binding(record: dict, environment: dict) -> dict:
    return {"record": {key: copy.deepcopy(record.get(key)) for key in
            ("id", "input_sha256", "production_verified", "production_review")},
            "environment": {"source_sha256": environment.get("source_sha256")}}


def archive_superseded_verification(record: dict, directory: Path, environment: dict, *, previous: dict | None = None) -> bool:
    """Keep a fix test bound to the reviewed reproducer it actually exercised."""
    from fbv3.triage import _read, sha256, production_review_passed
    from fbv3.bundles import _safe_name
    fix = (record.get("disclosure") or {}).get("fix") or {}
    name = fix.get("verification_file")
    if not isinstance(name, str) or not _safe_name(name):
        return False
    path = directory / name
    try:
        if not path.resolve().is_relative_to(directory.resolve()) or not path.is_file():
            return False
        result = _read(path)
        intact = bool(fix.get("verification_sha256")) and sha256(path) == fix["verification_sha256"]
    except (OSError, ValueError, RuntimeError):
        return False
    def matches(binding):
        old, env = binding.get("record") or {}, binding.get("environment") or {}
        return (old.get("id") == record.get("id") == result.get("finding_id") and
            old.get("production_verified") and production_review_passed(old.get("production_review") or {}) and
            old.get("input_sha256") == result.get("input_sha256") and
            env.get("source_sha256") == result.get("source_archive_sha256") and
            (old.get("production_review") or {}).get("bundle_sha256") == result.get("reproducer_sha256"))
    patch_matches = not fix.get("patch_sha256") or fix["patch_sha256"] == result.get("patch_sha256")
    if patch_matches and matches(verification_binding(record, environment)):
        return False
    if not intact:
        return False
    binding = fix.get("verification_binding") or {}
    if not matches(binding):
        candidates = [previous or {}]
        candidates.extend(_read(p) for p in (directory.parent.parent / "history").glob("*/triage.json"))
        binding = next((value for item in candidates
                        if matches(value := verification_binding(item, environment))), {})
    if not binding:
        return False
    archived = {key: copy.deepcopy(fix[key]) for key in
        ("verification_file", "verification_sha256", "verification_passed") if key in fix}
    archived.update(verification_binding=binding, archived_at=time.time(),
                    reason="The current finding uses a different patch, independently reviewed reproducer, or evidence.")
    history = fix.setdefault("verification_history", [])
    if not any(item.get("verification_sha256") == archived.get("verification_sha256") for item in history):
        history.append(archived)
    for key in ("verification_file", "verification_sha256", "verification_passed", "verification_binding"):
        fix.pop(key, None)
    return True


def _field_values(value: dict, prefix: str = "") -> dict:
    result = {}
    for key, item in value.items():
        path = prefix + key
        if isinstance(item, dict):
            result.update(_field_values(item, path + "."))
        else:
            result[path] = item
    return result


def metadata(record: dict) -> dict:
    result = {"id": "", "status": "recorded", "date_submitted": "", "date_confirmed": "", "date_fixed": "",
              "submission": {"channel": "", "link": "", "response": ""},
              "advisory": {"cve": "", "link": ""},
              "fix": {"status": "", "commit": "", "link": "", "patch_file": "", "fixed_version": ""}}
    verified = [item for item in record.get("upstream_feedback", [])
                if (item.get("document") or {}).get("verified_maintainer") is True]
    if verified:
        latest = verified[-1]
        result["submission"].update(channel="GitHub", link=latest["document"].get("url", ""),
                                     response=latest.get("message", ""))
        if latest.get("decision") in ("accepted", "fixed"):
            result["status"] = "confirmed"
        if latest.get("decision") == "fixed":
            result["fix"]["status"] = "fixed"
    for key, value in (record.get("disclosure") or {}).items():
        if key in ("submission", "advisory", "fix") and isinstance(value, dict):
            result[key].update(value)
        else:
            result[key] = value
    if verified:
        latest = verified[-1]
        updates = {"submission.channel": "GitHub", "submission.link": latest["document"].get("url", ""),
                   "submission.response": latest.get("message", "")}
        if latest.get("decision") in ("accepted", "fixed"):
            updates["status"] = "confirmed"
        if latest.get("decision") == "fixed":
            updates["fix.status"] = "fixed"
        times = record.get("disclosure_fields_updated_at_ns") or {}
        for field, value in updates.items():
            edited = times.get(field, record.get("disclosure_updated_at_ns"))
            if edited is None or latest.get("recorded_at_ns", 0) <= edited:
                continue
            keys = field.split(".")
            if len(keys) == 1:
                result[field] = value
            else:
                result[keys[0]][keys[1]] = value
    return result


def _date(value: str) -> str:
    try:
        parsed = datetime.date.fromisoformat(value)
    except ValueError as exc:
        raise ConfigError("disclosure dates use YYYY-MM-DD") from exc
    if parsed.isoformat() != value:
        raise ConfigError("disclosure dates use YYYY-MM-DD")
    return value


def _url(value: str) -> str:
    parsed = urlparse(value)
    if parsed.scheme not in ("https", "http") or not parsed.netloc or parsed.username or parsed.password:
        raise ConfigError("disclosure links must be HTTP(S) URLs without credentials")
    return value


def update(run_dir: Path, finding_id: str, changes: dict, *, patch: Path | None = None,
           verification: Path | None = None) -> dict:
    from fbv3.history import record_revision
    from fbv3.locks import run_lock
    from fbv3.policy_cli import refresh_report
    from fbv3.store import Store
    from fbv3.triage import _read, sha256, write_finding

    root = run_dir.resolve()
    if not (root / "fbv3.sqlite").is_file():
        raise ConfigError(f"no run found in {root}")
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", finding_id):
        raise ConfigError("select one saved finding ID")
    schema = {"status": None, "date_submitted": None, "date_confirmed": None, "date_fixed": None,
              "severity": None, "cwe": None, "affected_versions": None, "discoverer": None, "notes": None,
              "submission": {"channel", "link", "response"}, "advisory": {"cve", "link"},
              "fix": {"status", "commit", "link", "fixed_version", "fix_description"}}
    if set(changes) - schema.keys() or any(
        (not isinstance(value, str) if schema[key] is None else
         not isinstance(value, dict) or set(value) - schema[key] or any(not isinstance(item, str) for item in value.values()))
        for key, value in changes.items()):
        raise ConfigError("unknown or invalid disclosure metadata fields")
    if changes.get("status") not in (None, "recorded", "submitted", "confirmed"):
        raise ConfigError("disclosure status must be recorded, submitted, or confirmed")
    if changes.get("severity") not in (None, "", "critical", "high", "medium", "low", "info"):
        raise ConfigError("invalid disclosure severity")
    if changes.get("cwe") and not re.fullmatch(r"CWE-[1-9][0-9]*", changes["cwe"]):
        raise ConfigError("CWE must use CWE-NNN format")
    if (changes.get("fix") or {}).get("status") not in (None, "fixed", "pending"):
        raise ConfigError("fix status must be fixed or pending")
    for key in ("date_submitted", "date_confirmed", "date_fixed"):
        if changes.get(key):
            _date(changes[key])
    for group in ("submission", "advisory", "fix"):
        if (changes.get(group) or {}).get("link"):
            _url(changes[group]["link"])
    cve = (changes.get("advisory") or {}).get("cve")
    if cve and not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", cve):
        raise ConfigError("CVE must use CVE-YYYY-NNNN format")
    if cve:
        changes = {**changes, "id": cve}
    if patch is not None and (not patch.is_file() or patch.is_symlink()):
        raise ConfigError("--patch needs an existing regular patch file")
    with run_lock(root, "disclosure"):
        store = Store(root)
        try:
            rows = store._rows("SELECT * FROM runs ORDER BY started_at DESC LIMIT 1")
            if not rows or rows[0]["status"] == "running":
                raise ConfigError("disclosure metadata requires a finished run")
            store.run_id = rows[0]["id"]
            rec = next((item for item in store.triages() if item["id"] == finding_id), None)
            dest = root / "results/findings" / finding_id
            if rec is None or not dest.is_dir() or dest.is_symlink():
                raise ConfigError(f"unknown or missing finding {finding_id}")
            previous_record = copy.deepcopy(rec)
            verification_result = None
            if verification is not None:
                from fbv3.verify_fix import inspect_saved
                verification = verification.resolve(strict=True)
                verification_result = inspect_saved(verification, rec, _read(root / "results/environment/manifest.json"))
                if patch is not None and sha256(patch) != verification_result["patch_sha256"]:
                    raise ConfigError("--patch differs from the patch in --verification")
                patch = verification / "patch.diff"
            if not changes and patch is None:
                return metadata(rec)
            crash = next((item for item in store.crashes() if item["id"] in rec.get("crash_ids", [])), None)
            if crash is None:
                raise ConfigError("the finding's original crash record is missing")
            previous = root / "results/history" / (finding_id + "-disclosure-" + uuid.uuid4().hex[:12])
            previous.parent.mkdir(parents=True, exist_ok=True)
            shutil.copytree(dest, previous, symlinks=True)
            record_revision(previous, cause="disclosure metadata")
            values = copy.deepcopy(rec.get("disclosure") or {})
            for key, value in changes.items():
                if isinstance(value, dict):
                    values.setdefault(key, {}).update(value)
                else:
                    values[key] = value
            if verification_result is not None:
                target = dest / "disclosure/fix-verifications" / verification_result["evidence_sha256"]
                if any(parent.is_symlink() for parent in (target, target.parent, target.parent.parent)):
                    raise ConfigError("saved disclosure files must not be symbolic links")
                if not target.exists():
                    temporary = dest.parent / (".fix-verification-" + uuid.uuid4().hex)
                    try:
                        shutil.copytree(verification, temporary, symlinks=True)
                        inspect_saved(temporary, rec, _read(root / "results/environment/manifest.json"))
                        target.parent.mkdir(parents=True, exist_ok=True)
                        temporary.rename(target)
                    finally:
                        if temporary.exists():
                            shutil.rmtree(temporary)
                else:
                    inspect_saved(target, rec, _read(root / "results/environment/manifest.json"))
                values.setdefault("fix", {}).update(
                    verification_file=(target / "fix-verification.json").relative_to(dest).as_posix(),
                    verification_sha256=sha256(target / "fix-verification.json"),
                    verification_passed=True,
                    verification_binding=verification_binding(rec, _read(root / "results/environment/manifest.json")))
            if patch is not None:
                patch_digest = sha256(patch)
                target = dest / "disclosure/patches" / (patch_digest + ".diff")
                if any(parent.is_symlink() for parent in (target, target.parent, target.parent.parent)):
                    raise ConfigError("saved disclosure files must not be symbolic links")
                target.parent.mkdir(parents=True, exist_ok=True)
                if target.exists() and sha256(target) != patch_digest:
                    raise ConfigError("saved content-addressed patch has changed")
                if not target.exists():
                    temporary = target.parent / (".patch-" + uuid.uuid4().hex)
                    try:
                        shutil.copyfile(patch, temporary)
                        if sha256(temporary) != patch_digest:
                            raise ConfigError("patch changed while it was being copied")
                        temporary.replace(target)
                    finally:
                        temporary.unlink(missing_ok=True)
                values.setdefault("fix", {}).update(patch_file=target.relative_to(dest).as_posix(), patch_sha256=patch_digest)
            updated_at = time.time_ns()
            old_values = _field_values(rec.get("disclosure") or {})
            times = dict(rec.get("disclosure_fields_updated_at_ns") or {})
            for field in old_values:
                times.setdefault(field, rec.get("disclosure_updated_at_ns", updated_at))
            explicit = _field_values(changes)
            for field, value in _field_values(values).items():
                if field in explicit or field not in old_values or value != old_values[field]:
                    times[field] = updated_at
            rec["disclosure"] = values
            archive_superseded_verification(rec, dest, _read(root / "results/environment/manifest.json"), previous=previous_record)
            rec["disclosure_updated_at_ns"] = updated_at
            rec["disclosure_fields_updated_at_ns"] = times
            store.set_triage(rec["id"], rec["harness"], rec["status"], rec)
            write_finding(dest, rec, crash, _read(root / "results/environment/manifest.json"))
            store.emit("disclosure_updated", finding_id=finding_id, fields=sorted(changes), patch=patch is not None)
            refresh_report(store, root)
            return metadata(rec)
        finally:
            store.close()


def command(args) -> int:
    changes = {}
    for argument, path in (("status", "status"), ("submitted_at", "date_submitted"),
            ("severity", "severity"), ("cwe", "cwe"), ("affected_versions", "affected_versions"),
            ("discoverer", "discoverer"), ("fix_description", "fix.fix_description"),
            ("confirmed_at", "date_confirmed"), ("fixed_at", "date_fixed"),
            ("channel", "submission.channel"), ("url", "submission.link"),
            ("cve", "advisory.cve"), ("advisory_url", "advisory.link"),
            ("fix_status", "fix.status"), ("fix_commit", "fix.commit"),
            ("fix_url", "fix.link"), ("fixed_version", "fix.fixed_version")):
        value = getattr(args, argument, None)
        if value is not None:
            keys = path.split(".")
            if len(keys) == 1:
                changes[keys[0]] = value
            else:
                changes.setdefault(keys[0], {})[keys[1]] = value
    if args.response_file:
        try:
            changes.setdefault("submission", {})["response"] = Path(args.response_file).read_text(encoding="utf-8")
        except OSError as exc:
            raise ConfigError(f"cannot read response file: {exc}") from exc
    if args.notes_file:
        try:
            changes["notes"] = Path(args.notes_file).read_text(encoding="utf-8")
        except OSError as exc:
            raise ConfigError(f"cannot read notes file: {exc}") from exc
    result = update(Path(args.run_dir), args.finding, changes, patch=Path(args.patch) if args.patch else None,
                    verification=Path(args.verification) if args.verification else None)
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0


def add_command(sub) -> None:
    p = sub.add_parser("disclosure", help="view or record local submission, advisory, and fix metadata")
    p.add_argument("run_dir")
    p.add_argument("finding")
    p.add_argument("--status", choices=("recorded", "submitted", "confirmed"))
    p.add_argument("--severity", choices=("critical", "high", "medium", "low", "info"))
    p.add_argument("--cwe", help="reviewed weakness identifier, such as CWE-787")
    p.add_argument("--affected-versions", help="reviewed affected release range; the tested commit remains in the report")
    p.add_argument("--discoverer", help="researcher credit for this finding")
    p.add_argument("--notes-file", help="UTF-8 file containing additional report notes")
    p.add_argument("--channel")
    p.add_argument("--url", help="existing submission URL")
    p.add_argument("--response-file", help="file containing the maintainer response")
    p.add_argument("--submitted-at", metavar="YYYY-MM-DD")
    p.add_argument("--confirmed-at", metavar="YYYY-MM-DD")
    p.add_argument("--fixed-at", metavar="YYYY-MM-DD")
    p.add_argument("--cve")
    p.add_argument("--advisory-url")
    p.add_argument("--fix-status", choices=("fixed", "pending"))
    p.add_argument("--fix-commit")
    p.add_argument("--fix-url")
    p.add_argument("--fixed-version")
    p.add_argument("--fix-description")
    p.add_argument("--patch", help="local patch to retain with the report")
    p.add_argument("--verification", help="completed verify-fix directory to retain with this finding")
    p.set_defaults(func=command)
