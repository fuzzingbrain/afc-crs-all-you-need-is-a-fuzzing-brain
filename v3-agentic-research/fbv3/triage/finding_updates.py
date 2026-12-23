"""Recover a finding replacement interrupted between disk and SQLite writes."""

from __future__ import annotations

import re
import shutil
import time
import uuid
from pathlib import Path

from fbv3.common.config import ConfigError


def record_revision(directory: Path, *, cause: str) -> None:
    from fbv3.triage.triage import _json
    metadata = {"archived_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "archived_at_ns": time.time_ns(), "cause": cause}
    _json(directory / "revision.json", metadata)


def begin(root: Path, finding_id: str, harness: str, previous: Path | None) -> Path:
    from fbv3.triage.triage import _json
    journal = root / "results/triage-transactions" / (finding_id + ".json")
    if journal.exists() or journal.is_symlink():
        raise ConfigError(f"finding {finding_id} has an unfinished update; run `fbv3 triage {root}` again")
    _json(journal, {"version": 1, "finding_id": finding_id, "harness": harness,
        "previous": previous.relative_to(root).as_posix() if previous else "", "started_at": time.time()})
    return journal


def pending(root: Path) -> bool:
    return any((root / "results/triage-transactions").glob("*.json"))


def refresh_report(store, run_dir: Path, *, operation: dict | None = None,
                   packaged: list | None = None) -> dict:
    from fbv3.report import report
    store._x("INSERT OR REPLACE INTO run_metadata (key,value) VALUES ('finalization_state','pending')")
    refresh_metadata(store, run_dir)
    old = report.load(run_dir)
    summary = report.summarize(store, stages=old.get("stages", []),
        harness_runs=old.get("harness_runs", []),
        elapsed_s=float(old.get("elapsed_minutes", 0)) * 60)
    summary.update(error=old.get("error", ""),
                   packaged=old.get("packaged", []) if packaged is None else packaged, run_dir=str(run_dir))
    if operation is not None:
        summary["operation"] = operation
    summary["report"] = str(report.write_markdown(store, summary, run_dir))
    report.write_result(summary, run_dir)
    store._x("INSERT OR REPLACE INTO run_metadata (key,value) VALUES ('finalization_state','complete')")
    return summary


def refresh_metadata(store, root: Path, *, rewrite_reports: bool = False) -> list[str]:
    """Publish committed metadata, optionally rendering current report templates."""
    from fbv3.triage.triage import _read, write_finding
    root = root.resolve()
    crashes = {item["id"]: item for item in store.crashes()}
    environment = _read(root / "results/environment/manifest.json")
    refreshed = []
    for record in store.triages():
        fid = record.get("id", "")
        if not re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]*", fid):
            raise ConfigError("saved finding has an invalid ID")
        dest = root / "results/findings" / fid
        if dest.is_symlink() or not dest.resolve().is_relative_to(root / "results/findings"):
            raise ConfigError("saved finding metadata leaves the results directory")
        if not dest.is_dir():
            continue
        reports_present = all((dest / name).is_file() for name in ("report.md", "issue.md", "VERIFY.md", "vuln.yaml", "crash.json"))
        if not rewrite_reports and reports_present and _read(dest / "triage.json") == record:
            continue
        crash = crashes.get((record.get("crash_ids") or [None])[0])
        if crash is not None:
            write_finding(dest, record, crash, environment)
            refreshed.append(fid)
    return refreshed


def recover(store, root: Path) -> list[dict]:
    from fbv3.report.evidence import inspect_evidence
    from fbv3.triage.triage import _json, _read, write_finding
    actions = []
    root = root.resolve()
    previous_records = {item["id"]: item for item in store.triages()}
    for journal in sorted((root / "results/triage-transactions").glob("*.json")):
        data = _read(journal)
        fid, harness = data.get("finding_id", ""), data.get("harness", "")
        if (journal.is_symlink() or data.get("version") != 1 or not re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]*", fid)
                or journal.name != fid + ".json" or not isinstance(harness, str) or not harness):
            raise ConfigError(f"invalid interrupted finding update: {journal}")
        dest = root / "results/findings" / fid
        old = root / data["previous"] if data.get("previous") else None
        if (not dest.resolve().is_relative_to(root / "results/findings") or dest.is_symlink() or
                (old is not None and (not old.resolve().is_relative_to(root / "results/history") or old.is_symlink()))):
            raise ConfigError("interrupted finding update leaves the saved results")
        def complete(directory):
            if directory is None or not directory.is_dir():
                return None
            record = _read(directory / "triage.json")
            if record.get("id") != fid or record.get("harness") != harness or not isinstance(record.get("status"), str):
                return None
            try:
                checks = inspect_evidence(directory)["checks"]
                return record if all(item["ok"] for item in checks.values()) else None
            except (OSError, ValueError):
                return None
        current = complete(dest)
        if current is not None:
            if current.get("triage_state") == "running":
                current.update(status="needs_review", triage_state="interrupted",
                    reason="Triage was interrupted; the last complete submission and reproduction attempts were recovered.")
                write_finding(dest, current, _read(dest / "crash.json"),
                              _read(root / "results/environment/manifest.json"))
            store.set_triage(fid, harness, current["status"], current)
            action = "checkpoint" if current.get("triage_state") == "interrupted" else "finished"
        else:
            archived = root / "results/history" / (fid + "-interrupted-" + uuid.uuid4().hex[:12])
            archived.parent.mkdir(parents=True, exist_ok=True)
            if dest.exists():
                dest.rename(archived)
            else:
                archived.mkdir()
            record_revision(archived, cause="interrupted finding update")
            if fid in previous_records:
                _json(archived / "previous-record.json", previous_records[fid])
            previous = complete(old)
            if previous is not None:
                shutil.copytree(old, dest, symlinks=True)
                store.set_triage(fid, harness, previous["status"], previous)
                action = "restored"
            else:
                # The raw crash and any partial files remain available. Let
                # package_pending rebuild a conservative current report.
                store._x("DELETE FROM triage WHERE id=?", (fid,))
                action = "pending"
        journal.unlink()
        actions.append({"finding_id": fid, "action": action})
        store.emit("finding_update_recovered", finding_id=fid, action=action)
    return actions
