"""Read and compare the preserved revisions of a finding, fully offline."""

from __future__ import annotations

import difflib
import json
import tempfile
import time
from pathlib import Path

from fbv3 import report
from fbv3.config import ConfigError
from fbv3.files import atomic_text
from fbv3.budget import remaining_timeout


def record_revision(directory: Path, *, cause: str, feedback_id: str = "") -> None:
    metadata = {"archived_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "archived_at_ns": time.time_ns(), "cause": cause, "feedback_id": feedback_id}
    atomic_text(directory / "revision.json", json.dumps(metadata, indent=2) + "\n")


def _read(path: Path) -> dict:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ConfigError(f"cannot read report revision {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise ConfigError(f"invalid report revision: {path}")
    return value


def _changes(before: dict, after: dict) -> dict:
    changes = {}
    for key in ("status", "upstream_status", "reason", "input_sha256", "feedback_pending", "upstream_feedback", "feedback_resolution", "disclosure"):
        if before.get(key) != after.get(key):
            changes[key] = {"before": before.get(key), "after": after.get(key)}
    old, new = before.get("analysis") or {}, after.get("analysis") or {}
    for key in sorted(old.keys() | new.keys()):
        if old.get(key) != new.get(key):
            changes["analysis." + key] = {"before": old.get(key), "after": new.get(key)}
    old, new = report.reportability(before)["checks"], report.reportability(after)["checks"]
    for key in sorted(old.keys() | new.keys()):
        if old.get(key) != new.get(key):
            changes["checks." + key] = {"before": old.get(key), "after": new.get(key)}
    return changes


def inspect_history(path: Path, *, finding_id: str = "", revision: str = "", diff: bool = False, deadline: float | None = None) -> dict:
    from fbv3.bundles import verify_bundle
    from fbv3.replay import _extract, _select
    path = path.resolve()
    remaining_timeout(1, deadline)
    if path.is_file():
        verify_bundle(path, deadline=deadline)
        with tempfile.TemporaryDirectory(prefix="fbv3-history-") as temporary:
            root = Path(temporary) / "report"
            _extract(path, root, deadline=deadline)
            return inspect_history(root, finding_id=finding_id, revision=revision, diff=diff, deadline=deadline)
    current = _select(path, finding_id)
    record = _read(current / "triage.json")
    root = current.parent.parent.parent
    fid = record.get("id", current.name)
    saved = []
    for directory in (root / "results/history").glob("*"):
        remaining_timeout(1, deadline)
        if directory.is_symlink() or not directory.is_dir() or not (directory / "triage.json").is_file():
            continue
        previous = _read(directory / "triage.json")
        if previous.get("id") != fid:
            continue
        metadata = _read(directory / "revision.json") if (directory / "revision.json").is_file() else {}
        stamp = metadata.get("archived_at_ns") or (directory / "triage.json").stat().st_mtime_ns
        saved.append((stamp, directory.name, directory, previous, metadata))
    saved.sort(key=lambda item: (item[0], item[1]))
    saved.append((0, "current", current, record, {"cause": "current"}))
    revisions = []
    for stamp, name, directory, item, metadata in saved:
        remaining_timeout(1, deadline)
        revisions.append({"revision": name, "directory": directory.relative_to(root).as_posix(),
            "archived_at": metadata.get("archived_at", ""), "cause": metadata.get("cause", "legacy revision"),
            "feedback_id": metadata.get("feedback_id", ""), "status": item.get("status", ""),
            "upstream_status": item.get("upstream_status", ""), "reportable": report.is_reportable(item),
            "reason": item.get("reason", ""), "feedback_count": len(item.get("upstream_feedback") or [])})
    result = {"finding_id": fid, "revisions": revisions}
    if revision or diff:
        choices = {item[1]: item for item in saved[:-1]}
        selected = revision or (saved[-2][1] if len(saved) > 1 else "")
        if selected not in choices:
            raise ConfigError("select a saved revision; available: " + (", ".join(choices) or "none"))
        before = choices[selected]
        result.update(compared_revision=selected, changes=_changes(before[3], record))
        if diff:
            try:
                old_text = (before[2] / "report.md").read_text(encoding="utf-8").splitlines(keepends=True)
                new_text = (current / "report.md").read_text(encoding="utf-8").splitlines(keepends=True)
            except OSError as exc:
                raise ConfigError(f"cannot read saved Markdown report: {exc}") from exc
            result["diff"] = "".join(difflib.unified_diff(old_text, new_text, fromfile=selected + "/report.md", tofile="current/report.md"))
    return result


def command(args) -> int:
    from fbv3.cli import _budget_seconds
    result = inspect_history(Path(args.report_path), finding_id=args.finding or "", revision=args.revision or "", diff=args.diff,
                             deadline=time.monotonic() + _budget_seconds(args.budget))
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        print(result["finding_id"])
        for item in result["revisions"]:
            print(f"{item['revision']}  {item['status']}  upstream={item['upstream_status'] or '-'}  "
                  f"ready={'yes' if item['reportable'] else 'no'}  {item['archived_at']}  {item['cause']}")
        if "changes" in result:
            print("Changed fields: " + (", ".join(result["changes"]) or "none"))
        if result.get("diff"):
            print(result["diff"], end="")
    return 0


def add_command(sub) -> None:
    p = sub.add_parser("history", help="inspect and compare preserved report revisions offline")
    p.add_argument("report_path", help="run directory, finding directory, or exported report archive")
    p.add_argument("--finding", help="finding ID when the report has multiple findings")
    p.add_argument("--revision", help="compare this saved revision with the current report")
    p.add_argument("--diff", action="store_true", help="show a Markdown diff (default: most recent saved revision)")
    p.add_argument("--json", action="store_true")
    p.add_argument("--budget", type=float, default=20, metavar="MINUTES", help="whole history inspection time limit (default 20)")
    p.set_defaults(func=command)
