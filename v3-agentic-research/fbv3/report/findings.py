"""Inspect saved triage evidence and explain why a finding is reportable."""

from __future__ import annotations

import json
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

from fbv3.common import constants
from fbv3.report import report
from fbv3.common.config import ConfigError
from fbv3.common.store import Store
from fbv3.common.time_limit import argument, remaining_timeout
from fbv3.common.display import absolute_path, cli_command

CHECK_NAMES = {
    "current_policy": "current verification policy",
    "evidence_packaging": "complete preserved crash evidence",
    "harness_replay": "original harness replay",
    "production_reproduction": "independent production reproduction",
    "crash_path_audit": "P1–P4 crash-path audit",
    "stable_replay": "stable located sanitizer replays",
    "production_review": "independent production bundle review",
    "security_impact": "independent security impact and exploitability review",
    "security_scope": "upstream security scope",
    "upstream_lookup": "upstream issue lookup",
    "upstream_comparisons": "root-cause comparison with existing issues",
    "confirmed_status": "confirmed triage status",
    "new_upstream_issue": "no existing upstream report or disposition",
}


def inspect_record(rec: dict, root: Path, *, editable: bool = True) -> dict:
    from fbv3.triage.security_impact import record_summary as impact_summary
    data = rec.get("analysis") or {}
    relative = rec.get("report") or f"results/findings/{rec['id']}/report.md"
    location = (absolute_path(root) + "!/" + relative if root.is_file() else
                absolute_path(root / "report.md") if (root / "triage.json").is_file() else absolute_path(root / relative))
    result = {"id": rec["id"], "title": data.get("title") or rec["id"],
              "status": rec.get("status", ""), "upstream_status": rec.get("upstream_status", ""),
              "reason": rec.get("reason", ""), "report": location,
              **report.reportability(rec)}
    result["impact"] = impact_summary(rec, verified=result["checks"]["security_impact"])
    if result["reportable"]:
        result["next_step"] = "The report is ready for human review and upstream submission."
    elif "new_upstream_issue" in result["blocked_by"]:
        result["next_step"] = "Review the existing upstream disposition before submitting another report."
    elif rec.get("status") in ("out_of_scope", "harness_issue", "not_reproduced", "unstable", "harness_only", "duplicate"):
        result["next_step"] = "Review the saved evidence and reason; retriage if you have new information."
    else:
        result["next_step"] = (cli_command("triage", absolute_path(root), "--finding", rec['id'], "--time-limit", "20m") if editable else
            "Retriage the original saved run to finish these checks; this report copy can be inspected with findings and reproduce.")
    return result


@contextmanager
def saved_findings(path: Path, *, deadline: float | None = None):
    """Yield the current records of a run, a finding, or a verified export."""
    root = path.resolve()
    remaining_timeout(1, deadline)
    if root.is_file():
        from fbv3.report.bundles import verify_bundle
        from fbv3.triage.replay import _extract
        verify_bundle(root, deadline=deadline)
        with tempfile.TemporaryDirectory(prefix="fbv3-findings-") as temporary:
            extracted = Path(temporary) / "report"
            _extract(root, extracted, deadline=deadline)
            with saved_findings(extracted, deadline=deadline) as (rows, _, _editable):
                yield rows, root, False
        return
    if (root / "fbv3.sqlite").is_file():
        store = Store(root)
        try:
            yield store.triages(), root, True
        finally:
            store.close()
        return
    paths = [root / "triage.json"] if (root / "triage.json").is_file() else sorted((root / "results/findings").glob("*/triage.json"))
    if not paths:
        summary = report.load(root)
        if summary:
            yield (summary.get("triage") or {}).get("findings", []), root, False
            return
        raise ConfigError(f"no saved findings found in {root}")
    rows = []
    for path in paths:
        remaining_timeout(1, deadline)
        try:
            item = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(item, dict) or not item.get("id"):
                raise ValueError("missing finding ID")
        except (OSError, ValueError) as exc:
            raise ConfigError(f"cannot read finding {path}: {exc}") from exc
        rows.append(item)
    yield rows, root, False


def command(args) -> int:
    from fbv3.report.terminal_summary import _clean
    deadline = time.monotonic() + args.time_limit
    with saved_findings(Path(args.run_dir), deadline=deadline) as (rows, root, editable):
        if args.finding:
            rows = [r for r in rows if r["id"] == args.finding]
            if not rows:
                raise ConfigError(f"unknown finding {args.finding}")
        records = [inspect_record(r, root, editable=editable) for r in rows]
        if args.status:
            records = [r for r in records if r["status"] in args.status]
        if args.reportable:
            records = [r for r in records if r["reportable"]]
        if args.json:
            print(json.dumps(records, indent=2, ensure_ascii=False))
        elif args.finding and records:
            record = records[0]
            print(f"{_clean(record['id'])}: {_clean(record['title'])}\nstatus: {_clean(record['status'])}"
                  + (f"; upstream {_clean(record['upstream_status'])}" if record['upstream_status'] else ""))
            if record["reason"]:
                print(_clean(record["reason"]))
            print("decision: " + report.READINESS_LABELS[record["readiness"]])
            print("security impact: " + record["impact"]["label"])
            if record["impact"]["verified"]:
                print("observed effect: " + _clean(record["impact"]["observed_effect"]))
                print("limitations: " + _clean(record["impact"]["limitations"]))
            for key, passed in record["checks"].items():
                state = "pass" if passed else "blocked" if key == "new_upstream_issue" or record["readiness"] == "resolved" else "pending"
                print(f"[{state:7}] {CHECK_NAMES[key]}")
            print(f"report: {_clean(record['report'])}\nnext: {_clean(record['next_step'])}")
        elif records:
            print(f"{'READY':5} {'STATUS':18} {'UPSTREAM':16} FINDING")
            for record in records:
                print(f"{'yes' if record['reportable'] else 'no':5} {_clean(record['status']):18} "
                      f"{_clean(record['upstream_status']) or '-':16} {_clean(record['id'])}")
            print("Inspect a finding: " + cli_command("findings", absolute_path(root), "FINDING_ID"))
        else:
            print("No matching triaged findings.")
    return 0


def add_command(sub) -> None:
    parser = sub.add_parser("findings", help="inspect a saved run, report archive, or finding and explain its verification gates")
    parser.add_argument("run_dir", help="run directory, exported report archive, or finding directory")
    parser.add_argument("finding", nargs="?", help="finding ID to inspect")
    parser.add_argument("--status", action="append", help="only this triage status (repeatable)")
    parser.add_argument("--reportable", action="store_true", help="only findings ready for upstream review")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--time-limit", type=argument, default=constants.COMMAND_SECONDS, metavar="TIME", help="most time for the inspection (default 20m)")
    parser.set_defaults(func=command)
