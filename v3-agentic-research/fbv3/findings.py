"""Inspect saved triage evidence and explain why a finding is reportable."""

from __future__ import annotations

import json
from pathlib import Path

from fbv3 import report
from fbv3.config import ConfigError
from fbv3.store import Store

CHECK_NAMES = {
    "current_policy": "current verification policy",
    "harness_replay": "original harness replay",
    "production_reproduction": "independent production reproduction",
    "crash_path_audit": "P1–P4 crash-path audit",
    "stable_replay": "stable located sanitizer replays",
    "production_review": "independent production bundle review",
    "security_scope": "upstream security scope",
    "upstream_lookup": "upstream issue lookup",
    "upstream_comparisons": "root-cause comparison with existing issues",
    "maintainer_feedback": "response to pending maintainer feedback",
    "confirmed_status": "confirmed triage status",
    "new_upstream_issue": "new report for upstream",
}


def inspect_record(rec: dict, root: Path) -> dict:
    data = rec.get("analysis") or {}
    result = {"id": rec["id"], "title": data.get("title") or rec["id"],
              "status": rec.get("status", ""), "upstream_status": rec.get("upstream_status", ""),
              "reason": rec.get("reason", ""), "report": rec.get("report", ""),
              "tracked_upstream": rec.get("tracked_upstream") or [], **report.reportability(rec)}
    if result["reportable"]:
        result["next_step"] = "The report is ready for human review and upstream submission."
    elif "new_upstream_issue" in result["blocked_by"]:
        result["next_step"] = "Review the existing upstream disposition before submitting another report."
    elif rec.get("status") in ("out_of_scope", "harness_issue", "not_reproduced", "unstable", "harness_only", "duplicate"):
        result["next_step"] = "Review the saved evidence and reason; retriage if you have new information."
    else:
        result["next_step"] = f"fbv3 triage {root} --finding {rec['id']} --budget 20"
    return result


def command(args) -> int:
    root = Path(args.run_dir).resolve()
    if not (root / "fbv3.sqlite").is_file():
        raise ConfigError(f"no run found in {root}")
    store = Store(root)
    try:
        rows = store.triages()
        if args.finding:
            rows = [r for r in rows if r["id"] == args.finding]
            if not rows:
                raise ConfigError(f"unknown finding {args.finding}")
        records = [inspect_record(r, root) for r in rows]
        if args.status:
            records = [r for r in records if r["status"] in args.status]
        if args.reportable:
            records = [r for r in records if r["reportable"]]
        if args.json:
            print(json.dumps(records, indent=2, ensure_ascii=False))
        elif args.finding and records:
            record = records[0]
            print(f"{record['id']}: {record['title']}\nstatus: {record['status']}"
                  + (f"; upstream {record['upstream_status']}" if record['upstream_status'] else ""))
            if record["reason"]:
                print(record["reason"])
            for key, passed in record["checks"].items():
                print(f"[{'pass' if passed else 'pending':7}] {CHECK_NAMES[key]}")
            print(f"report: {root / record['report']}\nnext: {record['next_step']}")
        elif records:
            print(f"{'READY':5} {'STATUS':18} {'UPSTREAM':16} FINDING")
            for record in records:
                print(f"{'yes' if record['reportable'] else 'no':5} {record['status']:18} "
                      f"{record['upstream_status'] or '-':16} {record['id']}")
            print(f"Inspect a finding: fbv3 findings {root} FINDING_ID")
        else:
            print("No matching triaged findings.")
    finally:
        store.close()
    return 0


def add_command(sub) -> None:
    parser = sub.add_parser("findings", help="list saved findings and explain their verification gates")
    parser.add_argument("run_dir")
    parser.add_argument("finding", nargs="?", help="finding ID to inspect")
    parser.add_argument("--status", action="append", help="only this triage status (repeatable)")
    parser.add_argument("--reportable", action="store_true", help="only findings ready for upstream review")
    parser.add_argument("--json", action="store_true")
    parser.set_defaults(func=command)
