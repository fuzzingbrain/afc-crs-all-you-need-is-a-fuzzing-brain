"""Readable, copyable findings tables for plain terminals and redirected logs."""

from __future__ import annotations

import re
import shutil
import textwrap
import unicodedata


def _clean(value) -> str:
    # Saved project text must not inject terminal control sequences or rows.
    return re.sub(r"\s+", " ", ''.join(ch for ch in str(value if value is not None else "")
                                      if ch in "\n\r\t" or not unicodedata.category(ch).startswith("C"))).strip()


def _width(value: str) -> int:
    return sum(0 if unicodedata.combining(ch) else 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1
               for ch in value)


def _fit(value, width: int) -> str:
    value = _clean(value)
    if _width(value) > width:
        short = ""
        for ch in value:
            if _width(short + ch) > width - 3:
                break
            short += ch
        value = short + "..."
    return value + " " * max(0, width - _width(value))


def _table(headers, rows, widths) -> str:
    rule = "+" + "+".join("-" * (n + 2) for n in widths) + "+"
    def row(values):
        return "| " + " | ".join(_fit(value, width) for value, width in zip(values, widths)) + " |"
    return "\n".join([rule, row(headers), rule, *(row(values) for values in rows), rule])


def data(summary: dict) -> dict:
    from fbv3 import report
    findings = (summary.get("triage") or {}).get("findings") or []
    rows = []
    for finding in findings:
        ready = report.reportability(finding)
        rows.append({"id": finding.get("id", ""), "title": (finding.get("analysis") or {}).get("title") or "",
                     "status": finding.get("status") or "needs_review", "reason": finding.get("reason") or "",
                     "report": report.finding_path(summary, finding), "reportable": ready["reportable"],
                     "blocked_by": ready["blocked_by"], "upstream_status": finding.get("upstream_status") or "",
                     "upstream": report.upstream_links(finding),
                     "verification": {"harness": bool(finding.get("basic_verified")),
                         "stable": bool((finding.get("stable_replay") or {}).get("passed")),
                         "production": bool(finding.get("production_verified")),
                         "review": ready["checks"]["production_review"]}})
    return {"run_id": summary.get("run_id") or "", "name": summary.get("name") or "FBv3",
            "status": summary.get("status") or "unknown", "counts": {
                "hypotheses": (summary.get("vhs") or {}).get("total", 0),
                "pocs": (summary.get("vhs") or {}).get("with_poc", 0),
                "crash_groups": summary.get("distinct_bugs", len(findings)),
                "confirmed": sum(f.get("status") == "confirmed" for f in findings),
                "reportable": sum(row["reportable"] for row in rows)}, "findings": rows}


def render(summary: dict, *, width: int | None = None) -> str:
    from fbv3.findings import CHECK_NAMES
    result = data(summary)
    width = max(60, min(width or shutil.get_terminal_size((100, 24)).columns, 140))
    counts = result["counts"]
    lines = ["RUN SUMMARY", f"{_clean(result['name'])}  {_clean(result['run_id'][:12])}  {_clean(result['status'])}",
             _table(("VH", "PoCs", "Crash groups", "Confirmed", "Reportable"),
                    [[counts[k] for k in ("hypotheses", "pocs", "crash_groups", "confirmed", "reportable")]],
                    (5, 5, 12, 9, 10))]
    if not result["findings"]:
        lines.append("No triaged findings were recorded.")
        return "\n".join(lines)
    wide = width >= 100
    headers = ["#", "Finding", "Status", "H S P R"] + (["Upstream"] if wide else [])
    fixed = [3, 18, 7] + ([15] if wide else [])
    name_width = max(12, width - sum(fixed) - 3 * len(headers) - 1)
    widths = [3, name_width, 18, 7] + ([15] if wide else [])
    rows = []
    for number, item in enumerate(result["findings"], 1):
        evidence = " ".join("Y" if passed else "-" for passed in item["verification"].values())
        rows.append([number, item["id"], item["status"], evidence] + ([item["upstream_status"] or "-"] if wide else []))
    lines += ["", "FINDINGS", _table(headers, rows, widths),
              "H = harness, S = stable replay, P = production, R = independent review; Y = passed."]
    for number, item in enumerate(result["findings"], 1):
        lines += ["", f"[{number}] {_clean(item['id'])}"]
        if item["title"]:
            lines.append(textwrap.fill(_clean(item["title"]), width, initial_indent="    ", subsequent_indent="    "))
        lines.append("    Decision: " + ("reportable" if item["reportable"] else _clean(item["status"]))
                     + ("; upstream " + _clean(item["upstream_status"]) if item["upstream_status"] else ""))
        if item["reason"]:
            lines.append(textwrap.fill("Reason: " + _clean(item["reason"]), width, initial_indent="    ", subsequent_indent="    "))
        if item["blocked_by"]:
            gates = ", ".join(CHECK_NAMES.get(k, k.replace("_", " ")) for k in item["blocked_by"])
            lines.append(textwrap.fill("Pending: " + gates, width, initial_indent="    ", subsequent_indent="    "))
        # Never truncate or hard-wrap paths and URLs: they must remain copyable.
        lines.append("    Report: " + _clean(item["report"]))
        lines.extend("    Upstream: " + link["url"] for link in item["upstream"])
    return "\n".join(lines)
