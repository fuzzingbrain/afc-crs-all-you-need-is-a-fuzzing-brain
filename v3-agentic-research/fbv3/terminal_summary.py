"""Readable, copyable findings tables for plain terminals and redirected logs."""

from __future__ import annotations

import re
import shutil
import textwrap
import unicodedata
from pathlib import Path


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
    from fbv3.security_impact import record_summary as impact_summary
    from fbv3.display import absolute_path
    from fbv3.triage import needs_retriage
    triage = summary.get("triage") or {}
    findings = triage.get("findings") or []
    untriaged = triage.get("untriaged", max(0, int(summary.get("distinct_bugs") or 0) - len(findings)))
    operation = summary.get("operation") or {}
    sessions = summary.get("sessions") or {}
    tool = summary.get("tool") or {}
    if not isinstance(tool, dict):
        tool = {}
    rows = []
    for finding in findings:
        ready = report.reportability(finding)
        rows.append({"id": finding.get("id", ""), "title": (finding.get("analysis") or {}).get("title") or "",
                     "status": finding.get("status") or "needs_review", "reason": finding.get("reason") or "",
                     "report": report.finding_path(summary, finding), "reportable": ready["reportable"],
                     "readiness": ready["readiness"],
                     "impact": impact_summary(finding, verified=ready["checks"]["security_impact"]),
                     "blocked_by": ready["blocked_by"], "upstream_status": finding.get("upstream_status") or "",
                     "upstream": report.upstream_links(finding),
                     "verification": {"harness": ready["checks"]["harness_replay"],
                         "stable": ready["checks"]["stable_replay"],
                         "production": ready["checks"]["production_reproduction"],
                         "review": ready["checks"]["production_review"],
                         "security": ready["checks"]["security_impact"]}})
    states = (summary.get("vhs") or {}).get("by_status") or {}
    work = {"verification": sum(states.get(key, 0) for key in ("pending_verify", "verifying")),
            "poc": sum(states.get(key, 0) for key in ("pending_poc", "generating_poc", "poc_failed")),
            "functions": sum(max(0, int(group.get("functions_queued") or 0) - int(group.get("functions_analysed") or 0))
                             for group in summary.get("logic_groups") or []),
            "harnesses": sum(item.get("status") in ("failed", "deferred") for item in summary.get("harnesses") or []),
            "triage": untriaged + sum(needs_retriage(finding) for finding in findings),
            "raw_inputs": (summary.get("raw_crashes") or {}).get("pending", 0)}
    actions = []
    root = Path(summary["run_dir"]) if summary.get("run_dir") else None
    analyzed = summary.get("program_analysis") or {}
    selection = (analyzed.get("selection") or {}).get("targets") or []
    selected = {item.get("function") for item in selection}
    from fbv3.lg_selection import skip_notes
    program = {"skipped": list(skip_notes(analyzed.get("selection"))),
               "status": analyzed.get("status") or "", "language": summary.get("language") or "",
               "report": (absolute_path(summary["archive_path"]) + "!/results/program/program.md"
                          if summary.get("archive_path") else absolute_path(root / "results/program/program.md"))
                         if root and analyzed else "",
               "entries": [{"function": item.get("function") or "", "rank": item.get("rank", number),
                            "selected": item.get("function") in selected,
                            "reason": item.get("selection_reason") or ""}
                           for number, item in enumerate((analyzed.get("analysis") or {}).get("candidates") or [], 1)]}
    listed = {entry["function"] for entry in program["entries"]}
    for item in selection:
        function = item.get("function") or ""
        if function and function not in listed:
            program["entries"].append({"function": function, "rank": None, "selected": True,
                                       "reason": item.get("description") or "Selected explicitly for this run."})
            listed.add(function)
    targets = []
    for group in summary.get("logic_groups") or []:
        covered = group.get("coverage_final") or group.get("coverage_initial") or {}
        total = covered.get("functions_total", (group.get("coverage_initial") or {}).get("functions_total"))
        targets.append({"name": group.get("lg") or "", "analysed": group.get("functions_analysed", 0),
                        "planned": group.get("functions_queued"), "reused": group.get("functions_reused", 0),
                        "functions_covered": covered.get("functions_covered"), "functions_total": total,
                        "branches_covered": covered.get("branches_covered"), "branches_total": covered.get("branches_total"),
                        "expanded_functions_measured": covered.get("expanded_functions_measured"),
                        "expanded_branches_covered": covered.get("expanded_branches_covered"),
                        "expanded_branches_total": covered.get("expanded_branches_total"),
                        "coverage_comparison": group.get("coverage_comparison") or {},
                        "breakthroughs": group.get("breakthroughs") or [],
                        "agent_seeds": group.get("seeds", 0), "corpus_inputs": group.get("corpus_inputs"),
                        "context_guidance": group.get("context_guidance") or {},
                        "exploration": group.get("exploration") or {}})
    editable = bool(root and (root / "fbv3.sqlite").is_file() and not summary.get("exported_findings"))
    if editable and summary.get("status") != "running" and not operation.get("running"):
        from fbv3.display import absolute_path, cli_command
        location = absolute_path(root)
        if summary.get("provider_refusal"):
            actions.append({"reason": "Review the stopped provider session before starting another run",
                            "command": cli_command("view", location, "--report")})
        else:
            if work["raw_inputs"]:
                actions.append({"reason": "Replay saved inputs that were not collected",
                                "command": cli_command("collect-crashes", location, "--budget", 20)})
            if work["triage"]:
                actions.append({"reason": "Finish independent verification of saved crash reports",
                                "command": cli_command("triage", location, "--budget", 20)})
            unfinished_scan = (summary.get("status") in ("incomplete", "cancelled", "error")
                               and summary.get("end_reason") != "one or more report triages did not finish")
            if work["functions"] or work["verification"] or work["poc"] or work["harnesses"] or unfinished_scan:
                actions.append({"reason": "Continue unfinished work in a new run",
                                "command": cli_command("resume", location, "--budget", 20)})
            if any(item["status"] == "needs_review" for item in rows):
                actions.append({"reason": "Inspect the remaining reportability checks",
                                "command": cli_command("findings", location)})
    return {"format": "fbv3-status-v1", "run_dir": absolute_path(summary["run_dir"]) if summary.get("run_dir") else "",
            "run_id": summary.get("run_id") or "", "name": summary.get("name") or "FBv3",
            "elapsed_minutes": summary.get("elapsed_minutes", 0), "stages": summary.get("stages") or [],
            "tool": {key: tool[key] for key in ("version", "code_sha256", "python", "platform", "machine") if key in tool},
            "operation": {key: operation[key] for key in ("kind", "subject", "status", "running", "elapsed_seconds", "budget_seconds") if key in operation},
            "sessions": {key: sessions[key] for key in ("total", "agent_minutes", "by_status", "active", "local_inference") if key in sessions},
            "status": summary.get("status") or "unknown", "counts": {
                "hypotheses": (summary.get("vhs") or {}).get("total", 0),
                "pocs": (summary.get("vhs") or {}).get("with_poc", 0),
                "crash_groups": summary.get("distinct_bugs", len(findings)),
                "confirmed": sum(f.get("status") == "confirmed" for f in findings),
                "reportable": sum(row["reportable"] for row in rows)}, "findings": rows, "program": program,
            "targets": targets,
            "end_reason": summary.get("end_reason") or "", "remaining_work": work, "next_steps": actions}


def render(summary: dict, *, width: int | None = None) -> str:
    from fbv3.findings import CHECK_NAMES
    from fbv3.report import READINESS_LABELS
    result = data(summary)
    width = max(60, min(width or shutil.get_terminal_size((100, 24)).columns, 140))
    counts = result["counts"]
    lines = ["RUN SUMMARY", f"{_clean(result['name'])}  {_clean(result['run_id'][:12])}  {_clean(result['status'])}",
             _table(("VH", "PoCs", "Crash groups", "Confirmed", "Reportable"),
                    [[counts[k] for k in ("hypotheses", "pocs", "crash_groups", "confirmed", "reportable")]],
                    (5, 5, 12, 9, 10))]
    if result["end_reason"]:
        lines.append(textwrap.fill("Run status: " + _clean(result["end_reason"]), width))
    tool = result["tool"]
    if tool:
        runtime = "Runtime: FBv3 " + _clean(tool.get("version") or "unknown")
        if tool.get("code_sha256"):
            runtime += "; code " + _clean(tool["code_sha256"])[:12]
        if tool.get("python"):
            runtime += "; Python " + _clean(tool["python"])
        lines.append(textwrap.fill(runtime, width))
    operation = result["operation"]
    if operation:
        lines.append(textwrap.fill("Operation: " + _clean(operation.get("kind")) + " "
            + _clean(operation.get("status")) + (" on " + _clean(operation["subject"]) if operation.get("subject") else ""), width))
    for session in result["sessions"].get("active") or []:
        lines.append(textwrap.fill("Active: " + _clean(session.get("backend")) + " / "
            + _clean(session.get("role")) + " / " + _clean(session.get("subject"))
            + f" ({float(session.get('elapsed_seconds') or 0):.0f}s)", width))
    from fbv3.runtime.inference_metrics import describe as describe_inference
    for measured in result["sessions"].get("local_inference") or []:
        lines.append(textwrap.fill("Local inference: " + _clean(describe_inference(measured)), width))
    program = result["program"]
    if program["status"]:
        lines += ["", "ENTRY POINTS", "Analysis: " + _clean(program["status"])
                  + ("; language: " + _clean(program["language"]) if program["language"] else "")]
        if program["entries"]:
            lines.append(_table(("Rank", "Function", "Selected"),
                [[entry["rank"] if entry["rank"] is not None else "-", entry["function"],
                  "yes" if entry["selected"] else "-"] for entry in program["entries"]],
                (4, width - 25, 11)))
            for entry in program["entries"]:
                if entry["selected"]:
                    lines.append("Selected: " + _clean(entry["function"]))
                    if entry["reason"]:
                        lines.append(textwrap.fill("Reason: " + _clean(entry["reason"]), width))
        lines.extend(_clean(note) for note in program["skipped"])
        if program["report"]:
            lines.append("Architecture report: " + _clean(program["report"]))
    if result["targets"]:
        def ratio(current, total):
            return (str(current) if current is not None else "-") + "/" + (str(total) if total is not None else "-")
        lines += ["", "HUNT TARGETS", _table(("Target", "Analysed", "Coverage", "Corpus"),
            [[target["name"], ratio(target["analysed"] + target["reused"],
                                   target["planned"] + target["reused"] if target["planned"] is not None else None),
              ratio(target["functions_covered"], target["functions_total"]),
              target["corpus_inputs"] if target["corpus_inputs"] is not None else "-"]
             for target in result["targets"]], (width - 43, 10, 10, 10)),
            "Analysed includes reused function analyses. Corpus counts saved global inputs."]
        from fbv3.coverage_tables import notes, tables
        for title, headers, rows, description in tables(result["targets"]):
            lengths = [max(_width(_clean(v)) for v in column) for column in zip(headers, *rows)]
            lengths[0] = max(8, width - sum(lengths[1:]) - 3 * len(headers) - 1)
            lines.extend(["", title.upper(), _table(headers, rows, lengths), textwrap.fill(description, width)])
        lines.extend(_clean(line) for line in notes(result["targets"]))
        for target in result["targets"]:
            if target.get("branches_total"):
                lines.append(_clean(target["name"]) + ": function-body branches " + ratio(
                    target.get("branches_covered"), target["branches_total"]) + " taken.")
            if target.get("expanded_functions_measured") and target.get("expanded_branches_total"):
                lines.append(_clean(target["name"]) + ": expanded branches " + ratio(
                    target.get("expanded_branches_covered"), target["expanded_branches_total"]) + " taken.")
            if context := target.get("context_guidance"):
                from fbv3.report import context_summary
                lines.append(textwrap.fill(_clean(target["name"]) + ": context guidance: "
                                           + _clean(context_summary(context)), width))
    if any(result["remaining_work"].values()):
        work = result["remaining_work"]
        lines += ["", "WORK REMAINING", _table(("Analyse", "Verify", "PoC", "Harness", "Triage", "Raw"),
            [[work[key] for key in ("functions", "verification", "poc", "harnesses", "triage", "raw_inputs")]], (7, 6, 5, 7, 6, 8)),
            "Analyse counts planned functions that have not completed source analysis. Raw counts uncollected crash inputs."]
    actions = ["", "NEXT STEPS"] if result["next_steps"] else []
    for action in result["next_steps"]:
        actions += ["  " + action["reason"] + ":", "  " + action["command"]]
    if not result["findings"]:
        lines.append("No triaged findings were recorded.")
        return "\n".join(lines + actions)
    wide = width >= 100
    headers = ["#", "Finding", "Decision", "H S P R I"] + (["Upstream"] if wide else [])
    fixed = [3, 18, 9] + ([15] if wide else [])
    name_width = max(12, width - sum(fixed) - 3 * len(headers) - 1)
    widths = [3, name_width, 18, 9] + ([15] if wide else [])
    rows = []
    for number, item in enumerate(result["findings"], 1):
        evidence = " ".join("Y" if passed else "-" for passed in item["verification"].values())
        rows.append([number, item["id"], READINESS_LABELS[item["readiness"]], evidence] + ([item["upstream_status"] or "-"] if wide else []))
    lines += ["", "FINDINGS", _table(headers, rows, widths),
              "H = harness, S = stable replay, P = production, R = independent review, I = security impact; Y = passed."]
    for number, item in enumerate(result["findings"], 1):
        lines += ["", f"[{number}] {_clean(item['id'])}"]
        if item["title"]:
            lines.append(textwrap.fill(_clean(item["title"]), width, initial_indent="    ", subsequent_indent="    "))
        lines.append("    Decision: " + READINESS_LABELS[item["readiness"]] + "; triage " + _clean(item["status"])
                     + ("; upstream " + _clean(item["upstream_status"]) if item["upstream_status"] else ""))
        if item["impact"]["verified"] or item["impact"]["decision"] == "not_security":
            lines.append(textwrap.fill("Security impact: " + item["impact"]["label"], width,
                                       initial_indent="    ", subsequent_indent="    "))
        if item["reason"]:
            lines.append(textwrap.fill("Reason: " + _clean(item["reason"]), width, initial_indent="    ", subsequent_indent="    "))
        if item["blocked_by"]:
            resolved = item["readiness"] == "resolved"
            if resolved:
                lines.append("    Automatic triage resolved: " + _clean(item["status"]) + ".")
            if "new_upstream_issue" in item["blocked_by"]:
                lines.append(textwrap.fill("Submission held: an existing upstream issue or disposition is recorded.",
                    width, initial_indent="    ", subsequent_indent="    "))
            gates = ", ".join(CHECK_NAMES.get(k, k.replace("_", " ")) for k in item["blocked_by"]
                              if k != "new_upstream_issue" and not (resolved and k == "confirmed_status"))
            if gates:
                lines.append(textwrap.fill(("Unmet checks: " if resolved else "Pending: ") + gates,
                    width, initial_indent="    ", subsequent_indent="    "))
        # Never truncate or hard-wrap paths and URLs: they must remain copyable.
        lines.append("    Report: " + _clean(item["report"]))
        lines.extend("    Upstream: " + link["url"] for link in item["upstream"])
    return "\n".join(lines + actions)
