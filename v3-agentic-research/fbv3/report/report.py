"""Turn a run's store into the summary ``result.json`` and a readable report."""

from __future__ import annotations

import json
import shutil
import sqlite3
import time
from pathlib import Path
from urllib.parse import urlsplit

from fbv3.common.files import atomic_text
from fbv3.agent import inference_metrics

READINESS_LABELS = {"ready": "Reportable", "needs_review": "Needs review", "held": "Held", "resolved": "Resolved"}


def context_summary(context: dict) -> str:
    value = (f"{context.get('seeds', 0)} measured seeds, {context.get('contexts', 0)} contexts, "
             f"{context.get('mutators', 0)} mutators, {context.get('attempts', context.get('trials', 0))} completed attempts, "
             f"{context.get('gains', 0)} useful attempts; "
             f"engine: {context.get('engine_scheduling', 'corpus_worker')}")
    for key, label in (("infrastructure_errors", "execution failures"), ("measurement_errors", "measurement failures"),
                       ("mutation_errors", "failed mutations"),
                       ("exploration_attempts", "retained exploration reports"),
                       ("retry_exhausted", "exhausted mutation retries"),
                       ("measurement_retry_exhausted", "exhausted measurement retries")):
        if context.get(key):
            value += f"; {context[key]} {label}"
    if context.get("call_observations"):
        value += (f"; {context.get('available_call_observations', 0)} / {context['call_observations']} "
                  "verified JVM call observations")
    if context.get("error"):
        value += "; error: " + str(context["error"])
    return value


def merge_recursions(crashes: list[dict]) -> list[list[dict]]:
    """Group crashes that are one unbounded-recursion defect seen several ways.

    A stack overflow's top frames are wherever the stack ran out, so the
    signature splits one recursive scanner into several "distinct" crashes.
    toml11 gave two: one cycling through skip_array_like, one through
    skip_inline_table_like and skip_array_like together -- one defect, two
    signatures. Crashes whose recursion cycles share a function are grouped;
    everything else stands alone.
    """
    from fbv3.core.fuzz.signature import cycles_overlap, recursion_locations
    located = {id(crash): {**crash, "recursion_locations": sorted(recursion_locations(crash))}
               for crash in crashes if crash.get("cycle")}
    groups: list[list[dict]] = []
    for c in crashes:
        cycle = set(c.get("cycle") or [])
        if not cycle:
            groups.append([c])
            continue
        matches = [i for i, g in enumerate(groups)
                   if any(other.get("cycle") and cycles_overlap(located[id(c)], located[id(other)]) for other in g)]
        if not matches:
            groups.append([c])
            continue
        merged = [o for i in matches for o in groups[i]] + [c]
        groups[matches[0]] = merged
        for i in reversed(matches[1:]):
            del groups[i]
    return groups


def _bucket(rows: list[dict], key: str) -> dict[str, int]:
    out: dict[str, int] = {}
    for r in rows:
        out[str(r.get(key))] = out.get(str(r.get(key)), 0) + 1
    return dict(sorted(out.items()))


def upstream_links(finding: dict) -> list[dict]:
    """Only the public links of saved issue matches."""
    items = list((finding.get("existing_issue_gate") or {}).get("matched") or [])
    links, seen = [], set()
    for item in items:
        url = str(item.get("url") or "")
        try:
            parsed = urlsplit(url)
            safe = parsed.scheme in ("http", "https") and bool(parsed.hostname) and not parsed.username and not parsed.password
        except ValueError:
            safe = False
        if not safe or any(ord(ch) < 33 or ord(ch) == 127 for ch in url) or "\\" in url or url in seen:
            continue
        seen.add(url)
        links.append({"url": url, "title": str(item.get("title") or url)})
    return links


def finding_path(summary: dict, finding: dict) -> str:
    from fbv3.common.display import absolute_path
    name = finding.get("report") or f"results/findings/{finding.get('id', '')}/report.md"
    if summary.get("archive_path"):
        return absolute_path(summary["archive_path"]) + "!/" + str(name).lstrip("/")
    root = summary.get("run_dir")
    return absolute_path(Path(root) / name) if root else str(name)


def is_reportable(finding: dict) -> bool:
    """Use the same current verification gates for every report format."""
    return reportability(finding)["reportable"]


def reportability(finding: dict) -> dict:
    """Explain exactly which verification or upstream gate blocks a report."""
    from fbv3.triage.triage import needs_retriage, verification_checks
    checks = verification_checks(finding)
    checks["confirmed_status"] = finding.get("status") == "confirmed"
    checks["new_upstream_issue"] = finding.get("upstream_status") not in (
        "accepted", "fixed", "duplicate", "known_issue", "not_security", "rejected") and not bool(
        (finding.get("existing_issue_gate") or {}).get("matched"))
    reportable = all(checks.values())
    status = finding.get("status") or "needs_review"
    if reportable:
        readiness = "ready"
    elif status == "needs_review" or needs_retriage(finding):
        readiness = "needs_review"
    elif status in ("duplicate", "out_of_scope", "harness_issue", "not_reproduced", "unstable", "harness_only"):
        readiness = "resolved"
    elif not checks["new_upstream_issue"]:
        readiness = "held"
    else:
        readiness = "needs_review"
    return {"reportable": reportable, "readiness": readiness, "checks": checks,
            "blocked_by": [key for key, passed in checks.items() if not passed]}


def _recorded_tool(run_dir: Path) -> dict:
    try:
        value = json.loads((Path(run_dir) / "results/tool.json").read_text(encoding="utf-8"))
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError):
        return {}


def summarize(store, *, status: str = "", end_reason: str = "", stages: list[str] | None = None,
              harness_runs: list[dict] | None = None, elapsed_s: float = 0.0) -> dict:
    run = store.run()
    if stages is None or harness_runs is None:
        rows = store._rows("SELECT value FROM run_metadata WHERE key='finalization_context'")
        try:
            context = json.loads(rows[0]["value"]) if rows else {}
        except (ValueError, TypeError):
            context = {}
        if isinstance(context, dict):
            if stages is None:
                stages = context.get("stages")
            if harness_runs is None:
                harness_runs = context.get("harness_runs")
    sessions = store.sessions()
    vhs = store.vhs()
    crashes = store.crashes()
    harnesses = store.harnesses()
    triages = store.triages()
    # Triage runs separately for each harness version, even when two reach
    # the same recursion cycle. Count the actual report queue, not the global
    # deduplicated bug count, including crashes without a packaged report.
    from fbv3.triage.triage import crashed_versions, finding_queue
    saved_findings = {item.get("id") for item in triages}
    untriaged = sum(len(finding_queue(store, harness, skip_ids=saved_findings)) for harness in crashed_versions(store))
    from fbv3.common.operations import current as current_operation
    operation = current_operation(store)
    refusal_rows = store._rows("SELECT value FROM run_metadata WHERE key='provider_refusal'")
    refusal = json.loads(refusal_rows[0]["value"]) if refusal_rows else None
    extra_usage = store.extra_usage()
    model_cost = store.model_cost()
    continuation_rows = store._rows("SELECT value FROM run_metadata WHERE key='continuation_imported'")
    try:
        continued_coverage = json.loads((Path(store.run_dir) / "results/continuation.json").read_text()).get("coverage_profiles") or {}
    except (OSError, ValueError, AttributeError):
        continued_coverage = {}
    try:
        source_info = json.loads((Path(store.run_dir) / "results/source.json").read_text(encoding="utf-8"))
    except (OSError, ValueError, AttributeError):
        source_info = {}
    if not isinstance(source_info, dict):
        source_info = {}
    try:
        threat_model = json.loads((Path(store.run_dir) / "results/threat_model/lgs.json").read_text())
    except (OSError, ValueError):
        threat_model = {}
    try:
        security_rules = json.loads((Path(store.run_dir) / "results/security_rules.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        security_rules = {}
    from fbv3.common.crash_inputs import deferred_count, read as read_raw_input
    raw_inputs = [read_raw_input(path) for path in (Path(store.run_dir) / "results/raw-crashes").glob("*/*.json")
                  if path.name != "runtime.json"]
    unimported = sum(deferred_count(path) for path in (Path(store.run_dir) / "results/raw-crashes").glob("*")
                     if path.is_dir() and not path.is_symlink())
    return {
        "run_dir": str(Path(store.run_dir).resolve()),
        "run_id": run.get("id", store.run_id),
        "parent_run_id": json.loads(run.get("task") or "{}").get("parent_run_id", ""),
        "continued_hypotheses": int(continuation_rows[0]["value"]) if continuation_rows else 0,
        "continued_coverage": continued_coverage,
        "name": run.get("name", ""),
        "project": json.loads(run.get("task") or "{}").get("project", ""),
        "language": json.loads(run.get("task") or "{}").get("language", ""),
        "source": source_info,
        "tool": _recorded_tool(store.run_dir),
        "threat_model": threat_model if isinstance(threat_model, dict) else {},
        "security_rules": security_rules if isinstance(security_rules, dict) else {},
        "status": status or run.get("status", "running"),
        **({"provider_refusal": refusal} if refusal else {}),
        **({"extra_usage": extra_usage} if extra_usage else {}),
        **({"model_cost": model_cost} if model_cost else {}),
        **({"operation": operation} if operation else {}),
        "end_reason": end_reason or run.get("end_reason") or "",
        "elapsed_minutes": round(elapsed_s / 60.0, 2),
        "stages": stages or [],
        "crashes": [
            {"harness": c["harness"], "version": c["version"], "signature": c["signature_short"], "class": c["crash_class"],
             "source": c["source"], "vh_id": c["vh_id"],
             "where": " <- ".join(f"{f[0]}" for f in c["top_frames"][:3]) if c["top_frames"] else "",
             "artifact": c["artifact"]}
            for c in crashes
        ],
        "harnesses": [
            _harness_summary(h) for h in harnesses
        ],
        "harness_runs": harness_runs or [],
        "raw_crashes": {"total": len(raw_inputs) + unimported,
                        "pending": sum(item.get("state") != "replayed" for item in raw_inputs) + unimported,
                        **({"unimported": unimported} if unimported else {})},
        "triage": {"total": len(triages), "untriaged": untriaged,
                   "by_status": _bucket(triages, "status"), "findings": triages},
        "confirmed_bugs": sum(t["status"] == "confirmed" for t in triages),
        "reportable_bugs": sum(is_reportable(t) for t in triages),
        "vhs": {
            "total": len(vhs),
            "by_status": _bucket(vhs, "status"),
            "with_poc": sum(1 for v in vhs if v["poc_status"] == "crashed"),
        },
        "sessions": {
            "total": len(sessions),
            "by_backend": _bucket(sessions, "backend"),
            "by_role": _bucket(sessions, "role"),
            "by_status": _bucket(sessions, "status"),
            "agent_minutes": round(sum(s["duration_s"] or 0 for s in sessions) / 60.0, 1),
            "model_inference": inference_metrics.summarize(sessions),
            "active": [{"id": s["id"], "role": s["role"], "backend": s["backend"], "subject": s.get("subject") or "",
                        "elapsed_seconds": round(max(0, time.time() - s["created_at"]), 1)}
                       for s in sessions if s["status"] == "running"],
        },
        # One unbounded recursion can produce several signatures; counting them
        # separately overstates what was found.
        "distinct_bugs": len(merge_recursions(crashes)),
        "distinct_signatures": len({c["signature_short"] for c in crashes}),
        "recursion_groups": [[c["signature_short"] for c in g] for g in merge_recursions(crashes)
                             if len(g) > 1],
    }


def _harness_summary(harness) -> dict:
    version = harness.version(harness.best_build) or (harness.versions[-1] if harness.versions else None)
    return {"harness": harness.name, "status": harness.status, "reason": harness.reason,
            "version": version.number if version else None, "versions": len(harness.versions),
            "adversarial_probing_rounds": harness.adversarial_probing_rounds, "binary": version.binary if version else "",
            "builds": sorted(version.builds) if version else [], "source": version.source_path if version else "",
            "entries": list(harness.entries), "description": harness.description}


def package(store, run_dir: Path) -> list[dict]:
    """Copy every confirmed PoC and crash artifact into ``results/``, with a note."""
    results = Path(run_dir) / "results"
    pocs = results / "pocs"
    pocs.mkdir(parents=True, exist_ok=True)
    out = []
    for c in store.crashes():
        art = Path(c["artifact"] or "")
        if not art.is_file():
            continue
        name = f"{c['harness']}-v{c['version']}-{c['signature_short']}{art.suffix or '.bin'}"
        shutil.copyfile(art, pocs / name)
        report = [f"# Crash {c['signature_short']} ({c['crash_class']})", "",
                  f"- harness: {c['harness']} (version {c['version']})", f"- found by: {c['source']}",
                  f"- input: pocs/{name}"]
        if c["vh_id"]:
            try:
                vh = store.get_vh(c["vh_id"])
                report += [f"- vulnerability hypothesis: {vh['function_name']} ({vh['function_file']})", "",
                           "## Hypothesis", vh["description"] or "(none)", "",
                           "## Verifier evidence", vh["evidence"] or "(none)"]
            except KeyError:
                pass
        report += ["", "## Sanitizer report", "```", (c["output_tail"] or "")[-6000:], "```"]
        atomic_text(results / f"{c['harness']}-v{c['version']}-{c['signature_short']}.md", "\n".join(report) + "\n")
        out.append({"signature": c["signature_short"], "input": str(pocs / name), "harness": c["harness"]})
    return out


def write_result(summary: dict, run_dir: Path) -> Path:
    path = Path(run_dir) / "result.json"
    atomic_text(path, json.dumps(summary, indent=2, default=str) + "\n")
    return path


def render(summary: dict) -> str:
    from fbv3.report.terminal_summary import render as render_table
    s = summary
    if s.get("exported_findings"):
        lines = [f"run {str(s.get('run_id') or '')[:12]}  {s.get('name') or 'FBv3'}",
                 f"status: {s.get('status') or 'unknown'}; selected finding package",
                 f"reportable security findings: {s.get('reportable_bugs', 0)}"]
        lines.append(render_table(s))
        return "\n".join(lines)
    lines = [f"run {s['run_id'][:12]}  {s['name']}",
             f"status: {s['status']}" + (f" ({s['end_reason']})" if s["end_reason"] else "")
             + f"   {s['elapsed_minutes']} min   stages: {', '.join(s['stages']) or '-'}"]
    if s.get("parent_run_id"):
        lines.append("continued from: " + s["parent_run_id"])
        if s.get("continued_hypotheses"):
            lines.append(f"unfinished hypotheses carried forward for verification: {s['continued_hypotheses']}")
        if s.get("continued_coverage"):
            lines.append("measured coverage retained for: " + ", ".join(sorted(s["continued_coverage"])))
    from fbv3.common.display import extra_usage_notice
    lines[:0] = ["\n" + extra_usage_notice(item) + "\n" for item in s.get("extra_usage") or []]
    if s.get("model_cost"):
        from fbv3.common.display import cost_line, cost_notice
        lines.append("model cost: " + cost_line(s["model_cost"]))
        if s["model_cost"].get("reached"):
            lines[:0] = ["\n" + cost_notice(s["model_cost"]) + "\n"]
    if s.get("provider_refusal"):
        from fbv3.common.display import refusal_notice
        lines.insert(0, refusal_notice(s["provider_refusal"]))
    if (s.get("source") or {}).get("source_commit"):
        source = s["source"]
        lines.append("source: " + (source.get("source_repository") or source.get("source_repository_url") or "local checkout") + " at " + source["source_commit"]
                     + (" (modified working tree)" if source.get("source_dirty") else ""))
    if s.get("language"):
        lines.append("harness language: " + s["language"])
    if s.get("operation"):
        operation = s["operation"]
        lines.append(f"operation: {operation.get('kind', '?')} {operation.get('status', '')}"
                     + (f" on {operation['subject']}" if operation.get("subject") else "")
                     + (f" ({operation['elapsed_seconds']}s)" if "elapsed_seconds" in operation else ""))
    if s.get("threat_model"):
        threat_model = s["threat_model"]
        from fbv3.report.ui import LG_SOURCES
        lines.append("threat_model_discovery: " + str(threat_model.get("status", "unknown")) + " ("
                     + LG_SOURCES.get(threat_model.get("source"), str(threat_model.get("source") or "")) + "); LGs: "
                     + (", ".join(str(lg.get("name", "?")) for lg in threat_model.get("lgs") or []) or "none"))
    if s.get("security_rules"):
        from fbv3.discovery import security_rules
        lines.append("upstream security rules: " + security_rules.line(s["security_rules"]))
    if s["harnesses"]:
        lines.append("\nharnesses")
        for h in s["harnesses"]:
            lines.append(f"  {h['harness']:<28} {h['status']:<20} {h['binary'] or '-':<24}"
                         f" {h['versions']} version(s), {h['adversarial_probing_rounds']} Adversarial Probing round(s)  builds: {', '.join(h['builds']) or '-'}"
                         + (f"  {h['reason'][:200]}" if h["reason"] else ""))
    if s["harness_runs"]:
        lines.append("\nharness runs")
        for g in s["harness_runs"]:
            lines.append(f"  {g.get('harness', '?'):<28} functions {g.get('functions_analysed', 0):<4}"
                         f" VHs {g.get('vhs', 0):<4} PoCs {g.get('pocs', 0):<3}"
                         f" crashes {g.get('crashes', 0):<3} agent seeds {g.get('seeds', 0)}"
                         + (f"  corpus {g['corpus_inputs']}" if "corpus_inputs" in g else "")
                         + (f"  ({g['functions_reused']} prior analyses reused)" if g.get("functions_reused") else ""))
    v = s["vhs"]
    lines.append(f"\nVHs: {v['total']} total, {v['with_poc']} with a PoC"
                 + (f"  ({', '.join(f'{k} {n}' for k, n in v['by_status'].items())})" if v["by_status"] else ""))
    if s["crashes"]:
        head = f"\n{s.get('confirmed_bugs', 0)} confirmed bug(s), {s['distinct_bugs']} crash group(s)"
        if s.get("distinct_signatures", 0) > s["distinct_bugs"]:
            head += (f" from {s['distinct_signatures']} signatures "
                     f"({len(s.get('recursion_groups') or [])} group(s) share a recursion cycle)")
        lines.append(head)
        for c in s["crashes"]:
            lines.append(f"  [{c['signature']}] {c['class'] or '?'}  {c['where']}  (via {c['source']})")
    else:
        lines.append("\nno crashes")
    if s.get("raw_crashes", {}).get("pending"):
        lines.append(f"\n{s['raw_crashes']['pending']} raw input(s) await replay; run `fbv3 triage RUN --time-limit 20m`")
    if s["crashes"] or s.get("triage", {}).get("total"):
        lines.append(f"\nreportable security findings: {s.get('reportable_bugs', 0)}")
    if s.get("triage", {}).get("total"):
        lines.append("\ntriage: " + ", ".join(f"{k} {n}" for k, n in s["triage"]["by_status"].items()))
    ses = s["sessions"]
    for active in ses.get("active", []):
        lines.append(f"\nactive: {active['role']} on {active['backend']} ({active['subject'] or '-'}) — {active['elapsed_seconds']:.0f}s")
    lines.append(f"\n{ses['total']} agent session(s), {ses['agent_minutes']} agent-min: "
                 + ", ".join(f"{k} {n}" for k, n in ses["by_backend"].items()))
    for measured in ses.get("model_inference", []):
        lines.append("  model speed: " + inference_metrics.describe(measured))
    bad = {k: n for k, n in ses["by_status"].items() if k not in ("completed", "max_turns", "running")}
    if bad:
        lines.append("  session failures: " + ", ".join(f"{k} {n}" for k, n in bad.items()))
    lines.append("\n" + render_table(s))
    if s.get("run_dir"):
        from fbv3.common.display import absolute_path
        lines.append("\nHTML summary: " + absolute_path(Path(s["run_dir"]) / "summary.html"))
    return "\n".join(lines)


def _frame(f) -> str:
    """One stack frame as a human reads it: the function, then where it is."""
    if isinstance(f, str):
        return f
    parts = list(f) + ["", ""]
    func, where, line = str(parts[0]), str(parts[1]), str(parts[2])
    if where and line not in ("", "-1", "None"):
        return f"{func} ({where}:{line})"
    return f"{func} ({where})" if where else func


def _as_list(value) -> list:
    if isinstance(value, list):
        return value
    try:
        out = json.loads(value or "[]")
    except (TypeError, ValueError):
        return []
    return out if isinstance(out, list) else []


def markdown(store, summary: dict, run_dir: Path) -> str:
    """The run as a human reads it: what was built, what was claimed, what held.

    ``render`` gives counts, which answer "did it find anything" and nothing
    else. The reasoning is the product -- a rejected hypothesis is a finding
    about the code too -- and it was reachable only by opening the SQLite file
    by hand. This writes it out: every hypothesis with its verdict, every
    crash with the input that causes it, and the timeline.
    """
    run = store.run()
    L: list[str] = []
    name = summary.get("name") or run.get("name") or "run"
    L.append(f"# {name}")
    L.append("")
    L.append(f"- run `{summary.get('run_id', '')}`  ·  **{summary.get('status', '')}**"
             + (f" ({summary['end_reason']})" if summary.get("end_reason") else ""))
    L.append(f"- {summary.get('elapsed_minutes', 0):.1f} min  ·  stages: "
             + ", ".join(summary.get("stages", [])))
    from fbv3.common.display import absolute_path
    L.append(f"- run directory: `{absolute_path(run_dir)}`")
    for measured in (summary.get("sessions") or {}).get("model_inference", []):
        L.append("- Model speed: " + inference_metrics.describe(measured))
    if summary.get("language"):
        L.append(f"- harness language: `{summary['language']}`")
    from fbv3.common.display import extra_usage_notice
    for item in summary.get("extra_usage") or []:
        L.extend(["", "> **" + extra_usage_notice(item) + "**", ""])
    if summary.get("model_cost"):
        from fbv3.common.display import cost_line, cost_notice
        L.extend(["", "> **" + cost_notice(summary["model_cost"]) + "**", ""] if summary["model_cost"].get("reached") else
                 ["- Model cost: " + cost_line(summary["model_cost"])])
    if summary.get("provider_refusal"):
        refusal = summary["provider_refusal"]
        L.extend(["", "## Scan stopped: provider security refusal", "",
                  f"Backend: `{refusal['backend']}`. Role: `{refusal['role']}`. Session: `{refusal['session_id']}`.",
                  "", "No baseline continuation was started. Existing evidence is retained.",
                  "", "> " + str(refusal.get("message", "")).replace("\n", "\n> "), ""])
    if (summary.get("source") or {}).get("source_commit"):
        source = summary["source"]
        L.append(f"- source: `{source.get('source_repository') or source.get('source_repository_url') or 'local checkout'}` at `{source['source_commit']}`"
                 + (" (modified working tree)" if source.get("source_dirty") else ""))
        from fbv3.common.provenance import source_web_links
        links = source_web_links(source)
        if links.get("commit"):
            L.append("- source revision: [recorded commit](" + links["commit"] + ")")
        for item in source.get("source_dependencies") or []:
            L.append(f"- dependency `{item['path']}`: `{item.get('source_repository') or item.get('source_repository_url') or 'local checkout'}` "
                     f"at `{item['source_commit']}`" + (" (modified working tree)" if item.get("source_dirty") else ""))
    if summary.get("parent_run_id"):
        L.append(f"- continued from run: `{summary['parent_run_id']}`")
        if summary.get("continued_hypotheses"):
            L.append(f"- unfinished hypotheses: {summary['continued_hypotheses']} ([provenance](results/continuation.json))")
        if summary.get("continued_coverage"):
            L.append("- measured coverage retained for: " + ", ".join(sorted(summary["continued_coverage"]))
                     + " ([provenance](results/continuation.json))")
    L.append("")

    crashes = store.crashes()
    L.append("## Verdict")
    L.append("")
    if crashes:
        L.append(f"**{len(crashes)} crash(es) reproduced.** Each was replayed by the orchestrator in "
                 "the runner image; an agent cannot promote its own finding.")
    else:
        L.append("**No crash was reproduced.** The hypotheses below say what was examined and why "
                 "each was set aside, which is the part worth reading when nothing crashed.")
    L.append("")
    findings = summary.get("triage", {}).get("findings", [])
    if summary.get("raw_crashes", {}).get("pending"):
        L.extend([f"**{summary['raw_crashes']['pending']} raw input(s) await replay.** Their original bytes and runtime are preserved in `results/raw-crashes/`.",
                  f"Run `fbv3 triage {run_dir} --time-limit 20m`.", ""])
    if findings:
        L.extend(["## Bug reports", "", f"**{summary.get('reportable_bugs', 0)} reportable security finding(s).** "
                  "Each report records harness validity, root cause, production reproduction, and upstream scope.", ""])
        for finding in findings:
            upstream_status = f"; upstream **{finding['upstream_status']}**" if finding.get("upstream_status") else ""
            L.append(f"- [{finding['id']}]({finding['report']}) — **{finding['status']}**{upstream_status}")
            L.append("  - Report path: `" + finding_path({**summary, "run_dir": str(run_dir.resolve())}, finding) + "`")
            L.extend("  - Upstream: <" + item["url"] + ">" for item in upstream_links(finding))
            blocked = reportability(finding)["blocked_by"]
            if blocked:
                from fbv3.report.findings import CHECK_NAMES
                L.append("  - Report held by: " + ", ".join(CHECK_NAMES[key] for key in blocked) + ".")
        L.append("")

    if summary.get("security_rules"):
        from fbv3.discovery import security_rules
        L.extend(["## Upstream security rules", "", security_rules.line(summary["security_rules"]) + ".", "",
                  "The project itself says what is, or is not, a security problem. "
                  "A crash its rules exclude stays in this report with the quoted rule.",
                  *(["", "[The rules](results/security_rules.yaml)"]
                    if (run_dir / "results/security_rules.yaml").is_file() else []), ""])
    if summary.get("threat_model"):
        threat_model = summary["threat_model"]
        from fbv3.report.ui import LG_SOURCES
        L.extend(["## Entries worth exploring", "", "threat_model_discovery: **" + str(threat_model.get("status", "unknown"))
                  + "**, " + LG_SOURCES.get(threat_model.get("source"), str(threat_model.get("source") or "")) + ".",
                  *(["", str(threat_model["end_reason"])] if threat_model.get("end_reason") else []),
                  "", "[All LGs](results/threat_model/lgs.json)", ""])
        for lg in threat_model.get("lgs") or []:
            L.append(f"- **{lg.get('name', '')}**: " + ", ".join(f"`{name}`" for name in lg.get("entry_functions") or [])
                     + (f" — {lg['description'].splitlines()[0]}" if lg.get("description") else ""))
        L.append("")
    L.append("## Harnesses")
    L.append("")
    for h in store.harnesses():
        L += [f"### {h.name} — {h.status}", ""]
        if h.reason:
            L.append(f"- reason: {h.reason}")
        if h.entries:
            L.append("- entry functions: " + ", ".join(f"`{name}`" for name in h.entries))
        L.append(f"- {len(h.versions)} version(s), {h.adversarial_probing_rounds} Adversarial Probing round(s)")
        for v in h.versions:
            standing = ("final" if h.status == "accepted" and v.number == h.best_build else
                        "disqualified: " + v.disqualified if v.disqualified else
                        "met the submission threshold" if v.qualified else "built" if v.builds else "did not build")
            measured = (f"; lines {v.coverage.get('lines_covered', 0)}/{v.coverage.get('lines_total', 0)}, "
                        f"branches {v.coverage.get('branches_covered', 0)}/{v.coverage.get('branches_total', 0)}"
                        if v.coverage else "")
            L.append(f"  - version {v.number}: {standing}{measured}; source `{v.source_path or '?'}`")
            L += [f"    - {name} build: `{path}`" for name, path in sorted(v.builds.items())]
            L += [f"    - Adversarial Probing round {r['round']}: **{r['outcome']}** — {' '.join(r['reason'].split())}" for r in v.adversarial_probing_log]
        L.append("")

    vh_where: dict = {}
    for harness in summary.get("harness_runs", []):
        L.append(f"## Bug hunt: {harness['harness']}")
        L.append("")
        ci, cf = harness.get("coverage_initial") or {}, harness.get("coverage_final") or {}
        if ci or cf:
            L.append(f"- coverage: {ci.get('functions_covered', '?')} -> "
                     f"{cf.get('functions_covered', '?')} of {ci.get('functions_total', '?')} functions")
            if cf.get("branches_total"):
                L.append(f"- function-body branches: {ci.get('branches_covered', '?')} -> "
                         f"{cf.get('branches_covered', '?')} of {cf['branches_total']} taken")
            if cf.get("expanded_branches_total"):
                L.append(f"- expanded branches: {ci.get('expanded_branches_covered', '?')} -> "
                         f"{cf.get('expanded_branches_covered', '?')} of {cf['expanded_branches_total']} taken")
        L.append(f"- {harness.get('seeds', 0)} agent seeds, {harness.get('functions_analysed', 0)} function(s) "
                 f"analysed of {harness.get('functions_queued', 0)} queued")
        from fbv3.report.coverage_tables import notes, tables
        for title, headers, records, description in tables([harness]):
            L.extend(["", "### " + title, "", description, "", "| " + " | ".join(headers) + " |",
                      "| " + " | ".join("---" for _ in headers) + " |"])
            L.extend("| " + " | ".join(map(str, row)) + " |" for row in records)
            L.append("")
        L.extend(notes([harness]))
        for failure in harness.get("fuzzer_errors", []):
            saved_log = failure.get("report_log") or failure.get("log", "")
            L.append(f"- runtime failure: {failure['reason']} (exit {failure['exit_code']}); "
                     f"[fuzzer log]({saved_log})")
        if "corpus_inputs" in harness:
            L.append(f"- {harness['corpus_inputs']} saved global corpus inputs")
        if context := harness.get("context_guidance"):
            L.append("- context guidance: " + context_summary(context))
            if context.get("evidence"):
                L.append(f"- [context evidence]({context['evidence']}/summary.json)")
        if harness.get("functions_reused"):
            L.append(f"- {harness['functions_reused']} completed function analyses reused from the compatible saved runtime")
        if harness.get("artifacts_skipped"):
            L.append(f"- artifacts that were not bugs: {harness['artifacts_skipped']}")
        L.append("")

        vhs = store.vhs(harness["harness"])
        for v in vhs:
            vh_where[v["id"]] = (v.get("function_name") or "?", (v.get("function_file") or "")
                                 + (f":{v['sink_line']}" if v.get("sink_line") else ""))
        if not vhs:
            L.append("No hypothesis was raised.")
            L.append("")
        for v in vhs:
            L.append(f"### {v['function_name']} — {v['status']}")
            L.append("")
            where = v.get("function_file") or ""
            if where:
                L.append(f"`{where}`" + (f":{v['sink_line']}" if v.get("sink_line") else ""))
                L.append("")
            L.append(f"**Claimed** (finder score {v.get('finder_score')}): "
                     + (v.get("description") or "(nothing recorded)"))
            L.append("")
            if v.get("sink_code"):
                L.append(f"Sink: `{v['sink_code']}`")
                L.append("")
            if v.get("score") is not None and v.get("verifier_session"):
                L.append(f"**Verified** (score {v['score']}): "
                         + (v.get("verification_notes") or "(no reasoning recorded)"))
                L.append("")
            if v.get("evidence"):
                L.append(f"Evidence: {v['evidence']}")
                L.append("")
            if v.get("poc_status") and v["poc_status"] != "none":
                L.append(f"PoC: {v['poc_status']}")
                L.append("")
            hist = [f"{e['to_status']} ({e['reason']})" for e in store.vh_events(v["id"])]
            if hist:
                L.append("History: " + " -> ".join(hist))
                L.append("")

    if crashes:
        L.append("## Crashes")
        L.append("")
        for group in merge_recursions(crashes):
            c = group[0]
            frames = [_frame(f) for f in _as_list(c.get("top_frames"))]
            named, where_file = vh_where.get(c.get("vh_id") or "", ("", ""))
            # A crash that printed nothing has no frames to name it. The
            # hypothesis it came from does, and saying "at ?" instead throws
            # away the one thing that locates it.
            where = frames[0] if frames else (named or "?")
            L.append(f"### {c.get('crash_class') or 'crash'} at {where}")
            L.append("")
            if not frames:
                L.append("- the process died on a fatal signal without printing a report, so there is no "
                         "stack trace. That is what a stack overflow does when the fault lands inside the "
                         "sanitizer's own code."
                         + (f" The hypothesis it was generated for is **{named}**"
                            + (f" (`{where_file}`)" if where_file else "") + "." if named else ""))
            L.append(f"- signature `{c.get('signature_short')}`"
                     + (f", also seen as {len(group) - 1} more signature(s) of the same recursion"
                        if len(group) > 1 else ""))
            if len(frames) > 1:
                L.append("- stack: " + " <- ".join(frames[:6]))
            cycle = _as_list(c.get("cycle"))
            if cycle:
                L.append("- recursion cycle: " + " -> ".join(cycle))
            if c.get("artifact"):
                L.append(f"- input: `{c['artifact']}`")
            if c.get("source"):
                L.append(f"- found by: {c['source']}")
            L.append("")
            if c.get("output_tail"):
                L.append("```")
                L.append(str(c["output_tail"])[:2000])
                L.append("```")
                L.append("")

    L.append("## Agent sessions")
    L.append("")
    sessions = store.sessions()
    by_role: dict[str, list[dict]] = {}
    for x in sessions:
        by_role.setdefault(x["role"], []).append(x)
    L.append("| role | sessions | backends | failures | minutes |")
    L.append("| --- | --- | --- | --- | --- |")
    for role, xs in sorted(by_role.items()):
        backends = ", ".join(sorted({x["backend"] for x in xs}))
        bad = sum(1 for x in xs if x["status"] not in ("completed", "max_turns", "skipped", "running"))
        mins = sum(float(x.get("duration_s") or 0) for x in xs) / 60.0
        L.append(f"| {role} | {len(xs)} | {backends} | {bad} | {mins:.1f} |")
    L.append("")
    L.append("Every session is on disk in full under `harnesses/<target>/sessions/` and `shared/sessions/`: "
             "the prompts it was given, its streamed trajectory, every tool call with its result, "
             "and what it submitted.")
    L.append("")
    return "\n".join(L)


def write_markdown(store, summary: dict, run_dir: Path, *, restore_outcome: bool = True) -> Path:
    from fbv3.triage.triage import evidence_packaged
    incomplete = [record["id"] for record in store.triages() if not evidence_packaged(record)]
    if incomplete and restore_outcome:
        from fbv3.common.config import ConfigError
        raise ConfigError("the evidence of these crashes could not be saved completely; `fbv3 triage` tries again: " + ", ".join(incomplete))
    outcome_rows = store._rows("SELECT value FROM run_metadata WHERE key='report_scan_outcome'") if restore_outcome else []
    try:
        outcome = json.loads(outcome_rows[0]["value"]) if outcome_rows else {}
    except (ValueError, TypeError):
        outcome = {}
    if isinstance(outcome, dict):
        summary.update({key: outcome[key] for key in ("status", "end_reason", "error")
                        if isinstance(outcome.get(key), str)})
    path = Path(run_dir) / "report.md"
    atomic_text(path, markdown(store, summary, run_dir))
    from fbv3.report.sarif import write
    write(store, run_dir)
    from fbv3.report.html_report import write as write_html
    write_html(summary, run_dir)
    if outcome_rows:
        store._x("UPDATE runs SET status=?,end_reason=?,error=? WHERE id=?",
                 (summary["status"], summary.get("end_reason") or None, summary.get("error") or None, store.run_id))
        store._x("DELETE FROM run_metadata WHERE key='report_scan_outcome'")
    return path

def _metadata_value(run_dir: Path, key: str) -> str:
    database = (Path(run_dir) / "fbv3.sqlite").resolve()
    if not database.is_file():
        return ""
    try:
        connection = sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)
        try:
            row = connection.execute("SELECT value FROM run_metadata WHERE key=?", (key,)).fetchone()
            return row[0] if row else ""
        finally:
            connection.close()
    except sqlite3.Error:
        return ""


def pending_refresh(run_dir: Path) -> bool:
    return _metadata_value(run_dir, "finalization_state") == "pending"


def load(run_dir: Path) -> dict:
    """The summary of a finished (or running) run directory."""
    path = Path(run_dir) / "result.json"
    result = {}
    if path.is_file():
        try:
            result = json.loads(path.read_text())
            if isinstance(result, dict) and not pending_refresh(run_dir) and not _metadata_value(run_dir, "active_operation"):
                return {**result, "tool": result.get("tool") or _recorded_tool(run_dir),
                        "run_dir": str(Path(run_dir).resolve())}
        except (OSError, ValueError):
            pass  # a damaged file: summarize from the store instead
    if not (Path(run_dir) / "fbv3.sqlite").is_file():
        return {}  # looking at a run must not create one
    from fbv3.common.store import Store

    store = Store(Path(run_dir))
    try:
        rows = store._rows("SELECT * FROM runs ORDER BY started_at DESC LIMIT 1")  # noqa: SLF001
        if rows:
            store.run_id = rows[0]["id"]
            elapsed = (rows[0]["ended_at"] or time.time()) - rows[0]["started_at"]
            context = result if isinstance(result, dict) else {}
            return summarize(store, elapsed_s=elapsed, stages=context.get("stages"), harness_runs=context.get("harness_runs"))
        return {}
    finally:
        store.close()
