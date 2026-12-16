"""Turn a run's store into the summary ``result.json`` and a readable report."""

from __future__ import annotations

import json
import shutil
import sqlite3
import time
from pathlib import Path
from urllib.parse import urlsplit

from fbv3.files import atomic_text
from fbv3.runtime import inference_metrics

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
    from fbv3.fuzz.signature import cycles_overlap, recursion_locations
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
    """Only saved issue matches and explicitly tracked public links."""
    items = list((finding.get("existing_issue_gate") or {}).get("matched") or [])
    items += [{"url": url} for url in finding.get("tracked_upstream") or []]
    items += [{"url": item.get("source", "")} for item in finding.get("upstream_feedback") or []]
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
    from fbv3.display import absolute_path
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
    from fbv3.triage import needs_retriage, verification_checks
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
              logic_groups: list[dict] | None = None, elapsed_s: float = 0.0) -> dict:
    run = store.run()
    if stages is None or logic_groups is None:
        rows = store._rows("SELECT value FROM run_metadata WHERE key='finalization_context'")
        try:
            context = json.loads(rows[0]["value"]) if rows else {}
        except (ValueError, TypeError):
            context = {}
        if isinstance(context, dict):
            if stages is None:
                stages = context.get("stages")
            if logic_groups is None:
                logic_groups = context.get("logic_groups")
    sessions = store.sessions()
    vhs = store.vhs()
    crashes = store.crashes()
    harnesses = store.harnesses()
    triages = store.triages()
    # Triage runs separately for each harness, even when two harnesses reach
    # the same recursion cycle. Count the actual report queue, not the global
    # deduplicated bug count, including crashes without a packaged report.
    from fbv3.triage import finding_id
    saved_findings = {item.get("id") for item in triages}
    crash_targets = {}
    for crash in crashes:
        crash_targets.setdefault(crash["lg"], []).append(crash)
    untriaged = sum(finding_id(name, group[0]["signature_short"]) not in saved_findings
                   for name, items in crash_targets.items() for group in merge_recursions(items))
    from fbv3.operations import current as current_operation
    operation = current_operation(store)
    refusal_rows = store._rows("SELECT value FROM run_metadata WHERE key='provider_refusal'")
    refusal = json.loads(refusal_rows[0]["value"]) if refusal_rows else None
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
        analysis_path = Path(store.run_dir) / "results/program/analysis.json"
        analysis_result = json.loads(analysis_path.read_text()) if analysis_path.is_file() else {}
        selection_path = Path(store.run_dir) / "results/program/selection.json"
        if selection_path.is_file():
            if not analysis_result:
                analysis_result = {"status": "selection only", "analysis": {}}
            analysis_result["selection"] = json.loads(selection_path.read_text())
    except (OSError, ValueError):
        analysis_result = {}
    try:
        jvm_build_attempts = json.loads((Path(store.run_dir) / "results/jvm-build-attempts/index.json").read_text()).get("attempts", [])
    except (OSError, ValueError, AttributeError):
        jvm_build_attempts = []
    try:
        policy_result = json.loads((Path(store.run_dir) / "results/policy/derivation.json").read_text())
    except (OSError, ValueError, AttributeError):
        policy_result = {}
    from fbv3.crash_inputs import deferred_count, read as read_raw_input
    raw_inputs = [read_raw_input(path) for path in (Path(store.run_dir) / "results/raw-crashes").glob("*/*.json")
                  if path.name != "runtime.json"]
    unimported = sum(deferred_count(path) for path in (Path(store.run_dir) / "results/raw-crashes").glob("*")
                     if path.is_dir() and not path.is_symlink())
    if json.loads(run.get("task") or "{}").get("language") in ("java", "jvm"):
        try:
            retained = json.loads((Path(store.run_dir) / "results/jvm/inputs.json").read_text())
        except (OSError, ValueError):
            retained = []
        if isinstance(retained, list):
            # Jazzer and an independent probe can save the same bytes under
            # different original names; collection identifies inputs by SHA-256.
            raw_inputs.extend({row["sha256"]: row for row in retained
                               if isinstance(row, dict) and isinstance(row.get("sha256"), str)}.values())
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
        "program_analysis": analysis_result,
        **({"jvm_build_attempts": jvm_build_attempts} if jvm_build_attempts else {}),
        "status": status or run.get("status", "running"),
        **({"provider_refusal": refusal} if refusal else {}),
        **({"operation": operation} if operation else {}),
        "end_reason": end_reason or run.get("end_reason") or "",
        "elapsed_minutes": round(elapsed_s / 60.0, 2),
        "stages": stages or [],
        "crashes": [
            {"lg": c["lg"], "signature": c["signature_short"], "class": c["crash_class"],
             "source": c["source"], "vh_id": c["vh_id"],
             "where": " <- ".join(f"{f[0]}" for f in c["top_frames"][:3]) if c["top_frames"] else "",
             "artifact": c["artifact"]}
            for c in crashes
        ],
        "harnesses": [
            {"target": h["target"], "status": h["status"], "binary": h["binary"], "overlay": h["overlay"],
             "rounds": h["rounds"], "builds": sorted(h["builds"]), "source": h["source_path"],
             "entries": h.get("entries") or [], "description": h.get("description") or ""}
            for h in harnesses
        ],
        "logic_groups": logic_groups or [],
        "raw_crashes": {"total": len(raw_inputs) + unimported,
                        "pending": sum(item.get("state") != "replayed" for item in raw_inputs) + unimported,
                        **({"unimported": unimported} if unimported else {})},
        "triage": {"total": len(triages), "untriaged": untriaged,
                   "by_status": _bucket(triages, "status"), "findings": triages},
        "policy": policy_result,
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
            "local_inference": inference_metrics.summarize(sessions),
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
        name = f"{c['lg']}-{c['signature_short']}{art.suffix or '.bin'}"
        shutil.copyfile(art, pocs / name)
        report = [f"# Crash {c['signature_short']} ({c['crash_class']})", "",
                  f"- logic group: {c['lg']}", f"- found by: {c['source']}",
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
        atomic_text(results / f"{c['lg']}-{c['signature_short']}.md", "\n".join(report) + "\n")
        out.append({"signature": c["signature_short"], "input": str(pocs / name), "lg": c["lg"]})
    return out


def write_result(summary: dict, run_dir: Path) -> Path:
    path = Path(run_dir) / "result.json"
    atomic_text(path, json.dumps(summary, indent=2, default=str) + "\n")
    return path


def render(summary: dict) -> str:
    from fbv3.terminal_summary import render as render_table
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
    if s.get("provider_refusal"):
        from fbv3.display import refusal_notice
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
    if s.get("policy"):
        policy_result = s["policy"]
        lines.append(f"upstream policy: {policy_result['status']}; "
                     f"{sum(p.get('status') == 'pending_review' for p in policy_result.get('proposals', []))} proposal(s) awaiting review")
    if s.get("program_analysis"):
        analysis_result = s["program_analysis"]
        candidates = (analysis_result.get("analysis") or {}).get("candidates") or []
        lines.append("program analysis: " + analysis_result.get("status", "unknown") + "; ranked entries: "
                     + (", ".join(c.get("function", "?") for c in candidates) or "none"))
        selected = (analysis_result.get("selection") or {}).get("targets") or []
        from fbv3.lg_selection import skip_notes
        lines.extend(skip_notes(analysis_result.get("selection")))
        if selected:
            lines.append("selected entries: " + ", ".join(c.get("function", "?") for c in selected))
    if s["harnesses"]:
        lines.append("\nharnesses")
        for h in s["harnesses"]:
            lines.append(f"  {h['target']:<28} {h['status']:<20} {h['binary'] or '-':<24}"
                         f" {h['rounds'] or 0} round(s)  builds: {', '.join(h['builds']) or '-'}")
    if s["logic_groups"]:
        lines.append("\nlogic groups")
        for g in s["logic_groups"]:
            lines.append(f"  {g.get('lg', '?'):<28} functions {g.get('functions_analysed', 0):<4}"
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
        lines.append(f"\n{s['raw_crashes']['pending']} raw input(s) await replay; run `fbv3 collect-crashes RUN --budget 20`")
    if s["crashes"] or s.get("triage", {}).get("total"):
        lines.append(f"\nreportable security findings: {s.get('reportable_bugs', 0)}")
    if s.get("triage", {}).get("total"):
        lines.append("\ntriage: " + ", ".join(f"{k} {n}" for k, n in s["triage"]["by_status"].items()))
    ses = s["sessions"]
    for active in ses.get("active", []):
        lines.append(f"\nactive: {active['role']} on {active['backend']} ({active['subject'] or '-'}) — {active['elapsed_seconds']:.0f}s")
    lines.append(f"\n{ses['total']} agent session(s), {ses['agent_minutes']} agent-min: "
                 + ", ".join(f"{k} {n}" for k, n in ses["by_backend"].items()))
    for measured in ses.get("local_inference", []):
        lines.append("  local inference: " + inference_metrics.describe(measured))
    bad = {k: n for k, n in ses["by_status"].items() if k not in ("completed", "max_turns", "running")}
    if bad:
        lines.append("  session failures: " + ", ".join(f"{k} {n}" for k, n in bad.items()))
    lines.append("\n" + render_table(s))
    if s.get("run_dir"):
        from fbv3.display import absolute_path
        lines.append("\nHTML summary: " + absolute_path(Path(s["run_dir"]) / "summary.html"))
    return "\n".join(lines)




def _as_dict(value) -> dict:
    """A column the store wrote as JSON comes back as text through sqlite3."""
    if isinstance(value, dict):
        return value
    try:
        out = json.loads(value or "{}")
    except (TypeError, ValueError):
        return {}
    return out if isinstance(out, dict) else {}


def _frame(f) -> str:
    """One stack frame as a human reads it: the function, then where it is."""
    if isinstance(f, str):
        return f
    parts = list(f) + ["", ""]
    func, where, line = str(parts[0]), str(parts[1]), str(parts[2])
    if where and line not in ("", "-1", "None"):
        return f"{func} ({where}:{line})"
    return f"{func} ({where})" if where else func


def _finding(v: dict) -> str:
    """One reviewer finding on one line, with its own words kept."""
    if not isinstance(v, dict):
        return str(v)
    head = " ".join(x for x in (
        v.get("principle") or "reviewer",
        "[blocking]" if v.get("blocking") else "[non-blocking]",
        f"lines {v['lines']}" if v.get("lines") else "",
    ) if x)
    body = str(v.get("description") or v.get("message") or "")
    if v.get("consequence"):
        body += f" *Consequence:* {v['consequence']}"
    return f"{head}: {body}".strip()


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
    from fbv3.display import absolute_path
    L.append(f"- run directory: `{absolute_path(run_dir)}`")
    for measured in (summary.get("sessions") or {}).get("local_inference", []):
        L.append("- local inference: " + inference_metrics.describe(measured))
    if summary.get("language"):
        L.append(f"- harness language: `{summary['language']}`")
    if summary.get("provider_refusal"):
        refusal = summary["provider_refusal"]
        L.extend(["", "## Scan stopped: provider security refusal", "",
                  f"Backend: `{refusal['backend']}`. Role: `{refusal['role']}`. Session: `{refusal['session_id']}`.",
                  "", "No fallback or baseline continuation was started. Existing evidence is retained.",
                  "", "> " + str(refusal.get("message", "")).replace("\n", "\n> "), ""])
    if (summary.get("source") or {}).get("source_commit"):
        source = summary["source"]
        L.append(f"- source: `{source.get('source_repository') or source.get('source_repository_url') or 'local checkout'}` at `{source['source_commit']}`"
                 + (" (modified working tree)" if source.get("source_dirty") else ""))
        from fbv3.provenance import source_web_links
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
    if summary.get("policy"):
        derived = summary["policy"]
        L.extend(["## Upstream policy preparation", "", derived.get("notes", ""), "",
                  "New rules remain inactive until human review. Full evidence: "
                  "[derivation.json](results/policy/derivation.json).", ""])
        for item in derived.get("proposals", []):
            L.append(f"- `{item.get('id', '?')}`: {item.get('status', 'unknown')}" +
                     (f" — {item['reason']}" if item.get("reason") else ""))
        L.append("")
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
        retained_path = "results/jvm/" if summary.get("language") in ("java", "jvm") else "results/raw-crashes/"
        L.extend([f"**{summary['raw_crashes']['pending']} raw input(s) await replay.** Their original bytes and runtime are preserved in `{retained_path}`.",
                  f"Run `fbv3 collect-crashes {run_dir} --budget 20`, then `fbv3 triage {run_dir} --budget 20`.", ""])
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
                from fbv3.findings import CHECK_NAMES
                L.append("  - Report held by: " + ", ".join(CHECK_NAMES[key] for key in blocked) + ".")
        L.append("")

    if summary.get("program_analysis"):
        analysis_result = summary["program_analysis"]
        data = analysis_result.get("analysis") or {}
        L.extend(["## Whole-program analysis", "", "Status: **" + analysis_result.get("status", "unknown") + "**.",
                  "", data.get("overview", ""), "", "[Architecture and ranked entry points](results/program/program.md)",
                  "", "[Source inventory](results/program/inventory.json)", "", "[Selected targets](results/program/selection.json)", ""])
        from fbv3.lg_selection import skip_notes
        L.extend("- " + note for note in skip_notes(analysis_result.get("selection")))
        for candidate in data.get("candidates") or []:
            L.append(f"- `{candidate['function']}`: {candidate['selection_reason']}")
        L.append("")
    if summary.get("jvm_build_attempts"):
        L.extend(["## JVM build attempts", "", "[Saved recipes, build logs, and review evidence](results/jvm-build-attempts/index.json).", ""])
        for attempt in summary["jvm_build_attempts"]:
            number = attempt["round"]
            L.append(f"- [Round {number}](results/jvm-build-attempts/{number}/attempt.json): {attempt['status']}"
                     + (" — " + attempt["reason"].replace("\n", " ") if attempt.get("reason") else ""))
        L.append("")
    L.append("## Harnesses")
    L.append("")
    for h in store.harnesses():
        L.append(f"### {h['target']} — {h['status']}")
        L.append("")
        L.append(f"- binary `{h.get('binary') or '?'}`, {h.get('rounds') or 0} round(s)")
        if h.get("overlay"):
            L.append(f"- overlay: `{h['overlay']}`")
        if h.get("source_path"):
            L.append(f"- harness source: `{h['source_path']}`")
        for san, path in sorted(_as_dict(h.get("builds")).items()):
            L.append(f"- {san} build: `{path}`")
        L.append("")
        for r in store.harness_rounds(h["target"]):
            gate = _as_dict(r.get("gate"))
            smoke = gate.get("smoke") or {}
            bits = [f"**round {r.get('round')}**", str(r.get("verdict") or "no verdict"),
                    "build ok" if r.get("build_ok") else "build failed"]
            if smoke.get("verdict"):
                bits.append(f"smoke {smoke['verdict']}")
            if smoke.get("edges"):
                bits.append(f"{smoke['edges']} edges")
            if smoke.get("exec_s"):
                bits.append(f"{smoke['exec_s']} exec/s")
            L.append("- " + ", ".join(bits))
            for attempt in gate.get("build_attempts") or []:
                status = "ok" if attempt["ok"] else attempt["error"]
                L.append(f"  - {attempt['sanitizer']} build `{attempt['attempt_id'][:12]}` "
                         f"({attempt['batch_size']} LGs, {attempt['elapsed_s']}s) — {status}")
            for f in gate.get("findings") or []:
                L.append(f"  - {f.get('principle')} [{f.get('severity')}] line {f.get('line')}: "
                         f"{f.get('message')}")
            review = _as_dict(r.get("review"))
            for v in review.get("violations") or []:
                L.append("  - " + _finding(v))
        L.append("")
        if h.get("notes"):
            L.append("<details><summary>What the generator says the harness does</summary>")
            L.append("")
            L.append(str(h["notes"]))
            L.append("")
            L.append("</details>")
            L.append("")

    vh_where: dict = {}
    for lg in summary.get("logic_groups", []):
        L.append(f"## Bug hunt: {lg['lg']}")
        L.append("")
        ci, cf = lg.get("coverage_initial") or {}, lg.get("coverage_final") or {}
        if ci or cf:
            L.append(f"- coverage: {ci.get('functions_covered', '?')} -> "
                     f"{cf.get('functions_covered', '?')} of {ci.get('functions_total', '?')} functions")
            if cf.get("branches_total"):
                L.append(f"- function-body branches: {ci.get('branches_covered', '?')} -> "
                         f"{cf.get('branches_covered', '?')} of {cf['branches_total']} taken")
            if cf.get("expanded_functions_measured") and cf.get("expanded_branches_total"):
                initial = ci.get('expanded_branches_covered', '?') if ci.get('expanded_functions_measured') else '?'
                L.append(f"- expanded branches: {initial} -> "
                         f"{cf.get('expanded_branches_covered', '?')} of {cf['expanded_branches_total']} taken")
        L.append(f"- {lg.get('seeds', 0)} agent seeds, {lg.get('functions_analysed', 0)} function(s) "
                 f"analysed of {lg.get('functions_queued', 0)} queued")
        from fbv3.coverage_tables import notes, tables
        for title, headers, records, description in tables([lg]):
            L.extend(["", "### " + title, "", description, "", "| " + " | ".join(headers) + " |",
                      "| " + " | ".join("---" for _ in headers) + " |"])
            L.extend("| " + " | ".join(map(str, row)) + " |" for row in records)
            L.append("")
        L.extend(notes([lg]))
        for failure in lg.get("fuzzer_errors", []):
            saved_log = failure.get("report_log") or failure.get("log", "")
            L.append(f"- runtime failure: {failure['reason']} (exit {failure['exit_code']}); "
                     f"[fuzzer log]({saved_log})")
        if "corpus_inputs" in lg:
            L.append(f"- {lg['corpus_inputs']} saved global corpus inputs")
        if context := lg.get("context_guidance"):
            L.append("- context guidance: " + context_summary(context))
            if context.get("evidence"):
                L.append(f"- [context evidence]({context['evidence']}/summary.json)")
        if lg.get("functions_reused"):
            L.append(f"- {lg['functions_reused']} completed function analyses reused from the compatible saved runtime")
        if lg.get("artifacts_skipped"):
            L.append(f"- artifacts that were not bugs: {lg['artifacts_skipped']}")
        L.append("")

        vhs = store.vhs(lg["lg"])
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
    L.append("Every session is on disk in full under `lg/<target>/sessions/` and `shared/sessions/`: "
             "the prompts it was given, its streamed trajectory, every tool call with its result, "
             "and what it submitted.")
    L.append("")
    return "\n".join(L)


def write_markdown(store, summary: dict, run_dir: Path, *, restore_outcome: bool = True) -> Path:
    from fbv3.triage import evidence_packaged
    incomplete = [record["id"] for record in store.triages() if not evidence_packaged(record)]
    if incomplete and restore_outcome:
        from fbv3.config import ConfigError
        raise ConfigError("incomplete crash evidence; run recover before refreshing reports: " + ", ".join(incomplete))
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
    from fbv3.sarif import write
    write(store, run_dir)
    from fbv3.html_report import write as write_html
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


def run_directories(root: Path, *, deadline: float | None = None) -> tuple[list[Path], list[dict]]:
    """List local run candidates without letting one stale link hide the rest."""
    from fbv3.budget import remaining_timeout
    root = root.resolve()
    paths, errors = [], []
    for path in root.iterdir():
        remaining_timeout(1, deadline)
        try:
            if not path.resolve().is_relative_to(root) or not path.is_dir():
                continue
            paths.append((path.stat().st_mtime, path))
        except (OSError, RuntimeError) as exc:
            errors.append({"directory": str(path), "error": str(exc)})
    return [path for _, path in sorted(paths, key=lambda item: (-item[0], str(item[1])))], errors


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
            pass  # An older interrupted writer may have left a partial file.
    if not (Path(run_dir) / "fbv3.sqlite").is_file():
        return {}  # looking at a run must not create one
    from fbv3.store import Store

    store = Store(Path(run_dir))
    try:
        rows = store._rows("SELECT * FROM runs ORDER BY started_at DESC LIMIT 1")  # noqa: SLF001
        if rows:
            store.run_id = rows[0]["id"]
            elapsed = (rows[0]["ended_at"] or time.time()) - rows[0]["started_at"]
            context = result if isinstance(result, dict) else {}
            return summarize(store, elapsed_s=elapsed, stages=context.get("stages"), logic_groups=context.get("logic_groups"))
        return {}
    finally:
        store.close()
