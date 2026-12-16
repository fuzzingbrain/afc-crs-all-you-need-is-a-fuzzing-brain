"""A compact, offline table for deciding what to do with a completed hunt."""

from __future__ import annotations

import json
from html import escape
from pathlib import Path

from fbv3 import report, ui
from fbv3.config import ConfigError
from fbv3.display import absolute_path
from fbv3.files import atomic_text


def text(value) -> str:
    return escape(str(value if value is not None else ""), quote=True)


def upstream_html(finding: dict) -> str:
    links = ''.join(f'<a href="{text(item["url"])}" rel="noreferrer">{text(item["title"])}</a>'
                    for item in report.upstream_links(finding))
    return f'<span>{text(finding.get("upstream_status") or "Not recorded")}</span>' + links


def breaker_details(target):
    """Show source locations separately from the compact comparison table."""
    from datetime import datetime, timezone
    for rec in target.get("breakthroughs") or ():
        stamp = datetime.fromtimestamp(rec["started_at"], timezone.utc).strftime("%H:%M:%S UTC")
        fields = [f'{target["name"]} · Attempt {rec["number"]} · {stamp}', rec["status"]]
        reproduced = {(x["file"], x["name"]) for x in rec.get("reproduced", [])}
        body = []
        for fn in rec.get("newly_covered", []):
            tag = " · replayed" if (fn["file"], fn["name"]) in reproduced else ""
            body.append(f'<li><code>{text(fn["name"])}</code> · {text(fn["file"])}{tag}</li>')
        branches = rec.get("reproduced_branches", [])
        if branches:
            body.append("<li>Replayed branch sides<ul>")
            for hit in branches[:30]:
                location = f'{hit["file"]}:{hit["line"]}:{hit["column"]}'
                body.append(f'<li><code>{text(hit["name"])}</code> · {text(location)} · {text(hit["side"])}</li>')
            if len(branches) > 30:
                body.append("<li>All locations are recorded in coverage/breakthroughs.json.</li>")
            body.append("</ul></li>")
        if rec.get("replay_error"):
            body.append(f'<li>{text(rec["replay_error"])}</li>')
        yield ('<details><summary>' + text(" · ".join(fields)) + '</summary>'
               + f'<p>Session <code>{text(rec["session"])}</code></p><ul>' + "".join(body) + "</ul></details>")


def hunt_summary(summary: dict) -> str:
    from fbv3.terminal_summary import data
    result = data(summary)
    parts = []
    if measured := result["sessions"].get("local_inference"):
        from fbv3.runtime.inference_metrics import describe
        parts.append('<section aria-labelledby="local-inference"><h2 id="local-inference">Local inference</h2><ul>'
                     + ''.join('<li>' + text(describe(item)) + '</li>' for item in measured) + '</ul></section>')
    def ratio(current, total):
        return text(current if current is not None else "—") + " / " + text(total if total is not None else "—")
    if result["targets"]:
        rows = []
        expanded = any(target.get("expanded_functions_measured") and target.get("expanded_branches_total")
                       for target in result["targets"])
        for target in result["targets"]:
            analysed = target["analysed"] + target["reused"]
            planned = target["planned"] + target["reused"] if target["planned"] is not None else None
            cells = (("Target", text(target["name"])), ("Analysed", ratio(analysed, planned)),
                     ("Functions reached", ratio(target["functions_covered"], target["functions_total"])),
                     ("Function-body branches", ratio(target["branches_covered"], target["branches_total"])))
            if expanded:
                cells += (("Expanded branches", ratio(target["expanded_branches_covered"], target["expanded_branches_total"])
                           if target.get("expanded_functions_measured") else "—"),)
            cells += (("Saved inputs", text(target["corpus_inputs"] if target["corpus_inputs"] is not None else "—")),)
            rows.append('<tr>' + ''.join('<td data-label="' + label + '">' + value + '</td>' for label, value in cells) + '</tr>')
        parts.append('<section aria-labelledby="hunt-targets"><h2 id="hunt-targets">Hunt targets</h2>'
            '<p class="muted">Analysed includes reused source analyses. Coverage comes from executed, instrumented code.</p>'
            '<div class="table"><table class="hunt-table"><thead><tr><th>Target</th><th>Analysed</th>'
            '<th>Functions reached</th><th>Function-body branches</th>'
            + ('<th>Expanded branches</th>' if expanded else '') + '<th>Saved inputs</th></tr></thead><tbody>'
            + ''.join(rows) + '</tbody></table></div></section>')
        from fbv3.coverage_tables import notes, tables
        for title, headers, records, description in tables(result["targets"]):
            columns = "".join(f"<th>{text(h)}</th>" for h in headers)
            body = "".join("<tr>" + "".join(f'<td data-label="{text(h)}">{text(v)}</td>'
                           for h, v in zip(headers, row)) + "</tr>" for row in records)
            parts.append(f'<section><h2>{text(title)}</h2><p class="muted">{text(description)}</p>'
                         f'<div class="table"><table class="hunt-table"><thead><tr>{columns}</tr></thead>'
                         f'<tbody>{body}</tbody></table></div></section>')
        parts.extend(f'<p class="muted">{text(line)}</p>' for line in notes(result["targets"]))
        for target in result["targets"]:
            parts.extend(breaker_details(target))
        contexts = [target for target in result["targets"] if target.get("context_guidance")]
        if contexts:
            from fbv3.html_report import _link
            items = []
            for target in contexts:
                context = target["context_guidance"]
                evidence = context.get("evidence")
                link = " · " + _link(evidence + "/summary.json", "Execution evidence") if evidence else ""
                items.append('<li><strong>' + text(target["name"]) + '</strong>: '
                             + text(report.context_summary(context)) + link + '</li>')
            parts.append('<section aria-labelledby="context-guidance"><h2 id="context-guidance">Context guidance</h2>'
                         '<p class="muted">Useful attempts reached new measured coverage, a target line, or an independently replayed crash.</p>'
                         '<ul>' + ''.join(items) + '</ul></section>')
    work = result["remaining_work"]
    if any(work.values()):
        labels = (("functions", "Functions to analyse"), ("verification", "Hypotheses to verify"),
                  ("poc", "Reproductions to complete"), ("harnesses", "Harnesses to repair"),
                  ("triage", "Reports to verify"), ("raw_inputs", "Inputs to replay"))
        items = ''.join('<div><dt>' + label + '</dt><dd>' + text(work[key]) + '</dd></div>' for key, label in labels if work[key])
        parts.append('<section aria-labelledby="work-remaining"><h2 id="work-remaining">Work remaining</h2>'
                     '<p class="muted">The saved results cover completed work. These items still need attention.</p>'
                     '<dl class="remaining-work">' + items + '</dl></section>')
    if result["next_steps"]:
        items = ''.join('<li><p>' + text(item["reason"]) + '</p><code class="command">' + text(item["command"])
                        + '</code></li>' for item in result["next_steps"])
        parts.append('<section aria-labelledby="next-steps"><h2 id="next-steps">Next steps</h2>'
                     '<p class="muted">Run these commands from your FBv3 terminal.</p><ol class="next-steps">' + items + '</ol></section>')
    return ''.join(parts)


def render(summary: dict) -> str:
    from fbv3.html_report import _link
    from fbv3.findings import CHECK_NAMES
    from fbv3.security_impact import record_summary as impact_summary
    findings = (summary.get("triage") or {}).get("findings") or []
    rows = []
    for finding in findings:
        fid = str(finding.get("id", ""))
        title = (finding.get("analysis") or {}).get("title") or fid
        ready = report.reportability(finding)
        impact = impact_summary(finding, verified=ready["checks"]["security_impact"])
        status = finding.get("status") or "needs_review"
        upstream = report.upstream_links(finding)
        search = text(' '.join(str(v) for v in (fid, title, status, finding.get("reason", ""),
                      finding.get("upstream_status", ""), impact["label"], *(i["url"] for i in upstream))).lower())
        checks = (("Harness", ready["checks"]["harness_replay"]),
                  ("Stable", ready["checks"]["stable_replay"]),
                  ("Production", ready["checks"]["production_reproduction"]),
                  ("Review", ready["checks"]["production_review"]),
                  ("Security impact", ready["checks"]["security_impact"]))
        verification = ''.join(f'<span class="check {"pass" if passed else "pending"}">{text(label)}: '
                               f'{"passed" if passed else "pending"}</span>' for label, passed in checks)
        reason = finding.get("reason") or "No additional review notes."
        gates = ', '.join(CHECK_NAMES.get(key, key.replace('_', ' ')) for key in ready["blocked_by"]
                          if key != "new_upstream_issue")
        gate_note = ("Submission held: an existing upstream issue or disposition is recorded. "
                     if "new_upstream_issue" in ready["blocked_by"] else "")
        if gates:
            gate_note += "Unmet checks: " + gates + "."
        relative = finding.get("report") or f"results/findings/{fid}/report.md"
        rows.append(f'<tr data-finding data-search="{search}" data-ready="{str(ready["reportable"]).lower()}" '
            f'data-readiness="{ready["readiness"]}" '
            f'data-known="{str(bool(upstream) or finding.get("upstream_status") == "known_issue").lower()}">'
            f'<td data-label="Finding"><strong>{text(title)}</strong><small>{text(fid)}</small><small>{text(impact["label"])}</small></td>'
            f'<td data-label="Decision"><span class="badge {"good" if ready["reportable"] else "hold"}">'
            f'{text(report.READINESS_LABELS[ready["readiness"]])}</span><small>Triage: {text(status)}</small><p>{text(reason)}</p>'
            f'<small>{text(gate_note.strip())}</small></td><td data-label="Verification">{verification}</td>'
            f'<td data-label="Upstream" class="upstream">{upstream_html(finding)}</td>'
            f'<td data-label="Report">{_link(relative, "Open report")}<code class="path">'
            f'{text(report.finding_path(summary, finding))}</code></td></tr>')
    totals = (("Hypotheses", (summary.get("vhs") or {}).get("total", 0)),
              ("With a PoC", (summary.get("vhs") or {}).get("with_poc", 0)),
              ("Crash groups", summary.get("distinct_bugs", len(findings))),
              ("Confirmed", sum(f.get("status") == "confirmed" for f in findings)),
              ("Reportable", sum(report.is_reportable(f) for f in findings)))
    cards = ''.join(f'<div class="card"><strong>{text(value)}</strong><span>{label}</span></div>' for label, value in totals)
    source = summary.get("source") or {}
    source_text = ' at '.join(str(v) for v in (source.get("source_repository") or source.get("source_repository_url"), source.get("source_commit")) if v)
    architecture_link = '<a href="results/program/program.md">Program analysis</a>' if summary.get("program_analysis") else ''
    body = (ui.chrome("Run summary") + f'<header><p class="eyebrow">Review queue</p><h1>{text(summary.get("name") or "FBv3")} results</h1>'
            f'<p>Run <code>{text(str(summary.get("run_id") or "")[:12])}</code> · {text(summary.get("status") or "unknown")}'
            f' · {text(summary.get("elapsed_minutes", "—"))} minutes</p><p>{text(source_text)}</p></header><main>'
            + ui.run_overview(summary) + ui.entry_selection(ui.entry_plan(summary.get("program_analysis"))) + f'<div class="cards">{cards}</div>'
            '<p class="links"><a href="report.html">Detailed review</a><a href="report.md">Markdown report</a>'
            '<a href="result.json">Result JSON</a>' + architecture_link + '</p>' + hunt_summary(summary) + '<h2>Findings</h2>'
            '<div class="filters"><label>Search <input id="search" type="search" aria-label="Search findings" placeholder="Finding, reason or upstream URL"></label>'
            '<label>Show <select id="filter" aria-label="Show findings"><option value="all">All findings</option><option value="ready">Reportable</option>'
            '<option value="needs_review">Needs review</option><option value="held">Held</option>'
            '<option value="resolved">Resolved</option><option value="known">Upstream linked</option></select></label>'
            '<span id="count" role="status"></span></div><div class="table"><table><thead><tr>'
            '<th>Finding</th><th>Decision</th><th>Verification</th><th>Upstream</th><th>Report</th></tr></thead><tbody>'
            + (''.join(rows) or '<tr><td colspan="5">No triaged findings were recorded.</td></tr>')
            + '</tbody></table></div><footer>Saved evidence stays beside this page. Refresh with <code>fbv3 summary RUN_DIR --html</code>.</footer></main>')
    css = '''*{box-sizing:border-box}body{margin:0}a,code,p,small,strong{overflow-wrap:anywhere}.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr))}.card strong,.card span{display:block}.card span,small,footer{color:var(--muted)}.links{display:flex;flex-wrap:wrap;gap:18px}.filters{display:flex;align-items:center;gap:18px;flex-wrap:wrap;margin:18px 0}.filters label{display:flex;align-items:center;gap:8px}input,select{font:inherit;border:1px solid var(--line);border-radius:7px;padding:9px;max-width:100%}input{width:280px}.table{overflow-x:auto;border:1px solid var(--line);border-radius:10px;background:white}table{width:100%;border-collapse:collapse;text-align:left;table-layout:fixed}th,td{padding:14px;border-bottom:1px solid var(--line);vertical-align:top;overflow-wrap:anywhere}th{background:#edf2f8;font-size:12px}th:nth-child(1){width:20%}th:nth-child(2){width:27%}th:nth-child(3){width:15%}th:nth-child(4){width:18%}th:nth-child(5){width:20%}td small,.check,.upstream a,.upstream span,.path{display:block;margin-top:7px}.path{white-space:pre-wrap;word-break:break-word}td p{margin:9px 0}.badge{display:inline-block;padding:3px 8px;border-radius:5px;font-weight:700;font-size:12px}.good{color:#176b44;background:#e4f5ea}.hold{color:#805600;background:#fff2d6}.pass{color:#176b44}.pending{color:#805600}footer{margin-top:24px}[hidden]{display:none!important}@media(max-width:700px){thead{display:none}table,tbody,tr,td{display:block;width:100%}td{border:0;padding:8px 14px}td[data-label]:before{content:attr(data-label);display:block;color:var(--muted);font-size:11px;font-weight:750;margin-bottom:4px}tr{padding:10px 0;border-bottom:1px solid var(--line)}.filters{align-items:stretch;flex-direction:column}.filters label{flex-wrap:wrap}input{width:100%}}'''
    css += '''.hunt-table th{width:20%}.remaining-work{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:10px;margin:16px 0}.remaining-work div{background:#fff;border:1px solid var(--line);border-radius:8px;padding:14px 16px}.remaining-work dt{color:var(--muted);font-size:12px}.remaining-work dd{margin:6px 0 0;font-size:23px;font-weight:700}.next-steps{padding-left:22px}.next-steps li{padding:0 0 14px 5px}.next-steps p{margin:6px 0}.command{display:block;white-space:pre-wrap;overflow-wrap:anywhere;user-select:all;background:#edf2f8;border:1px solid var(--line);border-radius:6px;padding:12px;font-size:12px}.muted{color:var(--muted)}'''
    script = '''const search=document.getElementById('search'),select=document.getElementById('filter');function filter(){let count=0;const q=search.value.toLowerCase(),mode=select.value;document.querySelectorAll('[data-finding]').forEach(e=>{e.hidden=!e.dataset.search.includes(q)||(mode==='known'?e.dataset.known!=='true':mode!=='all'&&e.dataset.readiness!==mode);if(!e.hidden)count++;});document.getElementById('count').textContent=count+' visible';}search.addEventListener('input',filter);select.addEventListener('change',filter);filter();'''
    return ('<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; script-src \'unsafe-inline\'; base-uri \'none\'; form-action \'none\'">'
            f'<title>{text(summary.get("name") or "Run")} summary — FBv3</title><style>{ui.CSS}{css}</style></head>'
            f'<body>{body}<script>{script}</script></body></html>\n')


def write(summary: dict, run_dir: Path) -> Path:
    path = Path(run_dir).resolve() / "summary.html"
    atomic_text(path, render({**summary, "run_dir": str(path.parent)}))
    return path


def command(args) -> int:
    root = Path(args.run_dir).resolve()
    if root.is_file():
        if args.html:
            from fbv3.unpack import unpack
            root = Path(unpack(root, budget=args.budget)["directory"])
            summary = report.load(root)
        else:
            import time
            from fbv3.cli import _budget_seconds
            from fbv3.report_view import archive_summary
            summary = archive_summary(root, deadline=time.monotonic() + _budget_seconds(args.budget))
    else:
        summary = report.load(root)
    if not summary:
        raise ConfigError(f"no run found in {root}")
    if args.html:
        output = write(summary, root)
        print(f"wrote {absolute_path(output)}")
    else:
        from fbv3 import terminal_summary
        print(json.dumps(terminal_summary.data(summary), indent=2, ensure_ascii=False) if args.json
              else terminal_summary.render(summary))
    return 0


def add_command(sub) -> None:
    parser = sub.add_parser("summary", help="print a findings table with report paths and upstream links")
    parser.add_argument("run_dir", help="saved run directory or verified report archive")
    parser.add_argument("--budget", type=float, default=20, metavar="MINUTES", help="archive verification time limit (default 20)")
    output = parser.add_mutually_exclusive_group()
    output.add_argument("--json", action="store_true", help="print structured counts and finding rows")
    output.add_argument("--html", action="store_true", help="write the optional offline summary.html")
    parser.set_defaults(func=command)
