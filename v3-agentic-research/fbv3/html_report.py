"""A self-contained, offline HTML view of saved triage results."""

from __future__ import annotations

import hashlib
from html import escape
from pathlib import Path, PurePosixPath
from urllib.parse import quote

from fbv3 import report
from fbv3 import ui


def _text(value) -> str:
    return escape(str(value if value is not None else ""), quote=True)


def _link(path: str, label: str) -> str:
    path = str(path).replace("\\", "/")
    parts = PurePosixPath(path).parts
    if not path or path.startswith("/") or ".." in parts or ":" in path:
        return _text(label)
    return f'<a href="{quote(path, safe="/")}">{_text(label)}</a>'


def _feedback(finding: dict) -> str:
    statements = finding.get("upstream_feedback") or []
    if not statements:
        return ""
    answers = {item.get("feedback_id"): item for item in
               (finding.get("feedback_resolution") or {}).get("answered", [])}
    parts = ['<h3>Maintainer feedback</h3>']
    for item in statements:
        message = str(item.get("message", ""))
        answer = answers.get(item.get("id")) or {}
        valid = answer.get("message_sha256") == hashlib.sha256(message.encode()).hexdigest()
        parts.append(f'<div class="feedback"><p><strong>{_text(item.get("decision", "feedback"))}</strong>'
                     f' · <code>{_text(item.get("id", ""))}</code><br><small>{_text(item.get("source", ""))}</small></p>'
                     f'<div class="prose">{_text(message)}</div>')
        if valid:
            parts.append(f'<p><strong>Response</strong></p><div class="prose">{_text(answer.get("response"))}</div>'
                         f'<p><strong>Evidence</strong></p><div class="prose">{_text(answer.get("evidence"))}</div>')
        else:
            parts.append('<p class="pending">No individually recorded response.</p>')
        parts.append('</div>')
    overall = (finding.get("analysis") or {}).get("feedback_response")
    if overall:
        parts.append(f'<p><strong>Overall response</strong></p><div class="prose">{_text(overall)}</div>')
    return ''.join(parts)


def render(summary: dict) -> str:
    from fbv3.summary_ui import upstream_html
    findings = summary.get("triage", {}).get("findings", [])
    rows, details = [], []
    for finding in findings:
        data = finding.get("analysis") or {}
        fid = str(finding.get("id", ""))
        anchor = "f-" + hashlib.sha256(fid.encode()).hexdigest()[:16]
        title = data.get("title") or fid
        status = finding.get("status", "needs_review")
        ready = report.reportability(finding)
        search = _text(" ".join(str(v) for v in (fid, title, status, finding.get("upstream_status", ""))).lower())
        attrs = (f'data-finding="{anchor}" data-search="{search}" data-ready="{str(ready["reportable"]).lower()}"'
                 f' data-feedback="{str(not ready["checks"]["maintainer_feedback"]).lower()}"')
        readiness = {"ready": "Ready", "needs_review": "Needs review", "resolved": "Resolved", "held": "Held"}[ready["readiness"]]
        rows.append(f'<tr {attrs}><td data-label="Readiness">{readiness}</td>'
                    f'<td data-label="Finding"><a href="#{anchor}">{_text(title)}</a><br><small>{_text(fid)}</small></td>'
                    f'<td data-label="Triage">{_text(status)}</td><td data-label="Upstream" class="upstream">{upstream_html(finding)}</td></tr>')
        base = f"results/findings/{fid}"
        links = " · ".join(_link(base + "/" + name, label) for name, label in
            (("report.md", "Full report"), ("issue.md", "Issue draft"), ("VERIFY.md", "Verification"),
             ("triage.json", "Evidence JSON"), ("crash_input.bin", "Crash input"), ("reproduce.sh", "Reproduce")))
        from fbv3.security_impact import record_narrative as impact_narrative
        displayed = {**data, "impact": impact_narrative(finding)}
        sections = "".join(f'<h3>{label}</h3><div class="prose">{_text(displayed.get(key) or "Not established.")}</div>'
            for key, label in (("summary", "Summary"), ("root_cause", "Root cause"), ("harness_review", "Entry-point validity"),
                               ("impact", "Impact"), ("suggested_fix", "Suggested fix")))
        impact = finding.get("security_impact") or {}
        sections += '<h3>Independent security impact</h3><div class="prose">' + _text(
            "Decision: " + str(impact.get("decision") or "not established") + "\nEvidence verification: "
            + ("passed" if ready["checks"]["security_impact"] else "pending") + "\n" + "\n".join(
                label + ": " + str(impact[key]) for key, label in (("attacker_input", "Attacker control"),
                ("entry_point", "Production entry"), ("trust_boundary", "Trust boundary"),
                ("preconditions", "Preconditions"), ("observed_effect", "Observed effect"),
                ("limitations", "Limitations")) if impact.get(key))) + '</div>'
        gates = "".join(f'<li class="{"pass" if passed else "pending"}">{"✓" if passed else "○"} {_text(name.replace("_", " "))}</li>'
                        for name, passed in ready["checks"].items())
        details.append(f'<details id="{anchor}" {attrs}><summary>{_text(title)} — {_text(status)}</summary>'
                       f'<p>{links}</p><p>Report path: <code>{_text(report.finding_path(summary, finding))}</code></p>'
                       f'<p class="prose">{_text(finding.get("reason", ""))}</p>{sections}{_feedback(finding)}'
                       f'<h3>Submission gates</h3><ul class="gates">{gates}</ul></details>')
    counts = [("Reportable", sum(report.is_reportable(f) for f in findings)),
              ("Confirmed", sum(f.get("status") == "confirmed" for f in findings)),
              ("Triaged", len(findings)), ("Crash groups", summary.get("distinct_bugs", "—")),
              ("Awaiting response", sum(not report.reportability(f)["checks"]["maintainer_feedback"] for f in findings))]
    cards = "".join(f'<div class="card"><strong>{_text(value)}</strong><span>{label}</span></div>' for label, value in counts)
    title = _text(summary.get("name") or "FBv3 report")
    source = summary.get("source") or {}
    source_line = (f'<p>Source <code>{_text(source.get("source_repository") or source.get("source_repository_url") or "local checkout")}</code> at '
                   f'<code>{_text(source["source_commit"])}</code>'
                   + (' · modified working tree' if source.get("source_dirty") else '') + '</p>') if source.get("source_commit") else ''
    stages = ", ".join(str(s) for s in summary.get("stages", []) if isinstance(s, str))
    architecture_link = '<a href="results/program/program.md">Program analysis</a>' if summary.get("program_analysis") else ''
    if summary.get("jvm_build_attempts"):
        architecture_link += '<a href="results/jvm-build-attempts/index.json">JVM build attempts</a>'
    body = (ui.chrome("Run report") + f'<header><p class="eyebrow">Security review</p><h1>{title}</h1>'
            f'<p>Run <code>{_text(summary.get("run_id", ""))}</code> · {_text(summary.get("status", "unknown"))}'
            f' · {_text(summary.get("elapsed_minutes", "—"))} minutes</p>'
            f'<p>{_text(summary.get("end_reason") or stages)}</p>{source_line}</header><main>' + ui.run_overview(summary)
            + ui.entry_selection(ui.entry_plan(summary.get("program_analysis"))) + f'<div class="cards">{cards}</div>'
            '<p class="links"><a href="summary.html">Summary table</a><a href="report.md">Complete Markdown report</a><a href="result.json">Result JSON</a>' + architecture_link + '</p>'
            '<h2>Findings</h2><div class="filters"><label>Search <input id="search" type="search" placeholder="Name, status or finding ID"></label>'
            '<label><input id="ready" type="checkbox"> Ready for upstream review</label>'
            '<label><input id="feedback" type="checkbox"> Needs maintainer response</label><span id="count" role="status"></span></div>'
            '<div class="table"><table><thead><tr><th>Readiness</th><th>Finding</th><th>Triage</th><th>Upstream</th></tr></thead><tbody>'
            + ("".join(rows) or '<tr><td colspan="4">No triaged findings were recorded.</td></tr>') + '</tbody></table></div>'
            + "".join(details) + '<footer>Reports and inputs stay beside this file. No network connection is needed.</footer></main>')
    css = '''*{box-sizing:border-box}html{scroll-behavior:smooth}body{margin:0;background:#f5f7fb;color:#19283b;font:15px/1.6 system-ui,sans-serif}header,main{max-width:1120px;margin:auto;padding:28px}header{padding-bottom:8px}h1{font-size:clamp(25px,4vw,39px);line-height:1.2;margin:8px 0}header p{color:#51657c;margin:8px 0}a{color:#1454a3;overflow-wrap:anywhere}code,small{overflow-wrap:anywhere}small{color:#64758a}.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}.card{background:white;border:1px solid #dfe5ef;border-radius:12px;padding:18px}.card strong,.card span{display:block}.card strong{font-size:29px;line-height:1.2}.card span{color:#51657c}.links{margin:23px 0}.filters{display:flex;flex-wrap:wrap;gap:18px;align-items:center;margin:15px 0}input[type=search]{font:inherit;border:1px solid #b7c5d8;border-radius:7px;padding:8px;min-width:260px;max-width:100%}.table{overflow-x:auto;background:white;border:1px solid #dfe5ef;border-radius:10px}table{width:100%;border-collapse:collapse;text-align:left}th,td{padding:12px 15px;border-bottom:1px solid #e6ebf2;vertical-align:top}th{background:#edf2f8;font-size:13px}details{margin-top:16px;padding:17px 20px;background:white;border:1px solid #dfe5ef;border-radius:10px;scroll-margin-top:12px}summary{cursor:pointer;font-weight:650;font-size:17px}h3{font-size:15px;margin-bottom:5px}.prose{white-space:pre-wrap;overflow-wrap:anywhere}.gates{columns:2;list-style:none;padding:0}.pass{color:#176b44}.pending{color:#805600}footer{margin-top:30px;color:#64758a;font-size:13px}[hidden]{display:none!important}@media(max-width:600px){header,main{padding:18px}.gates{columns:1}.filters{align-items:flex-start;flex-direction:column}}'''
    css += '.feedback{border-left:3px solid #c8d6e8;padding:1px 14px;margin:12px 0}.feedback p{margin:8px 0}@media(max-width:600px){thead{display:none}table,tbody,tr,td{display:block;width:100%}td{border:0;padding:7px 14px}td[data-label]:before{content:attr(data-label);display:block;color:#64758a;font-size:12px;font-weight:650}tr{padding:9px 0;border-bottom:1px solid #e6ebf2}}'
    css += ui.CSS + '.upstream a,.upstream span{display:block;margin-bottom:6px}'
    script = '''const search=document.getElementById('search'),ready=document.getElementById('ready'),feedback=document.getElementById('feedback');function filter(){let count=0;const q=search.value.toLowerCase();document.querySelectorAll('[data-finding]').forEach(e=>{e.hidden=!e.dataset.search.includes(q)||(ready.checked&&e.dataset.ready!=='true')||(feedback.checked&&e.dataset.feedback!=='true');if(e.tagName==='TR'&&!e.hidden)count++;});document.getElementById('count').textContent=count+' visible';}search.addEventListener('input',filter);ready.addEventListener('change',filter);feedback.addEventListener('change',filter);filter();function reveal(){if(location.hash){const e=document.getElementById(location.hash.slice(1));if(e&&e.tagName==='DETAILS')e.open=true;}}window.addEventListener('hashchange',reveal);reveal();'''
    return ('<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; script-src \'unsafe-inline\'; base-uri \'none\'; form-action \'none\'">'
            f'<title>{title} — FBv3</title><style>{css}</style></head><body>{body}<script>{script}</script></body></html>\n')


def write(summary: dict, run_dir: Path) -> Path:
    from fbv3.files import atomic_text
    path = Path(run_dir) / "report.html"
    summary = {**summary, "run_dir": str(Path(run_dir).resolve())}
    atomic_text(path, render(summary))
    from fbv3.summary_ui import write as write_summary
    write_summary(summary, run_dir)
    return path
