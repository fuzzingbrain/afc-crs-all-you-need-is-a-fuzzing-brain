"""An offline index of saved hunts in one workspace."""

from __future__ import annotations

import json
import os
import time
from html import escape
from pathlib import Path
from urllib.parse import quote

from fbv3 import report
from fbv3.budget import remaining_timeout
from fbv3.config import ConfigError
from fbv3.files import atomic_text


def collect(directory: Path, *, deadline: float | None = None) -> dict:
    remaining_timeout(1, deadline)
    root = directory.resolve()
    if not root.is_dir():
        raise ConfigError(f"run directory does not exist: {root}")
    paths, errors = report.run_directories(root, deadline=deadline)
    runs = []
    for path in paths:
        remaining_timeout(1, deadline)
        try:
            summary = report.load(path)
            if not summary:
                continue
            findings = (summary.get("triage") or {}).get("findings") or []
            publishing = report.pending_refresh(path)
            ready = 0 if publishing else sum(report.is_reportable(finding) for finding in findings)
            pending = sum(finding.get("status") == "needs_review" for finding in findings)
            feedback = sum(not report.reportability(finding)["checks"]["maintainer_feedback"] for finding in findings)
            runs.append({"directory": str(path), "run_id": summary.get("run_id", ""),
                "name": summary.get("name") or path.name, "status": summary.get("status", "unknown"),
                "operation": summary.get("operation") or {}, "elapsed_minutes": summary.get("elapsed_minutes", 0),
                "ready": ready, "pending": pending, "feedback_pending": feedback, "publication_pending": publishing,
                "crash_groups": summary.get("distinct_bugs", 0), "end_reason": summary.get("end_reason") or "",
                "report": str(path / "summary.html") if (path / "summary.html").is_file() else
                          str(path / "report.html") if (path / "report.html").is_file() else
                          str(path / "report.md") if (path / "report.md").is_file() else ""})
        except (OSError, ValueError) as exc:
            errors.append({"directory": str(path), "error": str(exc)})
    remaining_timeout(1, deadline)
    return {"directory": str(root), "generated_at": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
            "runs": runs, "errors": errors}


def _text(value) -> str:
    return escape(str(value if value is not None else ""), quote=True)


def _href(path: str, output: Path) -> str:
    try:
        return quote(Path(os.path.relpath(path, output.parent)).as_posix(), safe="/.")
    except ValueError:
        return Path(path).resolve().as_uri()


def render(data: dict, output: Path, *, deadline: float | None = None) -> str:
    from fbv3 import ui
    rows = []
    for run in data["runs"]:
        remaining_timeout(1, deadline)
        active = run["status"] == "running" or bool(run["operation"].get("running"))
        state = (run["operation"].get("kind", "operation") + " running") if run["operation"].get("running") else run["status"]
        name = _text(run["name"])
        if run["report"]:
            name = f'<a href="{_text(_href(run["report"], output))}">{name}</a>'
        search = _text(" ".join(str(run[key]) for key in ("name", "run_id", "status", "end_reason")).lower())
        rows.append(f'<tr data-run data-search="{search}" data-ready="{run["ready"] > 0}" data-attention="{bool(run["pending"] or run["feedback_pending"] or run["publication_pending"])}" data-active="{active}">'
            f'<td data-label="Project">{name}<br><small>{_text(run["run_id"][:12])}</small></td>'
            f'<td data-label="State">{_text(state)}<br><small>{_text(run["end_reason"])}</small></td>'
            f'<td data-label="Ready reports">{run["ready"]}</td><td data-label="Needs review">{run["pending"]}</td>'
            f'<td data-label="Unanswered feedback">{run["feedback_pending"]}</td><td data-label="Minutes">{_text(run["elapsed_minutes"])}</td></tr>')
    totals = [("Saved runs", len(data["runs"])), ("Ready reports", sum(r["ready"] for r in data["runs"])),
              ("Need review", sum(r["pending"] for r in data["runs"])),
              ("Unanswered feedback", sum(r["feedback_pending"] for r in data["runs"]))]
    cards = "".join(f'<div class="card"><strong>{value}</strong><span>{label}</span></div>' for label, value in totals)
    errors = ''.join(f'<li>{_text(item["directory"])}: {_text(item["error"])}</li>' for item in data["errors"])
    body = ('<header><p>FBv3 · Local security review</p><h1>Workspace reports</h1>'
            f'<p>{_text(data["directory"])}</p><p>Updated {_text(data["generated_at"])}</p></header><main><div class="cards">{cards}</div>'
            '<p>Counts describe saved reports. The same issue may appear in several runs; use <code>compare</code> to review changes.</p>'
            '<div class="filters"><label>Search <input id="search" type="search" placeholder="Project or run ID"></label>'
            '<label>Show <select id="filter"><option value="all">All runs</option><option value="attention">Needs attention</option><option value="ready">Ready reports</option><option value="active">Active runs</option></select></label><span id="count" role="status"></span></div>'
            '<div class="table"><table><thead><tr><th>Project</th><th>State</th><th>Ready reports</th><th>Needs review</th><th>Unanswered feedback</th><th>Minutes</th></tr></thead><tbody>'
            + (''.join(rows) or '<tr><td colspan="6">No saved runs found.</td></tr>') + '</tbody></table></div>'
            + (f'<details><summary>Unreadable runs ({len(data["errors"])})</summary><ul>{errors}</ul></details>' if errors else '')
            + '<footer>This is a local snapshot. Run <code>fbv3 dashboard</code> again to refresh it. No network connection is needed.</footer></main>')
    css = '''*{box-sizing:border-box}body{margin:0;background:#f5f7fb;color:#19283b;font:15px/1.6 system-ui,sans-serif}header,main{max-width:1180px;margin:auto;padding:26px}header{padding-bottom:6px}h1{font-size:clamp(25px,4vw,39px);line-height:1.2;margin:8px 0}header p,small,footer{color:#51657c}a{color:#1454a3}a,code,small,p{overflow-wrap:anywhere}.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px}.card{background:white;border:1px solid #dfe5ef;border-radius:12px;padding:18px}.card strong,.card span{display:block}.card strong{font-size:29px;line-height:1.2}.filters{display:flex;flex-wrap:wrap;gap:18px;align-items:center;margin:20px 0}input,select{font:inherit;border:1px solid #b7c5d8;border-radius:7px;padding:8px;max-width:100%}.table{overflow-x:auto;background:white;border:1px solid #dfe5ef;border-radius:10px}table{width:100%;border-collapse:collapse;text-align:left}th,td{padding:12px;border-bottom:1px solid #e6ebf2;vertical-align:top}th{background:#edf2f8;font-size:13px}details{margin-top:20px}footer{margin-top:28px;font-size:13px}[hidden]{display:none!important}@media(max-width:600px){header,main{padding:18px}thead{display:none}table,tbody,tr,td{display:block;width:100%}td{border:0;padding:6px 14px}td[data-label]:before{content:attr(data-label);display:block;color:#64758a;font-size:12px;font-weight:650}tr{padding:9px 0;border-bottom:1px solid #e6ebf2}.filters{align-items:flex-start;flex-direction:column}}'''
    script = '''const search=document.getElementById('search'),select=document.getElementById('filter');function filter(){let count=0;const q=search.value.toLowerCase(),mode=select.value;document.querySelectorAll('[data-run]').forEach(e=>{e.hidden=!e.dataset.search.includes(q)||(mode!=='all'&&e.dataset[mode]!=='True');if(!e.hidden)count++;});document.getElementById('count').textContent=count+' visible';}search.addEventListener('input',filter);select.addEventListener('change',filter);filter();'''
    body = ui.chrome("Workspace") + body
    css += ui.CSS
    return ('<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; script-src \'unsafe-inline\'; base-uri \'none\'; form-action \'none\'">'
        f'<title>Workspace reports — FBv3</title><style>{css}</style></head><body>{body}<script>{script}</script></body></html>\n')


def command(args) -> int:
    from fbv3.cli import _budget_seconds
    deadline = time.monotonic() + _budget_seconds(args.budget)
    data = collect(Path(args.directory), deadline=deadline)
    output = Path(args.output_file).resolve() if args.output_file else Path(data["directory"]) / "fbv3-dashboard.html"
    if output.suffix.lower() not in (".html", ".htm"):
        raise ConfigError("dashboard output must be an HTML file")
    content = render(data, output, deadline=deadline)
    remaining_timeout(1, deadline)
    atomic_text(output, content)
    print(json.dumps({**data, "output": str(output)}, indent=2, ensure_ascii=False) if args.json else f"wrote {output}")
    return 0


def add_command(sub) -> None:
    parser = sub.add_parser("dashboard", help="write an offline index of saved runs, pending feedback, and ready reports")
    parser.add_argument("directory", nargs="?", default="runs")
    parser.add_argument("-o", "--output", dest="output_file", metavar="FILE.html")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--budget", type=float, default=20, metavar="MINUTES", help="whole dashboard generation time limit (default 20)")
    parser.set_defaults(func=command)
