"""Shared, dependency-free presentation for offline FBv3 reports."""

from html import escape
from itertools import islice


def chrome(section: str) -> str:
    return ('<div class="shellbar"><div class="shellbar-inner"><span class="brand-mark">FB</span>'
            '<strong>FuzzingBrain <span>v3</span></strong><span class="shell-section">'
            + escape(section) + '</span><span class="local-badge">LOCAL WORKSPACE</span></div></div>')


LG_SOURCES = {"lgs": "written in the task", "lg_discovery": "chosen by lg_discovery",
              "continued": "continued from the previous run"}


def lg_plan(result: dict) -> dict:
    """A bounded view of the LGs threat_model_discovery settled on (results/threat_model/lgs.json)."""
    if not isinstance(result, dict) or not isinstance(result.get("lgs"), list):
        return {}
    def names(value):
        return [str(item)[:240] for item in value[:16]] if isinstance(value, list) else []
    lgs = []
    for lg in islice((lg for lg in result["lgs"] if isinstance(lg, dict)), 40):
        files = lg.get("related_file_paths") if isinstance(lg.get("related_file_paths"), dict) else {}
        lgs.append({"name": str(lg.get("name") or "")[:240], "harness": str(lg.get("harness") or "")[:120],
                    "entry_functions": names(lg.get("entry_functions")), "core_functions": names(lg.get("core_functions")),
                    "description": str(lg.get("description") or "")[:1600],
                    "related_file_paths": {str(path)[:240]: str(role)[:400] for path, role in islice(files.items(), 16)}})
    return {"status": str(result.get("status") or "unknown"), "source": str(result.get("source") or ""),
            "end_reason": str(result.get("end_reason") or "")[:600], "count": len(result["lgs"]), "lgs": lgs}


def lg_panel(plan: dict) -> str:
    if not plan:
        return ""
    def text(value):
        return escape(str(value if value is not None else ""), quote=True)
    def code(values):
        return ', '.join('<code>' + text(value) + '</code>' for value in values)
    cards = []
    for lg in plan.get("lgs") or []:
        files = ''.join('<li><code>' + text(path) + '</code> — ' + text(role) + '</li>'
                        for path, role in (lg.get("related_file_paths") or {}).items())
        cards.append('<article class="entry-card"><h3>' + text(lg.get("name")) + '</h3>'
            + '<p><strong>Entry functions</strong> ' + code(lg.get("entry_functions") or []) + '</p>'
            + ('<p><strong>Core functions</strong> ' + code(lg["core_functions"]) + '</p>' if lg.get("core_functions") else '')
            + ('<p>' + text(lg["description"]) + '</p>' if lg.get("description") else '')
            + ('<p><strong>Related files</strong></p><ul>' + files + '</ul>' if files else '') + '</article>')
    names = ', '.join(str(lg.get("name") or "") for lg in plan.get("lgs") or [])
    source = LG_SOURCES.get(plan.get("source"), str(plan.get("source") or "")).capitalize()
    return ('<details class="entry-plan"><summary><strong>Entries worth exploring</strong><span>'
            + text(names or "No LG") + '</span></summary><div class="entry-plan-body">'
            + '<p class="entry-meta">' + text(source) + ' · ' + text(plan.get("count")) + ' LG(s) · '
            + text(plan.get("status")) + '</p>'
            + ('<p>' + text(plan["end_reason"]) + '</p>' if plan.get("end_reason") else '')
            + ''.join(cards)
            + '<p><a href="results/threat_model/lgs.json">All LGs as JSON</a></p></div></details>')


def run_overview(summary: dict) -> str:
    status = str(summary.get("status", "unknown"))
    refusal = summary.get("provider_refusal") or {}
    filtered = (summary.get("sessions") or {}).get("by_status", {}).get("content_filtered", 0)
    reason = summary.get("end_reason") or summary.get("error") or ""
    alert = ""
    from fbv3.common.display import extra_usage_notice
    charged = "".join('<section class="notice danger" role="alert"><div class="notice-icon">$</div><div>'
                      '<h2>Extra charges</h2><p>' + escape(extra_usage_notice(item)) + '</p></div></section>'
                      for item in summary.get("extra_usage") or [])
    if (summary.get("model_cost") or {}).get("reached"):
        from fbv3.common.display import cost_notice
        charged += ('<section class="notice danger" role="alert"><div class="notice-icon">$</div><div>'
                    '<h2>Cost limit reached</h2><p>' + escape(cost_notice(summary["model_cost"])) + '</p></div></section>')
    if refusal:
        alert = ('<section class="notice danger" role="alert"><div class="notice-icon">!</div><div>'
                 '<h2>Scan stopped by the provider</h2><p>A security refusal ended this run. '
                 'No baseline continuation was started.</p><p><strong>'
                 + escape(str(refusal.get("backend", ""))) + '</strong> · '
                 + escape(str(refusal.get("role", ""))) + '</p><details><summary>Provider response</summary>'
                 '<div class="prose">' + escape(str(refusal.get("message", "")))
                 + '</div></details><p class="notice-foot">Your source snapshot, completed builds, '
                 'and existing evidence remain available.</p>'
                 + ('<p class="notice-foot">For Codex, check your approved Daybreak access. '
                    'Use <code>--daybreak</code> when starting a new run with an eligible account.</p>'
                    if refusal.get("backend") == "codex" else '') + '</div></section>')
    elif filtered:
        alert = ('<section class="notice danger" role="alert"><div class="notice-icon">!</div><div>'
                 '<h2>Provider refusals limited this scan</h2><p>' + escape(str(filtered))
                 + ' agent session(s) were refused. Read the session history before relying on the analysis.</p>'
                 '<p class="notice-foot">This report retains the original run status and evidence.</p></div></section>')
    elif status in ("incomplete", "error", "cancelled"):
        alert = ('<section class="notice" role="status"><div class="notice-icon">!</div><div>'
                 '<h2>This scan did not finish</h2><p>' + escape(str(reason or status))
                 + '</p><p class="notice-foot">Review the completed stages and saved evidence below.</p></div></section>')
    stages = summary.get("stages") or []
    order = [stage for stage in ("threat_model_discovery", "harness", "directed", "triage")
             if stage in stages or stage in ("harness", "directed", "triage")]
    order.append("report")
    last = stages[-1] if stages else ""
    failed_stage = last if refusal or status in ("cancelled", "error") else ""
    if not failed_stage and status == "incomplete":
        failures = [item for item in summary.get("harnesses", []) if item.get("status") in ("failed", "deferred")]
        failed_stage = "harness" if failures else last
    chips = []
    for i, stage in enumerate(order, 1):
        state = "done" if stage in stages else "pending"
        if stage == last and status == "running":
            state = "active"
        if stage == failed_stage:
            state = "halted"
        if stage == "report" and status != "running":
            state = "done"
        label = {"directed": "Fuzzing", "harness": "Harness", "report": "Report"}.get(stage, stage.title())
        chips.append(f'<li class="step {state}"><span class="step-number">{i:02}</span><span>{label}</span></li>')
    return charged + alert + '<nav aria-label="Scan stages"><ol class="steps">' + ''.join(chips) + '</ol></nav>'


CSS = '''
:root{color-scheme:light;--ink:#17243a;--muted:#66768b;--line:#dce4ec;--accent:#155eef;--surface:#fff}
body{background:#f2f5f8;color:var(--ink);font:14px/1.65 ui-sans-serif,system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;letter-spacing:-.01em}
.shellbar{background:#121d30;color:#e5edf8;border-bottom:1px solid #29364a}.shellbar-inner{max-width:1180px;margin:auto;padding:15px 28px;display:flex;align-items:center;gap:12px}.brand-mark{display:grid;place-items:center;width:34px;height:34px;border-radius:8px;background:#d7e8ff;color:#13376a;font-size:12px;font-weight:850;letter-spacing:-.06em}.shellbar strong{font-size:15px;letter-spacing:-.02em}.shellbar strong span{color:#8eabc9;font-weight:500}.shell-section{border-left:1px solid #3b485d;padding-left:16px;margin-left:8px;color:#aabbd0}.local-badge{margin-left:auto;font-size:10px;font-weight:750;letter-spacing:.11em;color:#9fb6cf;border:1px solid #3a4a60;border-radius:5px;padding:4px 8px}
header,main{max-width:1180px;padding:28px;margin:auto}header{padding-top:39px;padding-bottom:0}header h1{font-size:clamp(29px,4vw,43px);font-weight:760;letter-spacing:-.045em;line-height:1.12;margin:9px 0 17px}header p{max-width:950px;color:var(--muted);margin:7px 0}.eyebrow{font-size:11px;font-weight:800;letter-spacing:.14em;text-transform:uppercase;color:#466689}main{padding-top:22px}h2{font-size:19px;letter-spacing:-.025em;margin:28px 0 12px}a{color:var(--accent);text-decoration:none}a:hover{text-decoration:underline}code{font:12px/1.6 ui-monospace,SFMono-Regular,Consolas,monospace;background:#e8eef5;padding:2px 5px;border-radius:4px}small{color:var(--muted)}
.cards{gap:0;border:1px solid var(--line);border-radius:11px;background:var(--surface);overflow:hidden;margin:22px 0}.card{border:0;border-right:1px solid var(--line);border-radius:0;background:transparent;padding:23px 24px}.card:last-child{border-right:0}.card strong{font-size:31px;font-weight:750;letter-spacing:-.05em;color:var(--ink)}.card span{font-size:12px;font-weight:600;margin-top:8px;color:var(--muted)}
.steps{display:flex;list-style:none;padding:0;margin:0 0 23px;border:1px solid var(--line);border-radius:9px;overflow:hidden;background:#fff}.step{flex:1;display:flex;align-items:center;gap:9px;padding:13px 15px;border-right:1px solid var(--line);font-size:12px;font-weight:650;color:#95a2b3}.step:last-child{border:0}.step-number{font:11px ui-monospace,monospace}.step.done{color:#245b46;background:#f6faf8}.step.active{color:#174cbe;background:#eef4ff}.step.halted{color:#a53635;background:#fff2f1}
.notice{display:flex;gap:15px;background:#fff9ed;border:1px solid #eed9ac;border-radius:10px;padding:20px 22px;margin-bottom:22px}.notice.danger{background:#fff7f5;border-color:#efcdc6}.notice-icon{flex:0 0 28px;height:28px;border:1px solid currentColor;border-radius:50%;display:grid;place-items:center;color:#ae4c37;font-weight:800}.notice h2{margin:0 0 5px;font-size:17px}.notice p{margin:6px 0}.notice .notice-foot{color:var(--muted);font-size:12px}.notice details{margin:12px 0;border:0;border-top:1px solid #ecd7d1;background:transparent;padding:10px 0 0}.notice summary{font-size:12px}.notice .prose{margin-top:9px}
.links{display:flex;flex-wrap:wrap;gap:9px;align-items:center}.links a{background:#fff;border:1px solid var(--line);border-radius:7px;padding:8px 13px;font-size:12px;font-weight:700}.filters{background:#fff;border:1px solid var(--line);border-radius:9px;padding:15px 17px;gap:18px;margin:15px 0}.filters label{font-size:12px;font-weight:650;color:#52647a}.filters input[type=search],.filters select{margin-left:7px;background:#f7f9fc;border-color:var(--line);border-radius:6px;font-size:13px}.filters input[type=checkbox]{accent-color:var(--accent)}#count{margin-left:auto;color:var(--muted);font-size:12px;font-variant-numeric:tabular-nums}.table{border:1px solid var(--line);border-radius:10px;overflow-x:auto}th{background:#f7f9fc;color:#52647a;font-size:11px;text-transform:uppercase;letter-spacing:.06em;font-weight:750}th,td{padding:15px 18px;border-bottom:1px solid #e8edf3}tbody tr:last-child td{border-bottom:0}tbody tr:hover{background:#f8faff}details{border:1px solid var(--line);border-radius:10px;background:white;padding:19px 22px;margin-top:14px}summary{font-size:14px;font-weight:750}details[open]>summary{padding-bottom:13px;border-bottom:1px solid #e8edf3;margin-bottom:15px}.gates{font-size:12px;line-height:2}.pass{color:#24714e}.pending{color:#9a651b}footer{border-top:1px solid var(--line);padding-top:18px;margin-top:35px;color:var(--muted);font-size:12px}.feedback{border-left:3px solid #b6ccef;padding:1px 14px;margin:12px 0}.prose{white-space:pre-wrap;overflow-wrap:anywhere}[hidden]{display:none!important}:focus-visible{outline:2px solid #155eef;outline-offset:3px}
@media(max-width:680px){header,main{padding-left:17px;padding-right:17px}.shellbar-inner{padding:13px 17px}.shell-section{display:none}.local-badge{font-size:9px}.steps{flex-wrap:wrap}.step{flex:1 0 33%;border-bottom:1px solid var(--line)}.card{padding:18px}.cards{grid-template-columns:repeat(2,minmax(0,1fr))}.filters{align-items:flex-start;flex-direction:column}.filters input[type=search]{min-width:0;width:100%;margin:7px 0 0}#count{margin-left:0}.notice{padding:15px}.links{gap:6px}}
.entry-plan{margin:0 0 20px;overflow-wrap:anywhere}.entry-plan summary{cursor:pointer}.entry-plan summary>span{display:block;color:var(--muted);font-size:12px;font-weight:500;margin:5px 0 0 20px}.entry-plan-body{max-width:950px}.entry-meta,.entry-citations{color:var(--muted);font-size:12px}.entry-card{border:1px solid var(--line);border-radius:8px;padding:15px 18px;margin:12px 0;background:#f8fafc}.entry-card h3{margin:0 0 8px}.entry-card p{margin:8px 0}.entry-card strong{font-size:12px;margin-right:6px}.entry-card ul,.entry-list{padding-left:21px}.entry-list li{margin:9px 0}.entry-plan-body>h3{margin:22px 0 8px;font-size:14px}.entry-plan-body>p{margin:12px 0}
'''
