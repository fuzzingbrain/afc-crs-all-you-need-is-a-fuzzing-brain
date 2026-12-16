"""Shared, dependency-free presentation for offline FBv3 reports."""

from html import escape
from itertools import islice


def chrome(section: str) -> str:
    return ('<div class="shellbar"><div class="shellbar-inner"><span class="brand-mark">FB</span>'
            '<strong>FuzzingBrain <span>v3</span></strong><span class="shell-section">'
            + escape(section) + '</span><span class="local-badge">LOCAL WORKSPACE</span></div></div>')


def entry_plan(result: dict) -> dict:
    """A bounded view of the saved, source-grounded entry decision."""
    if not isinstance(result, dict) or not isinstance(result.get("analysis"), dict):
        return {}
    analysis = result["analysis"]
    selection = result.get("selection") if isinstance(result.get("selection"), dict) else {}
    def items(value):
        return value if isinstance(value, list) else []
    selected = [item for item in items(selection.get("targets")) if isinstance(item, dict)]
    candidates = [item for item in items(analysis.get("candidates")) if isinstance(item, dict)]
    from fbv3.lg_selection import skip_notes
    skipped = list(islice(skip_notes(selection), 50))
    if not candidates and not selected and not skipped:
        return {}
    names = {str(item.get("function") or "") for item in selected}
    def compact(item):
        contract = item.get("public_contract")
        contract = contract if isinstance(contract, dict) else {}
        return {key: str(item.get(key) or "")[:1200]
                for key in ("function", "input", "call_path", "selection_reason", "description")} | {
            "citations": [str(value)[:240] for value in items(item.get("citations"))[:8]],
            "public_contract": str(contract.get("description") or "")[:1200],
            "api_constraints": [str(value.get("constraint") or "")[:600]
                                for value in items(item.get("api_constraints"))[:6] if isinstance(value, dict)]}
    indexed = {str(item.get("function") or ""): item for item in candidates}
    return {"skipped": skipped, "status": str(result.get("status") or "unknown"),
            "source": str(selection.get("source") or "ranked_analysis"),
            "overview": str(analysis.get("overview") or "")[:1600],
            "ranked_count": len(candidates), "selected_count": len(selected),
            "selected": [compact(indexed.get(str(item.get("function") or ""), item)) for item in selected[:20]],
            "remaining": [compact(item) for item in islice((item for item in candidates
                if str(item.get("function") or "") not in names), 20)]}


def entry_selection(plan: dict) -> str:
    if not plan:
        return ""
    def text(value):
        return escape(str(value if value is not None else ""), quote=True)
    cards = []
    for item in plan.get("selected") or []:
        constraints = ''.join('<li>' + text(value) + '</li>' for value in item.get("api_constraints") or [])
        cards.append('<article class="entry-card"><h3><code>' + text(item.get("function")) + '</code></h3>'
            + '<p><strong>Input</strong> ' + text(item.get("input") or item.get("description")) + '</p>'
            + ('<p><strong>Why this entry</strong> ' + text(item["selection_reason"]) + '</p>' if item.get("selection_reason") else '')
            + ('<p><strong>Public API contract</strong> ' + text(item["public_contract"]) + '</p>' if item.get("public_contract") else '')
            + ('<p><strong>Call path</strong> ' + text(item["call_path"]) + '</p>' if item.get("call_path") else '')
            + ('<p><strong>API constraints</strong></p><ul>' + constraints + '</ul>' if constraints else '')
            + '<p class="entry-citations">' + text(', '.join(item.get("citations") or [])) + '</p></article>')
    remaining = ''.join('<li><code>' + text(item.get("function")) + '</code> — '
                        + text(item.get("selection_reason") or item.get("description")) + '</li>' for item in plan.get("remaining") or [])
    names = ', '.join(str(item.get("function") or "") for item in plan.get("selected") or [])
    source = "Requested by the user" if plan.get("source") == "user_requested" else "Ranked from the source analysis"
    return ('<details class="entry-plan"><summary><strong>Entry selection</strong><span>'
            + text(names or "Ranked candidates are available") + '</span></summary><div class="entry-plan-body">'
            + '<p class="entry-meta">' + text(source) + ' · ' + text(plan.get("selected_count")) + ' selected from '
            + text(plan.get("ranked_count")) + ' ranked</p><p>' + text(plan.get("overview")) + '</p>'
            + ''.join('<p>' + text(note) + '</p>' for note in plan.get("skipped", []))
            + ''.join(cards) + ('<h3>Other ranked entry points</h3><ul class="entry-list">' + remaining + '</ul>' if remaining else '')
            + '<p><a href="results/program/program.md">Read the complete program analysis</a></p></div></details>')


def run_overview(summary: dict) -> str:
    status = str(summary.get("status", "unknown"))
    refusal = summary.get("provider_refusal") or {}
    filtered = (summary.get("sessions") or {}).get("by_status", {}).get("content_filtered", 0)
    reason = summary.get("end_reason") or summary.get("error") or ""
    alert = ""
    if refusal:
        alert = ('<section class="notice danger" role="alert"><div class="notice-icon">!</div><div>'
                 '<h2>Scan stopped by the provider</h2><p>A security refusal ended this run. '
                 'No fallback or baseline continuation was started.</p><p><strong>'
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
    order = [stage for stage in ("policy", "analysis", "integrate", "discovery", "harness", "directed", "triage")
             if stage in stages or stage in ("integrate", "harness", "directed", "triage")]
    order.append("report")
    last = stages[-1] if stages else ""
    failed_stage = last if refusal or status in ("cancelled", "error") else ""
    if not failed_stage and status == "incomplete":
        failures = [item for item in summary.get("harnesses", []) if item.get("status") in ("failed", "deferred")]
        failed_stage = ("integrate" if failures and all(item.get("target") == "integrate" for item in failures)
                        else "harness" if failures else last)
    chips = []
    for i, stage in enumerate(order, 1):
        state = "done" if stage in stages else "pending"
        if stage == last and status == "running":
            state = "active"
        if stage == failed_stage:
            state = "halted"
        if stage == "report" and status != "running":
            state = "done"
        label = {"directed": "Fuzzing", "integrate": "Build", "harness": "Harness", "report": "Report"}.get(stage, stage.title())
        chips.append(f'<li class="step {state}"><span class="step-number">{i:02}</span><span>{label}</span></li>')
    return alert + '<nav aria-label="Scan stages"><ol class="steps">' + ''.join(chips) + '</ol></nav>'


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
