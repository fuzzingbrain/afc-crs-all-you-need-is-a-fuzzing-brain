"""Small, read-only live snapshots shared by the terminal and local HTML page."""

from __future__ import annotations

import json
import logging
import math
import sqlite3
import threading
import time
from html import escape
from pathlib import Path, PurePosixPath, PureWindowsPath

from fbv3.config import ConfigError
from fbv3.display import absolute_path, cli_command
from fbv3.files import atomic_text

logger = logging.getLogger(__name__)
PHASES = {
    "prepare": ("Prepare", "Freeze the selected source and prepare the workspace"),
    "policy": ("Security policy", "Read the project's documented trust boundaries"),
    "analysis": ("Understand", "Map the program and rank its public input surfaces"),
    "integrate": ("Build", "Build and independently check an instrumented fuzz target"),
    "discovery": ("Find entries", "Select useful public entry points"),
    "harness": ("Review harness", "Check API contracts, entry reachability, and required builds"),
    "directed": ("Explore", "Run fuzzers and investigate reachable functions"),
    "triage": ("Verify findings", "Replay crashes and assess production and security impact"),
    "report": ("Write reports", "Preserve evidence and generate bug reports"),
    "collect-crashes": ("Collect crashes", "Replay saved inputs and preserve their evidence"),
}
TOOL_LABELS = {
    "exec": "Inspect source or run a command", "build_project": "Compile the project",
    "build_harness": "Compile a harness", "smoke_test": "Smoke-test the harness",
    "run_harness": "Replay a harness input", "run_target": "Replay a target input",
    "reach_probe": "Check whether an input reaches the target", "coverage_frontier": "Inspect uncovered code",
    "create_seed": "Create a fuzzing input", "create_poc": "Create a reproduction input",
    "verify_reproducer": "Build and test a production reproducer",
}


def _read(path: Path, limit: int = 1024 * 1024) -> dict:
    try:
        if path.stat().st_size > limit:
            return {}
        value = json.loads(path.read_text(encoding="utf-8"))
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError):
        return {}


def _decode(value, default=None):
    try:
        return json.loads(value) if value else default
    except (ValueError, TypeError):
        return default


def duration(seconds) -> str:
    if seconds is None:
        return "no limit"
    seconds = max(0, int(seconds))
    hours, seconds = divmod(seconds, 3600)
    minutes, seconds = divmod(seconds, 60)
    return f"{hours}h {minutes:02}m" if hours else f"{minutes}m {seconds:02}s"


def _safe_session(root: Path, original: str, value: str) -> Path | None:
    if not value:
        return None
    kind = PureWindowsPath if PureWindowsPath(original).drive else PurePosixPath
    saved = kind(value)
    path = Path(value)
    try:
        if original and saved.is_absolute():
            try:
                path = root.joinpath(*saved.relative_to(kind(original)).parts)
            except ValueError:
                pass
        elif not saved.is_absolute():
            path = root.joinpath(*saved.parts)
        path = path.resolve()
        return path if path.is_relative_to(root) else None
    except (OSError, ValueError, RuntimeError):
        return None


def _event_text(item: dict) -> str:
    kind = item.get("event")
    if kind == "stage_started":
        return PHASES.get(item.get("stage"), (item.get("stage", ""),))[0]
    if kind == "session_started":
        return f"{item.get('backend', '')} / {item.get('role', '')}: {item.get('subject') or 'started'}"
    if kind == "session":
        return f"{item.get('role', '')}: {item.get('status', '')} ({duration(item.get('duration_s', 0))})"
    if kind == "harness_round":
        return f"{item.get('target', '')}: round {item.get('round', '?')} · {item.get('verdict', '')}"
    if kind == "harness":
        return f"{item.get('target', '')}: {item.get('status', '')}"
    if kind == "crash":
        return f"Saved {item.get('crash_class', 'crash')} in {item.get('lg', '')}"
    if kind in ("triage", "triage_updated"):
        return f"{item.get('finding_id') or item.get('id') or 'Finding'}: {item.get('status', '')}"
    if kind in ("run_ended", "operation_finished"):
        return f"{item.get('kind') or 'Scan'}: {item.get('status', '')}"
    if kind in ("provider_refusal", "budget_expired", "fuzzer_failed"):
        return str(item.get("reason") or item.get("message") or kind.replace("_", " "))[:300]
    if kind in ("activity_started", "activity_finished"):
        return str(item.get("label") or "") + (" · finished" if kind.endswith("finished") else "")
    return ""


def _events(root: Path) -> list[dict]:
    try:
        with (root / "events.jsonl").open("rb") as stream:
            stream.seek(0, 2)
            stream.seek(max(0, stream.tell() - 65536))
            lines = stream.read().decode("utf-8", "replace").splitlines()
    except OSError:
        return []
    result = []
    for line in lines:
        item = _decode(line, {})
        text = _event_text(item) if isinstance(item, dict) else ""
        if text:
            result.append({"at": item.get("ts", 0), "text": text})
    return result[-12:]


def snapshot(directory: Path, *, now: float | None = None) -> dict:
    """Read bounded operational data without opening a writable Store."""
    root = Path(directory).resolve()
    now = time.time() if now is None else now
    database = root / "fbv3.sqlite"
    if not database.is_file():
        saved = _read(root / "result.json", 32 * 1024 * 1024)
        if not saved:
            raise ConfigError(f"no run found in {root}")
        return _from_saved(root, saved, now)
    connection = sqlite3.connect(database.as_uri() + "?mode=ro", uri=True, timeout=1)
    connection.row_factory = sqlite3.Row
    try:
        def rows(sql, args=()):
            return [dict(row) for row in connection.execute(sql, args)]
        found = rows("SELECT * FROM runs ORDER BY started_at DESC LIMIT 1")
        if not found:
            raise ConfigError(f"no run found in {root}")
        run = found[0]
        metadata = {row["key"]: row["value"] for row in rows("SELECT key,value FROM run_metadata")}
        task = _decode(run.get("task"), {})
        context = _decode(metadata.get("finalization_context"), {})
        operation = _decode(metadata.get("active_operation"), {})
        status = run["status"]
        active = status == "running" or bool(operation) or metadata.get("finalization_state") == "pending"
        owner = operation.get("owner") if operation else _decode(metadata.get("orchestrator_process"), {})
        owner_status = "unknown"
        if active and owner:
            from fbv3.runtime.process import owner_state
            owner_status = owner_state(owner)
            if owner_status == "foreign":
                from fbv3.locks import lock_held
                if lock_held(root / ".fbv3-edit.lock"):
                    owner_status = "locked"
            if owner_status == "gone":
                active = False
        stages = context.get("stages") or []
        planned = list(task.get("stages") or [])
        if "directed" in planned and (task.get("triage") or {}).get("enabled", True):
            planned.append("triage")
        phase = operation.get("kind") or ("report" if metadata.get("finalization_state") == "pending" and status != "running"
                                          else stages[-1] if stages and status == "running" else "prepare" if active else "report")
        started = operation.get("started_at", run["started_at"])
        ended = now if active else run.get("ended_at") or now
        seconds = operation.get("budget_seconds", (task.get("limits") or {}).get("wall_time_seconds", 0))
        deadline = float(metadata.get("deadline_at") or 0) if not operation else 0
        deadline = deadline or (started + seconds if seconds else 0)
        sessions = rows("SELECT id,role,backend,subject,session_dir,created_at FROM sessions WHERE status='running' ORDER BY created_at") if active else []
        for session in sessions:
            path = _safe_session(root, metadata.get("original_directory", ""), session.pop("session_dir") or "")
            work = _read(path / "activity.json", 8192) if path else {}
            if path:
                running = [_read(item, 8192) for item in list((path / "activity").glob("*.json"))[:32]]
                running = [item for item in running if item.get("state") == "running"]
                if running:
                    work = min(running, key=lambda item: item.get("started_at", now))
            session["elapsed_seconds"] = round(max(0, now - session.pop("created_at")), 1)
            session["activity"] = {key: work[key] for key in ("tool", "state", "started_at", "updated_at", "elapsed_seconds") if key in work}
            if work.get("state") == "running":
                session["activity"]["elapsed_seconds"] = round(max(0, now - work.get("started_at", now)), 1)
        counts = {"hypotheses": 0, "pocs": 0, "crashes": 0, "confirmed": 0, "reportable": 0}
        counts.update(rows("SELECT count(*) AS hypotheses, coalesce(sum(poc_status='crashed'),0) AS pocs FROM vhs")[0])
        counts["crashes"] = rows("SELECT count(*) AS n FROM crashes")[0]["n"]
        from fbv3.report import is_reportable
        confirmed = rows("SELECT data FROM triage WHERE status='confirmed'")
        counts["confirmed"] = len(confirmed)
        counts["reportable"] = sum(is_reportable(_decode(item["data"], {})) for item in confirmed)
        finding_rows = rows("SELECT id,status,data FROM triage ORDER BY updated_at DESC LIMIT 100")
        findings = []
        for finding in finding_rows:
            record = _decode(finding["data"], {})
            ready = is_reportable(record)
            findings.append({"id": finding["id"], "status": finding["status"], "reportable": ready,
                             "title": (record.get("analysis") or {}).get("title") or finding["id"]})
        harnesses = rows("SELECT target,status,binary,rounds FROM harnesses ORDER BY updated_at")
        targets = context.get("logic_groups") or []
        current_targets = [_decode(value, {}) for key, value in metadata.items() if key.startswith("progress:lg:")]
        by_name = {item.get("lg"): item for item in targets if isinstance(item, dict)}
        by_name.update({item.get("lg"): item for item in current_targets if item.get("lg")})
        targets = []
        for name, item in by_name.items():
            coverage = item.get("coverage_final") or item.get("coverage_initial") or {}
            samples = rows("SELECT edges,features,exec_s,corpus,functions_covered FROM coverage WHERE lg=? ORDER BY t DESC LIMIT 1", (name,))
            latest = samples[0] if samples else {}
            targets.append({"name": name, "analysed": item.get("functions_analysed", 0),
                "planned": item.get("functions_queued"), "reused": item.get("functions_reused", 0),
                "functions_covered": latest.get("functions_covered") if latest.get("functions_covered") is not None else coverage.get("functions_covered"),
                "functions_total": coverage.get("functions_total"), "corpus": latest.get("corpus", item.get("corpus_inputs")),
                "branches_covered": coverage.get("branches_covered"), "branches_total": coverage.get("branches_total"),
                "exec_s": latest.get("exec_s"), "edges": latest.get("edges")})
        activities = [_decode(value, {}) for key, value in metadata.items() if key.startswith("activity:")] if active else []
        return {"format": "fbv3-live-v1", "updated_at": now, "run_dir": absolute_path(root),
            "live_page": absolute_path(root / "live.html"),
            "run_id": run["id"], "name": run["name"], "status": status, "active": active,
            "owner_state": owner_status, "phase": phase, "phase_title": PHASES.get(phase, (phase, ""))[0],
            "description": PHASES.get(phase, ("", "Working"))[1], "stages": stages,
            "planned_stages": list(dict.fromkeys(planned)), "elapsed_seconds": round(max(0, ended - started), 1),
            "remaining_seconds": round(max(0, deadline - now), 1) if active and deadline else None,
            "budget_seconds": seconds, "operation": {key: operation[key] for key in ("kind", "subject", "status") if key in operation},
            "end_reason": run.get("end_reason") or run.get("error") or "", "sessions": sessions,
            "activities": activities, "counts": counts, "harnesses": harnesses, "targets": targets,
            "findings": findings[:100], "events": _events(root),
            "reports": [name for name in ("summary.html", "report.html", "report.md", "result.json") if (root / name).is_file()]}
    finally:
        connection.close()


def _from_saved(root: Path, saved: dict, now: float) -> dict:
    from fbv3.terminal_summary import data
    result = data({**saved, "run_dir": str(root)})
    return {"format": "fbv3-live-v1", "updated_at": now, "run_dir": absolute_path(root),
        "live_page": absolute_path(root / "live.html"),
        "run_id": result["run_id"], "name": result["name"], "status": result["status"], "active": False,
        "owner_state": "unknown", "phase": "report", "phase_title": "Reports", "description": "Saved scan results",
        "stages": result["stages"], "planned_stages": result["stages"], "elapsed_seconds": result["elapsed_minutes"] * 60,
        "remaining_seconds": None, "budget_seconds": 0, "operation": {}, "end_reason": result["end_reason"],
        "sessions": [], "activities": [], "counts": {**result["counts"], "crashes": saved.get("distinct_signatures", 0)},
        "harnesses": saved.get("harnesses") or [], "targets": result["targets"], "findings": result["findings"][:100],
        "events": _events(root), "reports": [name for name in ("summary.html", "report.html", "report.md", "result.json") if (root / name).is_file()]}


def working_text(value: dict) -> str:
    parts = []
    for work in value.get("activities") or []:
        if work.get("label"):
            parts.append(str(work["label"]))
    for session in value.get("sessions") or []:
        work = session.get("activity") or {}
        detail = (TOOL_LABELS.get(work.get("tool"), str(work.get("tool") or "Working").replace("_", " "))
                  if work.get("state") == "running" else "Reasoning")
        parts.append(f"{session['backend']} / {session['role']} / {session.get('subject') or 'project'}: {detail}")
    return "; ".join(parts) or value.get("description") or "Waiting for the next step"


def status_text(value: dict) -> str:
    operation = value.get("operation") or {}
    return (f"{operation['kind']} {operation.get('status', 'running')} · scan {value['status']}"
            if operation.get("kind") else str(value["status"]))


def render(value: dict) -> str:
    from fbv3.terminal_summary import _clean, _table
    c = value["counts"]
    lines = ["FBv3 · LIVE RUN", f"{_clean(value['name'])}  {value['run_id'][:12]}  {_clean(status_text(value))}",
        f"Now: {_clean(value['phase_title'])} — {_clean(working_text(value))}",
        f"Time: {duration(value['elapsed_seconds'])} elapsed" + (f" · {duration(value['remaining_seconds'])} left" if value["remaining_seconds"] is not None else ""),
        _table(("Hypotheses", "PoCs", "Crash signals", "Confirmed", "Reportable"),
               [[c.get(k, 0) for k in ("hypotheses", "pocs", "crashes", "confirmed", "reportable")]], (10, 5, 13, 9, 10))]
    for target in value["targets"]:
        lines.append(f"{_clean(target['name'])}: {target['analysed']}/{target.get('planned') if target.get('planned') is not None else '?'} functions analysed; "
                     f"coverage {target.get('functions_covered') if target.get('functions_covered') is not None else '?'}; corpus {target.get('corpus') if target.get('corpus') is not None else '?'}")
    if value["end_reason"]:
        lines.append("Result: " + _clean(value["end_reason"]))
    if value["owner_state"] == "gone":
        lines.append("The recorded process is no longer running. Recover the saved run before continuing.")
    lines.append("Live page: " + _clean(value["live_page"]))
    return "\n".join(lines)


def render_html(value: dict) -> str:
    from fbv3 import ui
    def text(item):
        return escape(str(item if item is not None else "—"), quote=True)
    c = value["counts"]
    cards = ''.join(f'<div class="card"><strong>{text(c.get(key, 0))}</strong><span>{label}</span></div>' for key, label in
        (("hypotheses", "Hypotheses"), ("pocs", "PoCs"), ("crashes", "Crash signals"), ("confirmed", "Confirmed"), ("reportable", "Ready reports")))
    active = ''.join('<li><strong>' + text(s["backend"] + ' / ' + s["role"]) + '</strong><span>'
        + text(s.get("subject") or "Project") + '</span><small>' + text(duration(s["elapsed_seconds"])) + '</small></li>' for s in value["sessions"])
    targets = ''.join(f'<tr><td>{text(t["name"])}</td><td>{text(t["analysed"])} / {text(t.get("planned"))}</td>'
        f'<td>{text(t.get("functions_covered"))} / {text(t.get("functions_total"))}</td><td>{text(t.get("branches_covered"))} / {text(t.get("branches_total"))}</td><td>{text(t.get("corpus"))}</td><td>{text(t.get("exec_s"))}</td></tr>' for t in value["targets"])
    events = ''.join('<li><time>' + text(time.strftime('%H:%M:%S', time.localtime(e["at"]))) + '</time><span>' + text(e["text"]) + '</span></li>' for e in reversed(value["events"]))
    links = ''.join(f'<a href="{name}">{text({"summary.html":"Findings table", "report.html":"Detailed review", "report.md":"Markdown report", "result.json":"Result JSON"}[name])}</a>' for name in value["reports"])
    remaining = f' · {duration(value["remaining_seconds"])} left' if value["remaining_seconds"] is not None else ''
    stopped = ('<section class="notice"><div><h2>Recorded process has stopped</h2><p>Recover this run to preserve and continue unfinished work.</p></div></section>' if value["owner_state"] == "gone" else '')
    order = list(dict.fromkeys(["prepare", *value["planned_stages"], "report"]))
    steps = []
    for number, stage in enumerate(order, 1):
        state = "active" if value["active"] and stage == value["phase"] else "done" if (
            stage in value["stages"] or stage == "prepare" and value["stages"] or stage == "report" and not value["active"]) else "pending"
        steps.append(f'<li class="step {state}"><span class="step-number">{number:02}</span><span>{text(PHASES.get(stage, (stage,))[0])}</span></li>')
    stages = '<nav aria-label="Scan stages"><ol class="steps">' + ''.join(steps) + '</ol></nav>'
    refresh = '<meta http-equiv="refresh" content="3">' if value["active"] else ''
    body = (ui.chrome("Live run") + '<header><p class="eyebrow">' + ('Work in progress' if value["active"] else 'Saved scan') + '</p><h1>' + text(value["name"]) + '</h1><p>Run <code>' + text(value["run_id"][:12]) + '</code> · ' + text(status_text(value)) + ' · ' + text(duration(value["elapsed_seconds"]) + remaining) + '</p></header><main>' + stopped
        + stages + '<section class="current"><div class="eyebrow">Current activity</div><h2>' + text(value["phase_title"]) + '</h2><p>' + text(working_text(value)) + '</p><small id="freshness" role="status">Updated just now</small></section>'
        + f'<div class="cards">{cards}</div><p class="links">{links}</p>'
        + ('<section><h2>Active agents</h2><ul class="agents">' + active + '</ul></section>' if active else '')
        + '<h2>Targets</h2><div class="table"><table><thead><tr><th>Target</th><th>Analysed</th><th>Functions covered</th><th>Branches taken</th><th>Corpus</th><th>Executions/s</th></tr></thead><tbody>'
        + (targets or '<tr><td colspan="6">The first target is being prepared.</td></tr>') + '</tbody></table></div>'
        + ('<h2>Result</h2><p>' + text(value["end_reason"]) + '</p>' if value["end_reason"] else '')
        + '<h2>Recent activity</h2><ol class="timeline">' + (events or '<li>Waiting for the first recorded event.</li>') + '</ol>'
        + '<footer>This local page refreshes while work is running. It needs no web server or account. '
        'The last saved timestamp remains visible if the process stops.</footer></main>')
    css = '''*{box-sizing:border-box}body{margin:0}.current{background:#fff;border:1px solid var(--line);border-left:4px solid var(--accent);border-radius:9px;padding:22px 24px}.current h2{margin:6px 0}.current p{margin:8px 0;overflow-wrap:anywhere}.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr))}.card strong,.card span{display:block}.agents{list-style:none;padding:0;display:grid;gap:8px}.agents li{background:#fff;border:1px solid var(--line);border-radius:8px;padding:12px 16px;display:flex;flex-wrap:wrap;gap:15px}.agents small{margin-left:auto}table{width:100%;border-collapse:collapse;text-align:left;background:#fff}.timeline{list-style:none;padding:0}.timeline li{display:flex;gap:18px;padding:9px 0;border-bottom:1px solid var(--line)}.timeline time{color:var(--muted);font:12px ui-monospace,monospace;white-space:nowrap}.timeline span{overflow-wrap:anywhere}.stale{color:#a53635;font-weight:700}@media(max-width:680px){.timeline li{gap:10px}.current{padding:17px}}'''
    stamp = value["updated_at"] if math.isfinite(value["updated_at"]) else 0
    script = f'''const stamp={stamp};function age(){{const n=Math.max(0,Math.floor(Date.now()/1000-stamp)),e=document.getElementById('freshness');e.textContent='Last saved '+n+'s ago';e.classList.toggle('stale',n>20&&{str(value['active']).lower()});}}age();setInterval(age,1000);'''
    return ('<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; script-src \'unsafe-inline\'; base-uri \'none\'; form-action \'none\'">' + refresh
        + f'<title>{text(value["name"])} — FBv3 live</title><style>{ui.CSS}{css}</style></head><body>{body}<script>{script}</script></body></html>\n')


class Publisher:
    """Keep a portable local page fresh and emit a short console heartbeat."""

    def __init__(self, directory: Path, *, interval: float = 3, console_interval: float = 15):
        self.directory = Path(directory)
        self.interval, self.console_interval = interval, console_interval
        self.done = threading.Event()
        self.thread = None
        self.last_console = time.monotonic()

    def publish(self, *, console=False) -> dict:
        value = snapshot(self.directory)
        atomic_text(self.directory / "progress.json", json.dumps(value, ensure_ascii=False) + "\n")
        atomic_text(self.directory / "live.html", render_html(value))
        if console and value["active"]:
            from fbv3.terminal_summary import _clean
            logger.info("%s · %s · %s elapsed%s", _clean(value["phase_title"]), _clean(working_text(value)),
                duration(value["elapsed_seconds"]), f" · {duration(value['remaining_seconds'])} left" if value["remaining_seconds"] is not None else "")
        return value

    def _publish_safely(self, *, console=False):
        try:
            return self.publish(console=console)
        except (OSError, ValueError, sqlite3.Error) as exc:
            logger.debug("live status update failed: %s", exc)
            return None

    def start(self):
        self._publish_safely()
        logger.info("live page: %s", absolute_path(self.directory / "live.html"))
        logger.info("follow: %s", cli_command("watch", absolute_path(self.directory), "--live"))
        def loop():
            while not self.done.wait(self.interval):
                show = time.monotonic() - self.last_console >= self.console_interval
                self._publish_safely(console=show)
                if show:
                    self.last_console = time.monotonic()
        self.thread = threading.Thread(target=loop, name="fbv3-live", daemon=True)
        self.thread.start()
        return self

    def close(self):
        self.done.set()
        if self.thread is not None:
            self.thread.join(timeout=5)
        self._publish_safely()
