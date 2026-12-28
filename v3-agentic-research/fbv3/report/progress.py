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
from urllib.parse import quote

from fbv3.common.config import ConfigError
from fbv3.common.display import absolute_path, cli_command
from fbv3.common.files import atomic_text
from fbv3.llm.routing import OWN_AGENT

logger = logging.getLogger(__name__)
PHASES = {
    "prepare": ("Prepare", "Freeze the selected source and prepare the workspace"),
    "threat_model_discovery": ("Choose entries", "Settle the logic groups worth exploring"),
    "harness": ("Write harnesses", "Research, write, build, test and review one harness per logic group"),
    "directed": ("Explore", "Run fuzzers and investigate reachable functions"),
    "triage": ("Verify findings", "Replay crashes and assess production and security impact"),
    "report": ("Write reports", "Preserve evidence and generate bug reports"),
    "replay": ("Replay saved crashes", "Replay saved inputs and preserve their evidence"),
}
TOOL_LABELS = {
    "model_inference": "Waiting for the model's answer",
    "exec": "Inspect source or run a command", "run_target": "Replay a target input",
    "reach_probe": "Check whether an input reaches the target", "coverage_frontier": "Inspect uncovered code",
    "create_seed": "Create a fuzzing input", "create_poc": "Create a reproduction input",
    "read_seed_cov": "Inspect measured input coverage", "submit_context": "Record a source-cited blocker",
    "query_call_graph": "Inspect source-cited candidate calls",
    "report_attempt": "Retain measured exploration evidence",
    "submit_mutator": "Submit a runtime mutator", "guidance_status": "Inspect runtime mutation progress",
    "verify_reproducer": "Build and test a production reproducer",
}
LOCAL_SUBMISSIONS = {"exec": "Preparing a workspace command", "submit_lg": "Preparing a logic group",
    "submit_security_rules": "Recording the upstream security rules",
    "submit_api_report": "Preparing API research", "submit_harness_code": "Writing the fuzz harness",
    "submit_base": "Choosing what the project is built on", "submit_recipe": "Preparing the project build", "submit_point_tests": "Recording single-point tests",
    "submit_adversarial_probing_decision": "Deciding the next step of the harness", "submit_report": "Preparing a report",
    "submit_vh": "Preparing a vulnerability hypothesis",
    "submit_assessment": "Recording completed and remaining analysis",
    "submit_verdict": "Preparing the hypothesis verdict", "create_poc": "Preparing a reproduction input",
    "submit_triage": "Preparing the bug report", "submit_security_impact": "Preparing the security impact assessment"}
ROLE_LABELS = {
    "lg_discoverer": "LG discovery", "security_rules_reader": "Upstream security rules",
    "researcher": "API research", "harness": "Harness development", "builder": "Project build", "seed": "Corpus preparation",
    "corpus": "Corpus writing",
    "mapper": "Exploration planning", "breaker": "Coverage exploration", "finder": "Code analysis",
    "verifier": "Hypothesis verification", "poc": "Reproduction", "fp_seed": "Follow-up fuzzing",
    "triager": "Crash triage", "crash_auditor": "Crash-path review",
    "production_reviewer": "Production review", "security_reviewer": "Security impact review",
}


def role_label(role: str) -> str:
    return ROLE_LABELS.get(role, role.replace("_", " ").capitalize())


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
        return f"{role_label(item.get('role', ''))} ({item.get('backend', '')}): {item.get('subject') or 'started'}"
    if kind == "session":
        return f"{role_label(item.get('role', ''))}: {item.get('status', '')} ({duration(item.get('duration_s', 0))})"
    if kind == "project_image":
        return "Installing what the project needs failed; the build agent changes the commands"
    if kind == "harness_build":
        return f"{item.get('harness', '')} v{item.get('version', '?')}: {item.get('sanitizer', '')} build " + (
            "ready" if item.get("ok") else "failed")
    if kind == "harness_smoke":
        return (f"{item.get('harness', '')} v{item.get('version', '?')}: {item.get('lines_covered', 0)} lines covered, "
                f"{item.get('crashes', 0)} crash input(s)")
    if kind == "harness":
        return f"{item.get('harness', '')}: {item.get('status', '')}" + (
            f" ({item['stage'].replace('_', ' ')})" if item.get("status") == "pending" and item.get("stage") else "")
    if kind == "crash":
        return f"Saved {item.get('crash_class', 'crash')} in {item.get('harness', '')}"
    if kind == "crash_collection_progress":
        if item.get("phase") == "import":
            return f"{item.get('target', '')}: imported {item.get('imported', 0)}/{item.get('total', 0)} deferred inputs; {item.get('remaining', 0)} remaining"
        return f"{item.get('target', '')}: replayed {item.get('replayed', 0)}/{item.get('total', 0)} saved inputs; {item.get('remaining', 0)} remaining"
    if kind == "coverage_push":
        return f"{item.get('harness', '')}: " + ("coverage increased" if item.get("gained") else "no new code reached")
    if kind == "coverage_continued":
        return f"{item.get('harness', '')}: retained measured coverage from the previous run"
    if kind == "corpus_schedule_continued":
        return f"{item.get('harness', '')}: retained replay order for {item.get('inputs', 0)} inputs"
    if kind == "coverage_interleave":
        return f"{item.get('harness', '')}: coverage agent time limit {int(item.get('time_limit_s', 0))}s"
    if kind == "context_generation":
        return (f"{item.get('harness', '')}: saved {item.get('contexts_added', 0)} context(s), "
                f"{item.get('mutators_added', 0)} runtime mutator(s), "
                f"{item.get('exploration_attempts_added', 0)} exploration report(s)")
    if kind == "coverage_push_pending":
        return f"{item.get('harness', '')}: coverage exploration finished; background measurement pending"
    if kind == "finder_replaced":
        return f"{item.get('harness', '')}: prioritizing newly reached {item.get('newly_reached', '')}"
    if kind == "fuzzer_input_limit":
        return f"{item.get('harness', '')}: enlarged the fuzzer input limit to {item.get('input_limit', '?')} bytes"
    if kind in ("triage", "triage_updated"):
        return f"{item.get('finding_id') or item.get('id') or 'Finding'}: {item.get('status', '')}"
    if kind == "triage_queue":
        return f"{item.get('harness', '')}: reviewing {item.get('total', 0)} crash group(s); first {item.get('first', '')}"
    if kind in ("run_ended", "operation_finished"):
        return f"{item.get('kind') or 'Scan'}: {item.get('status', '')}"
    if kind == "extra_usage":
        from fbv3.common.display import extra_usage_notice
        return extra_usage_notice(item)
    if kind == "cost_limit_reached":
        from fbv3.common.display import cost_notice
        return cost_notice(item)
    if kind == "provider_refusal":
        from fbv3.common.display import refusal_notice
        return refusal_notice(item)
    if kind in ("time_limit_reached", "fuzzer_failed"):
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


def _finding(root: Path, record: dict) -> dict:
    from fbv3.report import report
    from fbv3.triage.security_impact import record_summary as impact_summary
    ready = report.reportability(record)
    name = record.get("report") or f"results/findings/{record.get('id', '')}/report.md"
    path = _safe_session(root, "", str(name))
    location = path.relative_to(root).as_posix() if path and path.is_file() else ""
    return {"id": record.get("id", ""), "status": record.get("status", "needs_review"),
            "reportable": ready["reportable"], "readiness": ready["readiness"],
            "decision": report.READINESS_LABELS[ready["readiness"]],
            "impact": impact_summary(record, verified=ready["checks"]["security_impact"]),
            "title": (record.get("analysis") or {}).get("title") or record.get("id", ""),
            "reason": record.get("reason") or "", "upstream": report.upstream_links(record),
            "report": absolute_path(path) if location else "", "report_relative": location}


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
            from fbv3.agent.process import owner_state
            owner_status = owner_state(owner)
            if owner_status == "foreign":
                from fbv3.common.locks import lock_held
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
        if operation and phase in PHASES and phase not in ("prepare", "report") and phase not in planned:
            planned.append(phase)
        started = operation.get("started_at", run["started_at"])
        ended = now if active else run.get("ended_at") or now
        seconds = operation.get("time_limit_seconds", (task.get("limits") or {}).get("time_limit_seconds", 0))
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
            if session["backend"] in OWN_AGENT and path:
                session["model"] = str(_read(path / "model.json", 8192).get("model") or "")[:200]
            limit = (_read(path / "ctx.json").get("session_timeout_s") if path else None)
            if type(limit) in (int, float) and math.isfinite(limit) and limit > 0:
                session["time_limit_seconds"] = limit
                session["remaining_seconds"] = round(max(0, limit - session["elapsed_seconds"]), 1)
            session["activity"] = {key: work[key] for key in ("tool", "state", "command_kind", "pending_tool", "output_chunks", "started_at", "updated_at", "elapsed_seconds") if key in work}
            if work.get("state") == "running":
                session["activity"]["elapsed_seconds"] = round(max(0, now - work.get("started_at", now)), 1)
        counts = {"hypotheses": 0, "pocs": 0, "crashes": 0, "confirmed": 0, "reportable": 0}
        counts.update(rows("SELECT count(*) AS hypotheses, coalesce(sum(poc_status='crashed'),0) AS pocs FROM vhs")[0])
        counts["crashes"] = rows("SELECT count(*) AS n FROM crashes")[0]["n"]
        from fbv3.report.report import is_reportable
        # A long run can retain thousands of detailed reviews. Stream their
        # readiness checks rather than materializing every report in memory.
        for item in connection.execute("SELECT data FROM triage WHERE status='confirmed'"):
            counts["confirmed"] += 1
            counts["reportable"] += is_reportable(_decode(item["data"], {}))
        finding_rows = rows("SELECT id,status,data FROM triage ORDER BY updated_at DESC LIMIT 100")
        findings = []
        for finding in finding_rows:
            record = _decode(finding["data"], {})
            findings.append(_finding(root, {**record, "id": finding["id"], "status": finding["status"]}))
        harnesses = rows("SELECT name AS harness,status,stage,reason,adversarial_probing_rounds FROM harnesses ORDER BY updated_at")
        targets = context.get("harness_runs") or []
        current_targets = [_decode(value, {}) for key, value in metadata.items() if key.startswith("progress:harness:")]
        by_name = {item.get("harness"): item for item in targets if isinstance(item, dict)}
        by_name.update({item.get("harness"): item for item in current_targets if item.get("harness")})
        targets = []
        for name, item in by_name.items():
            measured = item.get("coverage_final") or item.get("coverage_current") or {}
            coverage = measured or item.get("coverage_initial") or {}
            samples = rows("SELECT t,edges,features,exec_s,corpus,functions_covered FROM coverage WHERE harness=? ORDER BY t DESC LIMIT 60", (name,))
            latest = samples[0] if samples else {}
            # The cheap sampler may still be enumerating a large corpus after
            # LLVM has completed a newer export. Use that measured result
            # directly, and the sampler until there is one.
            covered = measured.get("functions_covered")
            if covered is None:
                covered = latest.get("functions_covered")
            if covered is None:
                covered = coverage.get("functions_covered")
            targets.append({"name": name, "analysed": item.get("functions_analysed", 0),
                "planned": item.get("functions_queued"), "reused": item.get("functions_reused", 0),
                "functions_covered": covered,
                "functions_total": coverage.get("functions_total"), "corpus": latest.get("corpus", item.get("corpus_inputs")),
                "branches_covered": coverage.get("branches_covered"), "branches_total": coverage.get("branches_total"),
                "expanded_branches_covered":coverage.get("expanded_branches_covered"),
                "expanded_branches_total":coverage.get("expanded_branches_total"),
                "exec_s": latest.get("exec_s"), "edges": latest.get("edges"),
                "context_guidance": item.get("context_guidance") or {},
                "exploration": item.get("exploration") or {},
                "history": [{key: sample[key] for key in ("t", "functions_covered", "edges")} for sample in reversed(samples)]})
        activities = [_decode(value, {}) for key, value in metadata.items() if key.startswith("activity:")] if active else []
        from fbv3.report.ui import lg_plan
        threat_model = _read(root / "results/threat_model/lgs.json", 2 * 1024 * 1024)
        return {"format": "fbv3-live-v1", "updated_at": now, "run_dir": absolute_path(root),
            "live_page": absolute_path(root / "live.html"),
            "run_id": run["id"], "name": run["name"], "status": status, "active": active,
            "owner_state": owner_status, "phase": phase, "phase_title": PHASES.get(phase, (phase, ""))[0],
            "description": PHASES.get(phase, ("", "Working"))[1], "stages": stages,
            "planned_stages": list(dict.fromkeys(planned)), "elapsed_seconds": round(max(0, ended - started), 1),
            "remaining_seconds": round(max(0, deadline - now), 1) if active and deadline else None,
            "time_limit_seconds": seconds,
            "time_used_seconds": min(seconds, max(0, seconds - max(0, deadline - ended))) if seconds and deadline else None,
            "operation": {key: operation[key] for key in ("kind", "subject", "status", "progress") if key in operation},
            "provider_refusal": _decode(metadata.get("provider_refusal"), {}),
            "model_cost": _decode(metadata.get("model_cost"), {}),
            "extra_usage": [_decode(item, {}) for key, item in sorted(metadata.items()) if key.startswith("extra_usage:")],
            "end_reason": run.get("end_reason") or run.get("error") or "", "sessions": sessions,
            "activities": activities, "counts": counts, "harnesses": harnesses, "targets": targets,
            "threat_model": lg_plan(threat_model),
            "findings": findings[:100], "events": _events(root),
            "reports": [name for name in ("summary.html", "report.html", "report.md", "result.json") if (root / name).is_file()]}
    finally:
        connection.close()


def _from_saved(root: Path, saved: dict, now: float) -> dict:
    from fbv3.report.terminal_summary import data
    from fbv3.report.ui import lg_plan
    result = data({**saved, "run_dir": str(root)})
    return {"format": "fbv3-live-v1", "updated_at": now, "run_dir": absolute_path(root),
        "live_page": absolute_path(root / "live.html"),
        "run_id": result["run_id"], "name": result["name"], "status": result["status"], "active": False,
        "owner_state": "unknown", "phase": "report", "phase_title": "Reports", "description": "Saved scan results",
        "stages": result["stages"], "planned_stages": result["stages"], "elapsed_seconds": result["elapsed_minutes"] * 60,
        "remaining_seconds": None, "time_limit_seconds": 0, "operation": {}, "end_reason": result["end_reason"],
        "provider_refusal": saved.get("provider_refusal") or {},
        "extra_usage": saved.get("extra_usage") or [],
        "model_cost": saved.get("model_cost") or {},
        "threat_model": lg_plan(saved.get("threat_model")),
        "sessions": [], "activities": [], "counts": {**result["counts"], "crashes": saved.get("distinct_signatures", 0)},
        "harnesses": saved.get("harnesses") or [],
        "targets": [{**target, "corpus": target.get("corpus_inputs")} for target in result["targets"]],
        "findings": [_finding(root, finding) for finding in ((saved.get("triage") or {}).get("findings") or [])[:100]],
        "events": _events(root), "reports": [name for name in ("summary.html", "report.html", "report.md", "result.json") if (root / name).is_file()]}


def session_activity(session: dict) -> str:
    from fbv3.report.activity import LABELS
    work = session.get("activity") or {}
    if work.get("state") != "running":
        return "Reasoning"
    tool = work.get("tool")
    label = (LABELS.get(work.get("command_kind")) or TOOL_LABELS.get(tool) or LOCAL_SUBMISSIONS.get(tool)
             or str(tool or "Working").replace("_", " "))
    if work.get("tool") == "model_inference" and work.get("pending_tool") in LOCAL_SUBMISSIONS:
        label = LOCAL_SUBMISSIONS[work["pending_tool"]]
    if work.get("elapsed_seconds") is not None:
        label += " · " + duration(work["elapsed_seconds"]) + " on this step"
    return label


def session_timing(session: dict) -> str:
    text = duration(session.get("elapsed_seconds", 0)) + " in session"
    if session.get("remaining_seconds") is not None:
        text += " · " + duration(session["remaining_seconds"]) + " until session limit"
    return text


def session_backend(session: dict) -> str:
    return session["backend"] + (" / " + session["model"] if session.get("model") else "")


def working_text(value: dict) -> str:
    parts = []
    operation = value.get("operation") or {}
    if operation.get("kind") == "replay" and operation.get("progress"):
        parts.append(_event_text({"event":"crash_collection_progress", **operation["progress"]}))
    for work in value.get("activities") or []:
        if work.get("label"):
            parts.append(str(work["label"]))
    for session in value.get("sessions") or []:
        detail = session_activity(session)
        if session.get("elapsed_seconds") is not None:
            detail += " (" + session_timing(session) + ")"
        parts.append(f"{role_label(session['role'])} ({session_backend(session)}) / {session.get('subject') or 'project'}: {detail}")
    if not parts and value.get("active") and value.get("phase") == "directed":
        parts = [target["name"] + ": " + exploration_text(target) for target in value.get("targets") or []
                 if exploration_text(target) and (target.get("exploration") or {}).get("coverage_agent") != "completed"]
    return "; ".join(parts) or value.get("description") or "Waiting for the next step"


def exploration_text(target: dict) -> str:
    work = target.get("exploration") or {}
    state = work.get("coverage_agent")
    labels = {"preparing": "Preparing the corpus, coverage index, and fuzzers",
              "ready": ("Fuzzers run while breaker opens new code" if work.get("mode") == "medium" else
                        "Fuzzers run while reachable code is analysed"),
              "measuring": "Fuzzers running; measuring the coverage exploration result",
              "paused": "Fuzzers running; coverage exploration is backing off before its next attempt",
              "disabled": "Fuzzers running; coverage exploration disabled",
              "no_coverage": "Waiting for measured code coverage",
              "fuzz_only": "Fuzzers running" + (" with the remaining time" if work.get("remaining_time") else ""),
              "completed": "Exploration finished"}
    label = labels.get(state, "")
    if label and work.get("coverage_pushes"):
        label += f" · {work['coverage_pushes']} coverage pass(es)"
    if state == "paused":
        label += f" · {work.get('stagnant_rounds', 0)} without new coverage"
    context = target.get("context_guidance") or {}
    if label and context.get("mutators"):
        label += f" · {context.get('attempts', 0)} mutation trials, {context.get('gains', 0)} measured gains"
        if paused := (context.get("mutator_states") or {}).get("paused"):
            label += f" · {paused} mutator(s) paused"
        if state in ("ready", "measuring", "paused") and work.get("context_repair_pending"):
            label += " · mutator repair pending"
    replay = work.get("corpus_replay") or {}
    if label and type(replay.get("selected")) is int and type(replay.get("available")) is int:
        if replay["selected"] < replay["available"]:
            label += f" · coverage sample {replay['selected']}/{replay['available']} inputs"
        if replay.get("cumulative") and (replay.get("cache_reused") or replay["selected"] < replay["available"]):
            label += " · cumulative measured coverage"
        if replay.get("replay_complete") is False:
            label += (f" · replayed {replay['replayed']}/{replay['selected']} selected inputs" if
                      type(replay.get("replayed")) is int else "") + " · replay time limit reached"
    return label


def status_text(value: dict) -> str:
    operation = value.get("operation") or {}
    return (f"{operation['kind']} {operation.get('status', 'running')} · scan {value['status']}"
            if operation.get("kind") else str(value["status"]))


def analysis_counts(target: dict) -> tuple[int, int | None]:
    reused = target.get("reused", 0)
    planned = target.get("planned")
    return target.get("analysed", 0) + reused, planned + reused if planned is not None else None


def render(value: dict) -> str:
    from fbv3.report.terminal_summary import _clean, _table
    c = value["counts"]
    lines = ["FBv3 · LIVE RUN", f"{_clean(value['name'])}  {value['run_id'][:12]}  {_clean(status_text(value))}",
        f"Now: {_clean(value['phase_title'])} — {_clean(working_text(value))}",
        f"Time: {duration(value['elapsed_seconds'])} elapsed" + (f" · {duration(value['remaining_seconds'])} left" if value["remaining_seconds"] is not None else ""),
        _table(("Hypotheses", "PoCs", "Crash signals", "Confirmed", "Reportable"),
               [[c.get(k, 0) for k in ("hypotheses", "pocs", "crashes", "confirmed", "reportable")]], (10, 5, 13, 9, 10))]
    def metric(item):
        return item if item is not None else "?"
    lgs = (value.get("threat_model") or {}).get("lgs") or []
    if lgs:
        lines.append("LGs: " + ", ".join(_clean(lg.get("name", "")) for lg in lgs))
    if value["targets"]:
        lines.append(_table(("Target", "Analysed", "Functions hit", "Branches hit", "Corpus", "Exec/s"),
            [[t["name"], f"{analysis_counts(t)[0]}/{metric(analysis_counts(t)[1])}",
              f"{metric(t.get('functions_covered'))}/{metric(t.get('functions_total'))}",
              f"{metric(t.get('branches_covered'))}/{metric(t.get('branches_total'))}",
              metric(t.get("corpus")), metric(t.get("exec_s"))] for t in value["targets"]], (22, 10, 13, 13, 8, 10)))
        lines.extend("Exploration " + _clean(t["name"]) + ": " + _clean(exploration_text(t))
                     for t in value["targets"] if exploration_text(t))
        lines.extend("Expanded branches " + _clean(t["name"]) + ": "
                     + f"{metric(t.get('expanded_branches_covered'))}/{metric(t.get('expanded_branches_total'))} taken."
                     for t in value["targets"] if t.get("expanded_branches_total"))
        if any(t.get("reused") for t in value["targets"]):
            lines.append("Analysed includes completed work reused from the compatible saved runtime.")
    if value["findings"]:
        lines.append(_table(("Finding", "Decision", "Title"),
            [[item["id"], item.get("decision") or item["status"], item["title"]]
             for item in value["findings"][:10]], (28, 16, 42)))
        for item in value["findings"][:10]:
            if item.get("report"):
                lines.append("Report: " + _clean(item["report"]))
    if value["end_reason"]:
        lines.append("Result: " + _clean(value["end_reason"]))
    if value["owner_state"] == "gone":
        lines.append("The recorded process is no longer running. Finish its reports with: "
                     + cli_command("triage", value["run_dir"]))
    from fbv3.common.display import extra_usage_notice
    lines += [extra_usage_notice(item) for item in value.get("extra_usage") or []]
    if value.get("model_cost"):
        from fbv3.common.display import cost_line, cost_notice
        lines.append(cost_notice(value["model_cost"]) if value["model_cost"].get("reached") else "Model cost: " + cost_line(value["model_cost"]))
    if value.get("provider_refusal"):
        from fbv3.common.display import refusal_notice
        lines.append(refusal_notice(value["provider_refusal"]))
    lines.append("Live page: " + _clean(value["live_page"]))
    return "\n".join(lines)


def render_html(value: dict) -> str:
    from fbv3.report import ui
    from fbv3.report.coverage_chart import render as chart
    def text(item):
        return escape(str(item if item is not None else "—"), quote=True)
    c = value["counts"]
    cards = ''.join(f'<div class="card"><strong>{text(c.get(key, 0))}</strong><span>{label}</span></div>' for key, label in
        (("hypotheses", "Hypotheses"), ("pocs", "PoCs"), ("crashes", "Crash signals"), ("confirmed", "Confirmed"), ("reportable", "Ready reports")))
    active = ''.join('<li><div class="agent-heading"><strong>' + text(role_label(s["role"]) + ' · ' + session_backend(s))
        + '</strong><small>' + text(session_timing(s)) + '</small></div><div class="agent-work"><span>'
        + text(s.get("subject") or "Project") + '</span><span class="agent-action">' + text(session_activity(s)) + '</span></div></li>' for s in value["sessions"])
    targets = ''.join(f'<tr><td>{text(t["name"])}'
        + ('<br><small>' + text(exploration_text(t)) + '</small>' if exploration_text(t) else '')
        + f'</td><td>{text(analysis_counts(t)[0])} / {text(analysis_counts(t)[1])}'
        + (f'<br><small>{text(t["reused"])} reused</small>' if t.get("reused") else '') + '</td>'
        f'<td>{text(t.get("functions_covered"))} / {text(t.get("functions_total"))}</td><td>{text(t.get("branches_covered"))} / {text(t.get("branches_total"))}'
        + (f'<br><small>Expanded: {text(t.get("expanded_branches_covered"))} / {text(t.get("expanded_branches_total"))}</small>'
           if t.get("expanded_branches_total") else '')
        + f'</td><td>{text(t.get("corpus"))}</td><td>{text(t.get("exec_s"))}</td></tr>' for t in value["targets"])
    trends = ''.join(chart(target) for target in value["targets"])
    events = ''.join('<li><time>' + text(time.strftime('%H:%M:%S', time.localtime(e["at"]))) + '</time><span>' + text(e["text"]) + '</span></li>' for e in reversed(value["events"]))
    links = ''.join(f'<a href="{name}">{text({"summary.html":"Findings table", "report.html":"Detailed review", "report.md":"Markdown report", "result.json":"Result JSON"}[name])}</a>' for name in value["reports"])
    finding_rows = []
    for finding in value["findings"]:
        title = text(finding["title"])
        if finding.get("report_relative"):
            title = '<a href="' + text(quote(finding["report_relative"], safe="/")) + '">' + title + '</a>'
        upstream = ' · '.join('<a href="' + text(item["url"]) + '">' + text(item["title"]) + '</a>' for item in finding.get("upstream") or [])
        finding_rows.append('<tr><td>' + title + '<br><small>' + text(finding["id"]) + '</small></td><td>'
            + text(finding.get("decision") or finding["status"]) + '<br><small>'
            + text((finding.get("impact") or {}).get("label", "")) + '</small></td><td>' + (upstream or '—') + '</td></tr>')
    findings = ('<h2>Findings reviewed so far</h2><div class="table"><table><thead><tr><th>Finding</th><th>Decision</th><th>Upstream</th></tr></thead><tbody>'
                + ''.join(finding_rows) + '</tbody></table></div>' if finding_rows else '')
    remaining = f' · {duration(value["remaining_seconds"])} left' if value["remaining_seconds"] is not None else ''
    stopped = ('<section class="notice"><div><h2>Recorded process has stopped</h2><p>Recover this run to preserve and continue unfinished work.</p><code>'
               + text(cli_command("triage", value["run_dir"])) + '</code></div></section>' if value["owner_state"] == "gone" else '')
    delayed = ('<section id="status-delay" class="notice" role="status" hidden><div><h2>Status updates are delayed</h2>'
               '<p>The page has not received a recent saved update. Check the original terminal or inspect the current run:</p><code>'
               + text(cli_command("watch", value["run_dir"], "--live", "--once")) + '</code></div></section>' if value["active"] else '')
    refusal = value.get("provider_refusal") or {}
    if refusal:
        from fbv3.common.display import refusal_notice
        stopped += ('<section class="notice danger" role="alert"><div><h2>Security refusals</h2><p>' + text(refusal_notice(refusal))
                    + '</p></div></section>')
    from fbv3.common.display import extra_usage_notice
    stopped += "".join('<section class="notice danger" role="alert"><div><h2>Extra charges</h2><p>' + text(extra_usage_notice(item))
                       + '</p></div></section>' for item in value.get("extra_usage") or [])
    if value.get("model_cost"):
        from fbv3.common.display import cost_line, cost_notice
        cost = value["model_cost"]
        stopped += ('<section class="notice danger" role="alert"><div><h2>Cost limit reached</h2><p>' + text(cost_notice(cost)) + '</p></div></section>'
                    if cost.get("reached") else '<p>Model cost: ' + text(cost_line(cost)) + '</p>')
    order = list(dict.fromkeys(["prepare", *value["planned_stages"], "report"]))
    steps = []
    for number, stage in enumerate(order, 1):
        state = "active" if value["active"] and stage == value["phase"] else "done" if (
            stage in value["stages"] or stage == "prepare" and value["stages"] or stage == "report" and not value["active"] and value["status"] != "running") else "pending"
        if stage == value["phase"] and value["owner_state"] == "gone":
            state = "halted"
        steps.append(f'<li class="step {state}"><span class="step-number">{number:02}</span><span>{text(PHASES.get(stage, (stage,))[0])}</span></li>')
    stages = '<nav aria-label="Scan stages"><ol class="steps">' + ''.join(steps) + '</ol></nav>'
    controls = '<button id="refresh-toggle" type="button" aria-pressed="false">Pause updates</button>' if value["active"] else ''
    budget = float(value.get("time_limit_seconds") or 0)
    used_seconds = value.get("time_used_seconds")
    if used_seconds is None:
        used_seconds = value["elapsed_seconds"]
    used = min(100.0, max(0.0, float(used_seconds) * 100 / budget)) if budget > 0 else None
    budget_bar = (f'<div class="budget"><label for="time-used">Time used <strong>{used:.0f}%</strong></label>'
                  f'<progress id="time-used" max="100" value="{used:.1f}">{used:.0f}%</progress></div>' if used is not None else '')
    body = (ui.chrome("Live run") + '<header><p class="eyebrow">' + ('Work in progress' if value["active"] else 'Saved scan') + '</p><h1>' + text(value["name"]) + '</h1><p>Run <code>' + text(value["run_id"][:12]) + '</code> · ' + text(status_text(value)) + ' · ' + text(duration(value["elapsed_seconds"]) + remaining) + '</p></header><main>' + stopped
        + stages + delayed + '<section class="current"><div class="eyebrow">Current activity</div><h2>' + text(value["phase_title"]) + '</h2><p>' + text(working_text(value)) + '</p>' + budget_bar
        + '<div class="live-controls"><small id="freshness" role="status">Updated just now</small>' + controls + '</div></section>'
        + f'<div class="cards">{cards}</div><p class="links">{links}</p>'
        + ui.lg_panel(value.get("threat_model") or {})
        + ('<section><h2>Active agents</h2><ul class="agents">' + active + '</ul></section>' if active else '')
        + '<h2>Targets</h2><div class="table"><table><thead><tr><th>Target</th><th>Analysed</th><th>Functions covered</th><th>Function-body branches</th><th>Corpus</th><th>Executions/s</th></tr></thead><tbody>'
        + (targets or '<tr><td colspan="6">The first target is being prepared.</td></tr>') + '</tbody></table></div>'
        + ('<section><h2>Recent coverage</h2><p class="muted">Recorded samples from the target. A flat line means this metric has not increased in the displayed window.</p><div class="coverage-trends">' + trends + '</div></section>' if trends else '')
        + findings
        + ('<h2>Result</h2><p>' + text(value["end_reason"]) + '</p>' if value["end_reason"] else '')
        + '<h2>Recent activity</h2><ol class="timeline">' + (events or '<li>Waiting for the first recorded event.</li>') + '</ol>'
        + '<footer>This local page refreshes while work is running. It needs no web server or account. '
        'The last saved timestamp remains visible if the process stops.</footer></main>')
    css = '''*{box-sizing:border-box}body{margin:0}.current{background:#fff;border:1px solid var(--line);border-left:4px solid var(--accent);border-radius:9px;padding:22px 24px}.current h2{margin:6px 0}.current p{margin:8px 0;overflow-wrap:anywhere}.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr))}.card strong,.card span{display:block}.step.pending{color:#7b899c;background:#fff}.agents{list-style:none;padding:0;display:grid;gap:8px}.agents li{background:#fff;border:1px solid var(--line);border-radius:8px;padding:13px 16px;min-width:0}.agent-heading,.agent-work{display:flex;justify-content:space-between;align-items:baseline;gap:12px;flex-wrap:wrap}.agent-heading small{white-space:nowrap}.agent-work{margin-top:7px;overflow-wrap:anywhere}.agent-action{color:var(--muted);font-size:12px}table{width:100%;border-collapse:collapse;text-align:left;background:#fff}.timeline{list-style:none;padding:0}.timeline li{display:flex;gap:18px;padding:9px 0;border-bottom:1px solid var(--line)}.timeline time{color:var(--muted);font:12px ui-monospace,monospace;white-space:nowrap}.timeline span{overflow-wrap:anywhere}.stale{color:#a53635;font-weight:700}.live-controls{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-top:15px}.live-controls button{border:1px solid var(--line);border-radius:6px;background:#fff;padding:6px 10px;color:var(--accent);font-family:inherit;font-size:12px;font-weight:600;cursor:pointer}.budget{max-width:620px;margin:17px 0}.budget label{display:flex;justify-content:space-between;font-size:12px;color:var(--muted)}.budget progress{display:block;width:100%;height:7px;margin-top:7px;border:0;border-radius:4px;overflow:hidden;accent-color:var(--accent)}.budget progress::-webkit-progress-bar{background:#e8eef5}.budget progress::-webkit-progress-value{background:var(--accent)}@media(max-width:680px){.timeline li{gap:10px}.current{padding:17px}.steps{display:grid;grid-template-columns:repeat(2,minmax(0,1fr))}.step{min-width:0;padding:11px 12px}.step:nth-child(even){border-right:0}.cards{grid-template-columns:repeat(2,minmax(0,1fr))}.card:nth-child(even){border-right:0}.card:last-child:nth-child(odd){grid-column:1/-1;border-top:1px solid var(--line)}}'''
    css += '''.coverage-trends{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,300px),1fr));gap:16px}.coverage-trend{margin:0;padding:16px 18px;background:#fff;border:1px solid var(--line);border-radius:8px;min-width:0}.coverage-trend figcaption{display:flex;justify-content:space-between;align-items:baseline;gap:12px;overflow-wrap:anywhere}.coverage-trend figcaption span,.trend-labels{font-size:12px;color:var(--muted)}.coverage-trend svg{display:block;width:100%;height:auto;margin:12px 0 3px}.trend-axis{stroke:var(--line);fill:none}.trend-line{stroke:var(--accent);stroke-width:2.4;fill:none;stroke-linejoin:round;stroke-linecap:round;vector-effect:non-scaling-stroke}.trend-labels{display:flex;justify-content:space-between;gap:12px}.trend-labels strong{color:var(--ink)}'''
    css += '.notice[hidden]{display:none}'
    stamp = value["updated_at"] if math.isfinite(value["updated_at"]) else 0
    script = f'''const stamp={stamp},active={str(value['active']).lower()},key='fbv3.live.paused:'+location.pathname;
let paused=false;
try{{paused=sessionStorage.getItem(key)==='yes';}}catch(e){{}}
const button=document.getElementById('refresh-toggle'),delayed=document.getElementById('status-delay');
function age(){{
  const n=Math.max(0,Math.floor(Date.now()/1000-stamp)),e=document.getElementById('freshness'),stale=n>20&&active&&!paused;
  e.textContent=(paused?'Updates paused · ':'')+'Last saved '+n+'s ago';
  e.classList.toggle('stale',stale);
  if(delayed)delayed.hidden=!stale;
  if(button){{button.textContent=paused?'Resume updates':'Pause updates';button.setAttribute('aria-pressed',String(paused));}}
}}
if(button)button.addEventListener('click',()=>{{paused=!paused;try{{sessionStorage.setItem(key,paused?'yes':'no');}}catch(e){{}}age();if(!paused)location.reload();}});
age();setInterval(age,1000);if(active)setInterval(()=>{{if(!paused)location.reload();}},3000);'''
    return ('<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; script-src \'unsafe-inline\'; base-uri \'none\'; form-action \'none\'">'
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
            from fbv3.report.terminal_summary import _clean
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
