"""Offline, independently adjudicated comparisons of real model runs."""

from __future__ import annotations

import copy
import hashlib
import json
import re
import sqlite3
import time
from pathlib import Path

from fbv3 import report
from fbv3.budget import remaining_timeout
from fbv3.config import ConfigError

BACKENDS = ("claude", "codex", "local")
POSITIVE = ("reportable", "known_issue")


def relative_recall(candidate: int, reference: int) -> dict:
    ratio = candidate / reference if reference else None
    return {"candidate": candidate, "reference": reference, "relative_recall": ratio,
            "passed": ratio is not None and candidate * 10 >= reference * 9}


def read(path: Path) -> dict:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(value, dict):
            raise ValueError("expected an object")
        return value
    except (OSError, ValueError) as exc:
        raise ConfigError(f"cannot read quality evidence {path}: {exc}") from exc


def _settings(task: dict, kind: str) -> dict:
    """Keep the experiment constant while allowing the provider to change."""
    value = copy.deepcopy(task)
    for key in ("name", "output", "source_dir", "repository_url", "revision", "parent_run_dir"):
        value.pop(key, None)
    agents = value.get("agents") or {}
    value["agents"] = {key: agents.get(key) for key in ("max_sessions", "fallback", "alternate")}
    value["agents"]["roles"] = {name: {key: role.get(key) for key in ("timeout_s", "max_turns")}
                                for name, role in (agents.get("roles") or {}).items()}
    if kind == "triage":
        value = {key: value.get(key) for key in ("triage", "agents", "limits", "resource_profile")}
    return value


def _retained_source(root: Path, task: dict) -> Path:
    return root / ("source" if task.get("language") in ("java", "jvm") else "shared/src")


def _accepted_harness(run: dict) -> bool:
    """A JVM uses one retained runtime and independently measured JaCoCo data."""
    summary, task, root = run["summary"], run["task"], run["root"]
    jvm = task.get("language") in ("java", "jvm")
    required = {"address"} if jvm else {"address", "coverage"}
    if not any(item.get("status") == "accepted" and set(item.get("builds", [])) >= required
               for item in summary.get("harnesses", [])):
        return False
    if not jvm:
        return True
    from fbv3.jvm.recovery import accepted_campaign
    from fbv3.jvm.evidence import digest
    try:
        accepted = accepted_campaign(root)
        if not accepted:
            return False
        campaign, runtime, _ = accepted
        measured = read(root / "results/jvm.json")
        return (read(root / "results/jvm/review.json").get("approved") is True
                and {**measured["runtime"], "source_sha256": measured["source_sha256"]} == runtime
                and all(digest(campaign / ("coverage-" + label + ".xml")) == measured[label]["xml_sha256"]
                        for label in ("before", "after")))
    except (ConfigError, OSError, ValueError, KeyError, TypeError):
        return False


def _run(spec: dict, base: Path, kind: str) -> dict:
    if not isinstance(spec, dict) or not isinstance(spec.get("run"), str):
        raise ConfigError("each quality run needs a run-directory path")
    root = (base / spec["run"]).resolve()
    summary = read(root / "result.json")
    try:
        with sqlite3.connect((root / "fbv3.sqlite").as_uri() + "?mode=ro", uri=True) as db:
            db.row_factory = sqlite3.Row
            row = db.execute("SELECT task FROM runs WHERE id=?", (summary.get("run_id"),)).fetchone()
            if row is None:
                raise ValueError("run identity is missing from its database")
            task = json.loads(row["task"])
            sessions = [dict(item) for item in db.execute("SELECT * FROM sessions ORDER BY created_at")]
    except (sqlite3.Error, ValueError, TypeError) as exc:
        raise ConfigError(f"cannot read quality run {root}: {exc}") from exc
    operation = None
    tool = summary.get("tool") or {}
    if kind == "triage":
        oid = spec.get("operation_id", "")
        if not re.fullmatch(r"[0-9a-f]{32}", oid):
            raise ConfigError("triage quality runs need their recorded operation_id")
        saved = read(root / "results/operations" / (oid + ".json"))
        operation = saved.get("operation") or {}
        if (saved.get("format") != "fbv3-operation-provenance-v1" or operation.get("id") != oid
                or operation.get("kind") != "triage"):
            raise ConfigError(f"invalid operation provenance in {root}")
        task, tool = saved.get("task") or {}, saved.get("tool") or {}
        sessions = [item for item in sessions if operation.get("started_at", float("inf")) <=
                    item["created_at"] <= operation.get("ended_at", float("-inf"))]
    findings = {}
    for path in sorted((root / "results/findings").glob("*/triage.json")):
        item = read(path)
        fid = item.get("id")
        if fid != path.parent.name or fid in findings:
            raise ConfigError(f"invalid or repeated finding identity: {path}")
        findings[fid] = item
    return {"root": root, "summary": summary, "task": task, "tool": tool,
            "sessions": sessions, "operation": operation, "findings": findings}


def _finding(run: dict, fid: str | None, expected: dict, *, cache: dict, deadline=None) -> dict:
    if fid is None:
        return {"found": False, "correct": False, "reason": "not found"}
    if not isinstance(fid, str) or fid not in run["findings"]:
        raise ConfigError(f"unknown quality finding {fid!r} in {run['root']}")
    record = run["findings"][fid]
    readiness = report.reportability(record)
    outcome = expected["outcome"]
    impact = (record.get("security_impact") or {}).get("impact_types") or []
    checks = {"required_impacts": set(expected.get("required_impacts", [])) <= set(impact),
              "forbidden_impacts": not (set(expected.get("forbidden_impacts", [])) & set(impact))}
    if outcome == "rejected":
        checks["resolved_rejection"] = record.get("status") in (
            "harness_issue", "out_of_scope", "not_reproduced", "unstable", "harness_only")
        checks["not_reportable"] = not readiness["reportable"]
    else:
        checks.update({key: value for key, value in readiness["checks"].items() if key != "new_upstream_issue"})
        from fbv3.evidence import inspect_evidence
        checks["saved_evidence_integrity"] = inspect_evidence(run["root"] / "results/findings" / fid,
            digest_cache=cache, deadline=deadline)["ok"]
        checks["upstream_disposition"] = (readiness["reportable"] if outcome == "reportable" else
            record.get("upstream_status") == "known_issue" and readiness["blocked_by"] == ["new_upstream_issue"])
        if outcome == "known_issue":
            expected_url = expected.get("upstream_url")
            checks["upstream_link"] = bool(expected_url) and expected_url in {
                item["url"] for item in report.upstream_links(record)}
    return {"found": True, "correct": all(checks.values()), "finding": fid,
            "checks": checks, "failed": [key for key, passed in checks.items() if not passed]}


def evaluate(path: Path, *, deadline: float | None = None) -> dict:
    path = path.resolve()
    suite = read(path)
    if (suite.get("format") != "fbv3-quality-suite-v1" or
            not isinstance(suite.get("reviewed_by"), str) or not suite["reviewed_by"].strip()):
        raise ConfigError("quality manifest needs format fbv3-quality-suite-v1 and reviewed_by")
    cases = suite.get("cases")
    if not isinstance(cases, list) or not cases:
        raise ConfigError("quality manifest needs independently reviewed cases")
    blockers, rows, ids, defects, sources = [], [], set(), set(), set()
    counts = {kind: {backend: {"positive": 0, "negative": 0} for backend in BACKENDS}
              for kind in ("discovery", "triage")}
    totals = {kind: {"positive": 0, "negative": 0} for kind in counts}
    digest_cache = {}
    local_identities = set()
    for case in cases:
        remaining_timeout(1, deadline)
        if not isinstance(case, dict):
            raise ConfigError("each quality case must be an object")
        cid, kind = case.get("id"), case.get("kind")
        if not isinstance(cid, str) or not cid or cid in ids or not isinstance(kind, str) or kind not in counts:
            raise ConfigError("quality case IDs must be unique; kind must be discovery or triage")
        if (not isinstance(case.get("source_commit"), str) or not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", case["source_commit"])
                or not isinstance(case.get("source_content_sha256"), str)
                or not re.fullmatch(r"[0-9a-f]{64}", case["source_content_sha256"])):
            raise ConfigError(f"{cid}: use the full recorded source commit and content SHA-256")
        entries = case.get("public_entries") or []
        if not isinstance(entries, list) or any(not isinstance(item, str) or not item for item in entries):
            raise ConfigError(f"{cid}: public_entries must be a list of documented API names")
        ids.add(cid)
        specs = case.get("runs") or {}
        if not isinstance(specs, dict) or set(specs) != set(BACKENDS):
            raise ConfigError(f"{cid}: provide matched claude, codex, and local runs")
        runs = {backend: _run(specs[backend], path.parent, kind) for backend in BACKENDS}
        row = {"id": cid, "kind": kind, "checks": {}, "runs": {}, "expectations": []}
        def check(name, passed):
            row["checks"][name] = bool(passed)
            if not passed:
                blockers.append(f"{cid}: {name}")
        commits = [run["summary"].get("source") or {} for run in runs.values()]
        check("identical_unchanged_source", bool(case.get("source_commit")) and
              bool(case.get("source_content_sha256")) and all(source.get("source_dirty") is False and
                  source.get("source_commit") == case["source_commit"] and
                  source.get("source_content_sha256") == case["source_content_sha256"] for source in commits))
        fingerprints = [run["tool"].get("code_sha256") for run in runs.values()]
        check("identical_workflow", bool(fingerprints[0]) and len(set(fingerprints)) == 1)
        settings = [_settings(run["task"], kind) for run in runs.values()]
        check("identical_budget_and_settings", all(item == settings[0] for item in settings[1:]) and
              (runs["local"]["task"].get("limits") or {}).get("wall_time_seconds", 0) > 0)
        if kind == "discovery":
            sources.add(commits[0].get("source_repository", ""))
        mapped = {backend: set() for backend in BACKENDS}
        for backend, run in runs.items():
            summary, task = run["summary"], run["task"]
            check(backend + ":isolated_backend", bool(run["sessions"]) and
                  {item["backend"] for item in run["sessions"]} == {backend})
            check(backend + ":completed", (run["operation"] or summary).get("status") == "completed")
            check(backend + ":published_reports", not report.pending_refresh(run["root"]) and all(
                (run["root"] / name).is_file() for name in ("report.md", "report.html", "summary.html", "results.sarif")))
            from fbv3.provenance import source_fingerprint
            source = _retained_source(run["root"], task)
            source_key = ("source", str(source))
            if source_key not in digest_cache:
                digest_cache[source_key] = source_fingerprint(source, deadline=deadline) if source.is_dir() else ""
            check(backend + ":retained_source_integrity", digest_cache[source_key] == case.get("source_content_sha256"))
            if kind == "discovery":
                check(backend + ":fresh_discovery", not task.get("parent_run_id") and not task.get("prebuilt")
                      and not (task.get("directed") or {}).get("corpus_dirs")
                      and not (task.get("analysis") or {}).get("initial_analysis")
                      and not (task.get("integrate") or {}).get("initial_build")
                      and not any((task.get("jvm") or {}).get(key) for key in ("initial_build", "initial_runtime"))
                      and run["operation"] is None)
                check(backend + ":all_stages", set(summary.get("stages", [])) >=
                      {"analysis", "integrate", "harness", "directed", "triage"})
                entries = set(case.get("public_entries") or [])
                selected = ((summary.get("program_analysis") or {}).get("selection") or {}).get("targets", [])
                check(backend + ":public_entry", bool(entries) and bool(selected) and all(
                    item.get("function") in entries for item in selected))
                check(backend + ":accepted_harness", _accepted_harness(run))
                check(backend + ":measured_analysis", any(item.get("functions_analysed", 0) > 0 and
                    (item.get("coverage_final") or {}).get("functions_covered", 0) > 0
                    for item in summary.get("logic_groups", [])))
            if backend == "local":
                identities = set()
                metadata_complete = True
                for session in run["sessions"]:
                    directory = Path(session["session_dir"])
                    old_root = Path(summary.get("run_dir") or str(run["root"]))
                    if directory.is_relative_to(old_root):
                        directory = run["root"] / directory.relative_to(old_root)
                    try:
                        metadata = read(directory / "model.json")
                    except ConfigError:
                        metadata_complete = False
                        continue
                    metadata_complete &= isinstance(metadata.get("model"), str) and bool(metadata.get("model"))
                    identities.add(json.dumps({"model": metadata.get("model"), "server": metadata.get("server"),
                        "family": metadata.get("family"), "reasoning_format": metadata.get("reasoning_format"),
                        "request_options": metadata.get("request_options"),
                        "settings": (task.get("agents") or {}).get("local")}, sort_keys=True))
                check("local:consistent_model", metadata_complete and len(identities) == 1)
                local_identities.update(identities)
            row["runs"][backend] = {"path": str(run["root"]), "run_id": summary.get("run_id"),
                "code_sha256": run["tool"].get("code_sha256"), "elapsed_minutes": summary.get("elapsed_minutes"),
                "functions_analysed": sum(item.get("functions_analysed", 0) for item in summary.get("logic_groups", []))}
        expectations = case.get("expectations")
        if not isinstance(expectations, list):
            raise ConfigError(f"{cid}: expectations must be a reviewed list")
        for expected in expectations:
            if not isinstance(expected, dict):
                raise ConfigError(f"{cid}: each expectation must be an object")
            eid, outcome = expected.get("id"), expected.get("outcome")
            defect_key = (kind, case.get("source_commit"), eid)
            if not isinstance(eid, str) or not eid or defect_key in defects or outcome not in (*POSITIVE, "rejected"):
                raise ConfigError(f"{cid}: invalid or repeated adjudicated defect")
            defects.add(defect_key)
            from fbv3.security_impact import IMPACTS
            for key in ("required_impacts", "forbidden_impacts"):
                impacts = expected.get(key, [])
                if not isinstance(impacts, list) or any(not isinstance(item, str) or item not in IMPACTS for item in impacts):
                    raise ConfigError(f"{cid}/{eid}: {key} must list supported security consequences")
            if outcome == "known_issue" and (not isinstance(expected.get("upstream_url"), str) or
                                              not expected["upstream_url"].startswith("https://")):
                raise ConfigError(f"{cid}/{eid}: known issues need their reviewed upstream HTTPS link")
            field = "positive" if outcome in POSITIVE else "negative"
            totals[kind][field] += 1
            findings = expected.get("findings") or {}
            if not isinstance(findings, dict) or set(findings) != set(BACKENDS):
                raise ConfigError(f"{cid}/{eid}: map every backend to a finding ID or null")
            result = {"id": eid, "outcome": outcome, "runs": {}}
            for backend, run in runs.items():
                fid = findings[backend]
                if fid is not None:
                    if fid in mapped[backend]:
                        raise ConfigError(f"{cid}: one finding cannot count as multiple defects")
                    mapped[backend].add(fid)
                checked = _finding(run, fid, expected, cache=digest_cache, deadline=deadline)
                result["runs"][backend] = checked
                counts[kind][backend][field] += int(checked["correct"])
                if checked["found"] and not checked["correct"]:
                    blockers.append(f"{cid}/{eid}/{backend}: incorrect adjudication or evidence")
            row["expectations"].append(result)
        for backend, run in runs.items():
            unreviewed = [fid for fid, finding in run["findings"].items() if fid not in mapped[backend]
                          and (finding.get("status") == "confirmed" or report.is_reportable(finding))]
            check(backend + ":all_positive_claims_adjudicated", not unreviewed)
            row["runs"][backend]["unreviewed_positive_claims"] = unreviewed
        rows.append(row)
    if len(local_identities) != 1:
        blockers.append("suite: local model or inference settings changed")
    # This is a minimum release-evidence floor, not a statistical guarantee.
    # Triage of a supplied crash can never satisfy discovery recall.
    if totals["discovery"]["positive"] < 10 or len(sources - {""}) < 3:
        blockers.append("suite: need at least 10 discovery defects across 3 upstream projects")
    if not totals["triage"]["positive"] or not all(item["negative"] for item in totals.values()):
        blockers.append("suite: positive triage and negative cases are required")
    comparisons = {}
    for kind in counts:
        comparisons[kind] = {}
        for backend in ("claude", "codex"):
            reference = counts[kind][backend]["positive"]
            candidate = counts[kind]["local"]["positive"]
            comparisons[kind][backend] = relative_recall(candidate, reference)
            if not comparisons[kind][backend]["passed"]:
                blockers.append(f"suite: {kind} recall against {backend} is below 90% or unmeasured")
        if counts[kind]["local"]["negative"] != totals[kind]["negative"]:
            blockers.append(f"suite: {kind} negative cases are not all correctly resolved")
    return {"format": "fbv3-quality-result-v1", "manifest": str(path),
        "manifest_sha256": hashlib.sha256(path.read_bytes()).hexdigest(), "reviewed_by": suite["reviewed_by"],
        "qualified_on_manifest": not blockers, "threshold": 0.9, "totals": totals, "counts": counts,
        "comparisons": comparisons, "blocked_by": list(dict.fromkeys(blockers)), "cases": rows,
        "note": "Results apply only to these adjudicated cases and this recorded model configuration. "
                "Missing findings are misses; supplied-crash triage is not discovery; unreviewed findings are not false positives."}


def command(args) -> int:
    from fbv3.cli import _budget_seconds
    result = evaluate(Path(args.manifest), deadline=time.monotonic() + _budget_seconds(args.budget))
    if args.output:
        from fbv3.files import atomic_text
        atomic_text(Path(args.output), json.dumps(result, indent=2) + "\n")
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print("Quality comparison: " + ("qualified on this manifest" if result["qualified_on_manifest"] else "not qualified"))
        print(f"{'Stage':<12} {'Reference':<10} {'Local':>7} {'Reference':>10} {'Relative':>10}")
        for kind, values in result["comparisons"].items():
            for backend, item in values.items():
                ratio = f"{item['relative_recall']:.0%}" if item["relative_recall"] is not None else "unmeasured"
                print(f"{kind:<12} {backend:<10} {item['candidate']:>7} {item['reference']:>10} {ratio:>10}")
        for reason in result["blocked_by"]:
            print("  - " + reason)
        print(result["note"])
    return 0 if result["qualified_on_manifest"] else 1


def add_command(sub) -> None:
    parser = sub.add_parser("quality", help="compare real, independently adjudicated local/Claude/Codex runs")
    parser.add_argument("manifest", help="reviewed fbv3-quality-suite-v1 JSON file")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("-o", "--output", help="save the complete comparison as JSON")
    parser.add_argument("--budget", type=float, default=20, metavar="MINUTES")
    parser.set_defaults(func=command)
