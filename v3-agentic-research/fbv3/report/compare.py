"""Compare saved hunts without running agents or declaring absent bugs fixed."""

from __future__ import annotations

import json
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path

from fbv3.common import constants
from fbv3.report import report
from fbv3.triage import triage
from fbv3.common.config import ConfigError
from fbv3.common.time_limit import argument, remaining_timeout


def _read(path: Path) -> dict:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(value, dict):
            raise ValueError("expected an object")
        return value
    except (OSError, ValueError) as exc:
        raise ConfigError(f"cannot read comparison evidence {path}: {exc}") from exc


def _load(path: Path, stack: ExitStack, *, deadline: float | None = None) -> tuple[dict, list[dict]]:
    remaining_timeout(1, deadline)
    original = path.resolve()
    root = original
    if root.is_file():
        from fbv3.report.bundles import verify_bundle
        from fbv3.triage.replay import _extract
        verify_bundle(root, deadline=deadline)
        temporary = stack.enter_context(tempfile.TemporaryDirectory(prefix="fbv3-compare-"))
        root = Path(temporary) / "report"
        _extract(original, root, deadline=deadline)
    summary = report.load(root)
    if not summary:
        raise ConfigError(f"no saved report found in {original}")
    environment = root / "results/environment/manifest.json"
    environment = _read(environment) if environment.is_file() else {}
    source_info = summary.get("source") or {}
    if not source_info and (root / "results/source.json").is_file():
        source_info = _read(root / "results/source.json")
    paths = sorted((root / "results/findings").glob("*/triage.json"))
    findings = ([_read(path) for path in paths] if paths and not report.pending_refresh(root)
                else (summary.get("triage") or {}).get("findings", []))
    if any(not isinstance(item, dict) or not item.get("id") for item in findings):
        raise ConfigError(f"invalid findings in {original}")
    ids = [item["id"] for item in findings]
    if len(ids) != len(set(ids)):
        raise ConfigError(f"repeated finding IDs in {original}")
    projects = {item.get("project") for item in findings if item.get("project")}
    if summary.get("project"):
        projects.add(summary["project"])
    if environment.get("project"):
        projects.add(environment["project"])
    if len(projects) > 1:
        raise ConfigError(f"inconsistent project identities in {original}")
    from fbv3.common.source import repository_identity
    info = {"name": summary.get("name") or summary.get("run_id") or root.name,
            "path": str(original), "run_id": summary.get("run_id", ""),
            "project": next(iter(projects), ""), "status": summary.get("status", ""),
            "source_commit": source_info.get("source_commit") or environment.get("source_commit", ""),
            "source_repository": source_info.get("source_repository") or environment.get("source_repository") or
                repository_identity(source_info.get("source_repository_url") or environment.get("source_repository_url") or ""),
            "source_dirty": source_info.get("source_dirty", environment.get("source_dirty")),
            "source_sha256": environment.get("source_sha256", ""),
            "elapsed_minutes": summary.get("elapsed_minutes", 0),
            "findings": len(findings), "reportable": sum(report.is_reportable(item) for item in findings),
            "coverage": {item["harness"]: {"indexed": (item.get("function_index") or {}).get("functions", 0),
                "covered": (item.get("coverage_final") or item.get("coverage_initial") or {}).get("functions_covered", 0),
                "analysed": item.get("functions_analysed", 0), "seeds": item.get("seeds", 0)}
                for item in summary.get("harness_runs", []) if item.get("harness")}}
    return info, findings


def _keys(item: dict) -> set[str]:
    signatures = {value for value in item.get("signatures", [])
                  if isinstance(value, str) and triage.fault_locations([value])}
    upstream = {"upstream:" + match["url"] + "#sha256=" + match["body_sha256"]
                for match in (item.get("existing_issue_gate") or {}).get("matched", [])
                if isinstance(match, dict) and isinstance(match.get("url"), str)
                and isinstance(match.get("body_sha256"), str) and match["body_sha256"]
                and match.get("evidence")}
    return ({"signature:" + value for value in signatures}
            | {"location:" + value for value in triage.fault_locations(signatures)}
            | {"recursion:" + value for value in item.get("recursion_cycle", []) if isinstance(value, str) and value}
            | upstream)


def _brief(item: dict) -> dict:
    gate = report.reportability(item)
    return {"id": item["id"], "status": item.get("status", ""), "reportable": gate["reportable"],
            "blocked_by": gate["blocked_by"], "upstream_status": item.get("upstream_status", ""),
            "title": (item.get("analysis") or {}).get("title", ""), "reason": item.get("reason", ""),
            "report": item.get("report", "")}


def compare(before_path: Path, after_path: Path, *, deadline: float | None = None) -> dict:
    with ExitStack() as stack:
        before, left = _load(before_path, stack, deadline=deadline)
        after, right = _load(after_path, stack, deadline=deadline)
        if before["project"] and after["project"] and before["project"] != after["project"]:
            raise ConfigError("comparison needs reports for the same project")
        if before["source_repository"] and after["source_repository"] and before["source_repository"] != after["source_repository"]:
            raise ConfigError("comparison needs reports for the same upstream repository")
        # A connected component represents observed overlap, including one old
        # recursion group splitting into several new sanitizer signatures.
        nodes = [(0, index) for index in range(len(left))] + [(1, index) for index in range(len(right))]
        parent = {node: node for node in nodes}
        def find(node):
            while parent[node] != node:
                parent[node] = parent[parent[node]]
                node = parent[node]
            return node
        def union(a, b):
            parent[find(b)] = find(a)
        matched_evidence = {}
        for side, findings in ((0, left), (1, right)):
            by_id = {item["id"]: (side, i) for i, item in enumerate(findings)}
            for i, item in enumerate(findings):
                remaining_timeout(1, deadline)
                target = by_id.get(item.get("duplicate_of")) if item.get("status") == "duplicate" else None
                if target is not None and target != (side, i):
                    union(target, (side, i))
                    matched_evidence[(target, (side, i))] = {"duplicate_of:" + item["duplicate_of"]}
        index = {}
        for i, item in enumerate(left):
            remaining_timeout(1, deadline)
            for key in _keys(item):
                index.setdefault(key, []).append((0, i))
        for j, item in enumerate(right):
            remaining_timeout(1, deadline)
            for key in _keys(item):
                for other in index.get(key, []):
                    union(other, (1, j))
                    matched_evidence.setdefault((other, (1, j)), set()).add(key)
        components = {}
        for node in nodes:
            components.setdefault(find(node), []).append(node)
        common, only_before, only_after = [], [], []
        for members in components.values():
            remaining_timeout(1, deadline)
            old = [left[i] for side, i in members if side == 0]
            new = [right[i] for side, i in members if side == 1]
            if old and new:
                evidence = sorted({key for (a, b), keys in matched_evidence.items()
                                   if a in members and b in members for key in keys})
                common.append({"before": [_brief(item) for item in old], "after": [_brief(item) for item in new],
                               "matched_by": evidence})
            elif old:
                only_before.extend(_brief(item) for item in old)
            else:
                only_after.extend(_brief(item) for item in new)
        coverage = {}
        for name in sorted(before["coverage"].keys() | after["coverage"].keys()):
            old, new = before["coverage"].get(name), after["coverage"].get(name)
            coverage[name] = {"before": old, "after": new,
                "delta": {key: new[key] - old[key] for key in old} if old and new else None}
        return {"before": before, "after": after, "seen_in_both": common,
                "only_before": only_before, "only_after": only_after, "coverage": coverage,
                "note": "An absent finding is not evidence that the defect is fixed. Use verify-fix with its reviewed reproducer."}


def command(args) -> int:
    result = compare(Path(args.before), Path(args.after), deadline=time.monotonic() + args.time_limit)
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        print(f"{result['before']['run_id']} -> {result['after']['run_id']}")
        if result["before"]["source_commit"] or result["after"]["source_commit"]:
            print(f"Source: {result['before']['source_commit'] or 'unknown'} -> {result['after']['source_commit'] or 'unknown'}")
        print(f"Seen in both: {len(result['seen_in_both'])} group(s); only before: {len(result['only_before'])}; only after: {len(result['only_after'])}")
        for group in result["seen_in_both"]:
            old = ", ".join(item["id"] + " (" + item["status"] + ")" for item in group["before"])
            new = ", ".join(item["id"] + " (" + item["status"] + ")" for item in group["after"])
            print("  = " + old + " -> " + new)
        for key, prefix in (("only_before", "-"), ("only_after", "+")):
            for item in result[key]:
                print(f"  {prefix} {item['id']} ({item['status']})")
        for name, value in result["coverage"].items():
            print(f"  coverage {name}: {value['before']} -> {value['after']}")
        print(result["note"])
    return 0


def add_command(sub) -> None:
    parser = sub.add_parser("compare", help="compare saved runs or report archives without rerunning a hunt")
    parser.add_argument("before")
    parser.add_argument("after")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--time-limit", type=argument, default=constants.COMMAND_SECONDS, metavar="TIME", help="most time for the comparison (default 20m)")
    parser.set_defaults(func=command)
