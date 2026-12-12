"""Budget-aware analysis ordering from measured methods and compiled call paths."""
from __future__ import annotations

from collections import defaultdict
from heapq import heappop, heappush


def processing_metrics(path, measured, processing_chain):
    """Read complexity only from the exact measured XML and indexed methods."""
    import xml.etree.ElementTree as ET
    from fbv3.jvm.evidence import digest
    wanted = {item["requirement"]["method"] for item in processing_chain if item.get("status") == "covered"}
    indexed = {row["name"]: row for row in measured.get("methods", []) if row["name"] in wanted}
    if not wanted or set(indexed) != wanted:
        return {}
    try:
        xml_sha = digest(path)
        if xml_sha != measured.get("xml_sha256"):
            return {}
        result = {}
        for cls in ET.parse(path).getroot().iter("class"):
            for method in cls.findall("method"):
                name = cls.get("name", "").replace("/", ".") + "." + method.get("name", "") + method.get("desc", "")
                if name not in wanted:
                    continue
                if name in result or int(method.get("line", "0")) != indexed[name]["line"]:
                    return {}
                counters = {c.get("type"): (int(c.get("covered", "0")), int(c.get("missed", "0")))
                            for c in method.findall("counter")}
                branches = counters.get("BRANCH", (0, 0))
                if min(branches) < 0:
                    return {}
                result[name] = {"xml_sha256": xml_sha, "branches_covered": branches[0],
                    "branches_missed": branches[1], "branches_total": sum(branches)}
        return result if set(result) == wanted else {}
    except (OSError, ValueError, TypeError, ET.ParseError):
        return {}


def selected_method(name, entries):
    return name in entries or name.partition("(")[0] in entries


def _paths(graph, roots):
    adjacent = defaultdict(list)
    for edge in graph.get("edges", []):
        kind = edge.get("source")
        if kind not in {"bytecode", "lambda_handle", "compiled_bridge_candidate",
                        "virtual_dispatch_candidate", "inherited_method_candidate"}:
            continue
        cost = (len(edge.get("via", [])) + 1 if kind == "compiled_bridge_candidate"
                else 2 if kind in {"virtual_dispatch_candidate", "inherited_method_candidate"} else 1)
        adjacent[edge["caller"]].append((edge["callee"], kind, cost))
    paths = {name: {"cost": 0, "hops": 0} for name in roots}
    queue = [(0, 0, name) for name in sorted(roots)]
    while queue:
        cost, hops, caller = heappop(queue)
        if (cost, hops) != (paths[caller]["cost"], paths[caller]["hops"]):
            continue
        for callee, kind, weight in sorted(adjacent.get(caller, [])):
            candidate = (cost + weight, hops + 1)
            old = paths.get(callee)
            if old is None or candidate < (old["cost"], old["hops"]):
                paths[callee] = {"cost": candidate[0], "hops": candidate[1],
                                 "predecessor": caller, "edge_kind": kind}
                heappush(queue, (*candidate, callee))
    return paths


def analysis_queue(methods, entries=(), graph=None, *, processing_chain=(), metrics=None):
    """Keep static path candidates distinct from actual runtime reachability."""
    selected = set(entries)
    owner = lambda name: name.partition("(")[0].rsplit(".", 1)[0]
    steps = {}
    for position, check in enumerate(processing_chain, 1):
        if check.get("status") == "covered":
            requirement = check["requirement"]
            steps.setdefault(requirement["method"], {"position": position, "observed_covered": True,
                "description": requirement["description"], "citations": requirement["citations"],
                "evidence": check["evidence"]})
    reached = {owner(row["name"]) for row in methods if row["covered"]}
    reached.update(owner(name) for name in steps)
    indexed = (graph or {}).get("methods", {})
    roots = {name for name in indexed if selected_method(name, selected) or name in steps}
    paths = _paths(graph, roots) if roots else {}
    metrics = metrics or {}
    use_metrics = bool(steps) and all(name in metrics for name in steps)
    result = []
    labels = ("selected_api", "reached_callee", "candidate_callee", "reached_method", "reached_class", "remaining_method")
    for row in methods:
        name = row["name"]
        path = paths.get(name)
        category = (0 if selected_method(name, selected) else 1 if path and row["covered"]
                    else 2 if path else 3 if row["covered"] else 4 if owner(name) in reached else 5)
        priority = {"category": labels[category], "measured_covered": row["covered"]}
        if name in steps:
            priority["processing_chain"] = steps[name]
            if use_metrics:
                priority["measured_branches"] = metrics[name]
        if not selected_method(name, selected) and name in steps:
            priority["category"] = "required_processing_step"
        category = 0 if category == 0 else 1 if name in steps else category + 1
        if path is not None:
            priority["compiled_path"] = path
        if roots or steps:
            access = indexed.get(name, {}).get("access", 0)
            scaffold = name.partition("(")[0].endswith(".<clinit>") or bool(access & (0x40 | 0x1000))
            complexity = ((-metrics[name]["branches_missed"], -metrics[name]["branches_total"])
                          if category == 1 and use_metrics else (0, 0))
            order = (category, *complexity, steps[name]["position"] if category == 1 else path["cost"] if path else 0,
                     scaffold, row["file"], row["line"], name)
        else:
            order = (not selected_method(name, selected), owner(name) not in reached,
                     not row["covered"], row["file"], row["line"], name)
        result.append((order, {"method": row, "priority": priority}))
    return [row for _, row in sorted(result, key=lambda item: item[0])]


def rank_methods(methods, entries=(), graph=None, *, processing_chain=()):
    return [row["method"] for row in analysis_queue(methods, entries, graph, processing_chain=processing_chain)]


def source_context(method, project, indexed=None, processing_chain=()):
    """Attach genuine source spans and nearby source-selected processing steps."""
    result = {"start_line": method["line"], "end_line": method["line"]}
    indexed = indexed or {}
    start, end = indexed.get("line"), indexed.get("end_line")
    if (indexed.get("file") == project + "/" + method["file"]
            and type(start) is int and type(end) is int and 0 < start <= end):
        result.update(start_line=start, end_line=end,
                      source_range_evidence="compiled_line_table")
    required = [check for check in processing_chain if check.get("status") == "covered"]
    for position, check in enumerate(required):
        if check["requirement"]["method"] == method["name"]:
            result["processing_context"] = {
                "ordering": "source_selected_requirements_not_an_execution_trace",
                "full_chain": "/ws/state/jvm-processing-chain.json",
                "steps": [{"position": offset + 1, **item["requirement"], "evidence": item["evidence"]}
                          for offset, item in enumerate(required)
                          if max(0, position - 1) <= offset <= position + 1]}
            break
    return result
