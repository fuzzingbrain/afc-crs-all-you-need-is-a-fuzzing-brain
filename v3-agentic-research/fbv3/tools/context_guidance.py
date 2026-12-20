"""Validated MCP operations for the shared runtime-guidance evidence store."""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
import time
from collections import deque
from pathlib import Path

from fbv3.directed.context import ContextStore, MAX_INPUT, digest, file_digest, observed_path, read_input
from fbv3.fuzz import seed_coverage
from fbv3.citations import source_citation
from fbv3.tools.container.mutator_runner import validate_code


def store_for(server):
    identity = server.CTX.get("context_identity", "")
    if not identity:
        raise ValueError("runtime context guidance is not enabled for this target")
    store = ContextStore(server._ws_root(), identity)
    if not store.path.is_file():
        raise ValueError("runtime context evidence is not initialized")
    return store


def location(server, value: str) -> dict:
    try:
        citation, _ = source_citation(server._ws_root() / "src", value)
    except ValueError as exc:
        raise ValueError(f"{exc}; context targets and path steps must use source file:line, "
                         "for example src/parser.c:42. Resolve function names with query_call_graph.") from exc
    filename, lines = citation.rsplit(":", 1)
    return {"file": seed_coverage.source_name(filename), "line": int(lines.split("-")[0])}


def source_citations(server, citations: list[str]) -> list[str]:
    """Allow a checked harness contract alongside actual target source."""
    checked = []
    for value in citations:
        if value.startswith("/ws/harness/"):
            cited = "/ws/harness/" + source_citation(server._ws_root() / "harness",
                                               value.removeprefix("/ws/harness/"))[0]
        else:
            cited = source_citation(server._ws_root() / "src", value)[0]
        if cited not in checked:
            checked.append(cited)
    if not any(not item.startswith("/ws/harness/") for item in checked):
        raise ValueError("cite at least one target source location behind the condition or attempted path")
    return checked


def origin(server) -> dict:
    identity = {"backend": server.CTX.get("backend", ""), "requested_model": server.CTX.get("model", "")}
    try:
        identity.update(json.loads((server._sdir() / "model.json").read_text()))
    except (OSError, ValueError, AttributeError):
        pass
    return {"run_id": server.CTX.get("run_id", ""), "session_id": server.CTX.get("session_id", ""), "model_identity": identity}


def ensure_seed(server, store, data: bytes):
    from fbv3.budget import remaining_timeout
    from fbv3.fuzz.runtime_identity import verify
    sha = store.stage_input(data)
    prior = store.seed(sha)
    if prior:
        return prior
    class SessionWorkspace:
        root = server._ws_root()
        def exec(self, argv, timeout=30):
            result = server._dexec(argv, timeout=timeout)
            return subprocess.CompletedProcess(argv, result["exit_code"], result["stdout"].encode(), result["stderr"].encode())
    binary = server.CTX["coverage_bin"]
    manifest = store.manifest()
    target = server._to_host(binary)
    deadline = time.monotonic() + server._tool_timeout(40)
    arguments = {"binary_sha256":manifest["coverage_sha256"],
        "runtime_sha256":manifest.get("coverage_runtime_sha256", ""),
        "deadline":deadline, "label":"coverage"}
    runtime = verify(target.parent,target.name,**arguments)
    workspace = SessionWorkspace()
    if image := server.CTX.get("context_coverage_image"):
        from fbv3.fuzz.isolated_coverage import IsolatedCoverage
        workspace = IsolatedCoverage(workspace.root, image, server.CTX.get("run_id", ""),
            int(server.CTX.get("probe_memory_mb", 1024)), float(server.CTX.get("probe_cpus", 1)),
            int(server.CTX.get("probe_pids", 512)), server.CTX.get("session_id", ""))
    measured, error = seed_coverage.measure(workspace, binary=binary,
        input_path=server._to_container(store.input_path(sha)), expected_input_sha256=sha,
        timeout_s=remaining_timeout(40,deadline))
    if error:
        raise ValueError(error)
    verify(target.parent,target.name,**arguments)
    measured["evidence"]["runtime"] = runtime
    store.add_seed(data, measured)
    return store.seed(sha)


def coverage_summary(evidence, selected=None):
    """Keep model-facing evidence small without inventing covered lines."""
    counts, target_features = {}, []
    for encoded in evidence["features"]:
        feature = json.loads(encoded)
        counts[feature[0]] = counts.get(feature[0], 0) + 1
        if (selected and len(feature) >= 6 and feature[0] in ("region", "branch")
                and feature[1] == selected["file"] and feature[2] <= selected["line"] <= feature[4]):
            target_features.append(feature)
    lines, remaining, complete = {}, 64, True
    source = evidence.get("lines", {})
    for name in sorted(source):
        if selected and name != selected["file"]:
            continue
        merged = seed_coverage.merge_line_spans(source[name])
        if len(merged) > remaining:
            complete = False
        if remaining and merged:
            lines[name] = merged[:remaining]
            remaining -= len(lines[name])
    return {**{k: evidence[k] for k in ("measured_at", "duration_s", "export_sha256", "runtime") if k in evidence},
            "summary_version":evidence.get("summary_version", 1),
            "feature_counts": counts, "lines": lines, "lines_complete": complete,
            "line_scope": selected["file"] if selected else "project",
            **({"target_line_reached": seed_coverage.location_hit(evidence, selected),
                "target_features": target_features[:16], "target_features_complete": len(target_features) <= 16}
               if selected else {})}


def path_progress(evidence, target, path):
    observed = observed_path(evidence, path)
    prefix = observed["call_path"][:observed["covered_prefix"]]
    return {**observed, "target_line_reached":seed_coverage.location_hit(evidence, target),
            "distinct_covered_prefix":len({(item["file"],item["line"]) for item in prefix}),
            "distinct_covered_locations":len({(item["file"],item["line"])
                for item in observed["call_path"] if item["line_reached"]}),
            "condition_status":"unproven"}


def read_seed_cov(server, target="", input_path="", max_seeds=5, include_features=False, call_path=None):
    store = store_for(server)
    limit = max(1, min(20, int(max_seeds)))
    selected = location(server, target) if target else None
    if selected:
        from fbv3.fuzz.coverage_source import SourceExpressions
        expressions = SourceExpressions(server._ws_root() / "src")
    if (call_path is not None and (not isinstance(call_path, list) or len(call_path) > 32)
            or call_path and selected is None):
        raise ValueError("path-based seed selection needs a target and at most 32 source file:line steps")
    path = [location(server, item) for item in call_path or []]
    selection, progress = {}, {}
    if input_path:
        values = [ensure_seed(server, store, server._read_generated(server._to_host(input_path)))]
    elif path:
        values = store.seeds(limit=4000, lines_only=True)
    else:
        values = store.seeds(selected, limit)
    if path:
        progress = {item["hash"]:path_progress(item["evidence"], selected, path) for item in values}
        selection = {"mode":"path_progress", "scope":"explicit_input" if input_path else "most_recent_4000",
                     "candidates":len(values)}
        values.sort(key=lambda item:(progress[item["hash"]]["target_line_reached"],
            progress[item["hash"]]["distinct_covered_prefix"], progress[item["hash"]]["distinct_covered_locations"],
            item["measured"], item["hash"]), reverse=True)
        values = values[:limit]
        if not input_path:
            # Full feature arrays are useful only for the handful of selected
            # inputs returned to the model, not the entire ranking window.
            values = [store.seed(item["hash"]) for item in values]
    return {"ok": True, "identity": store.identity, "seeds": [
        {"sha256": item["hash"], "size": item["size"], "input_path": server._to_container(store.input_path(item["hash"])),
         "coverage_export": server._to_container(store.root / "exports" / (item["hash"] + ".json.gz")),
         **({"target_branches":expressions.annotate(store.branch_evidence(item["hash"], selected), selected["file"])}
            if selected else {}),
         **({"path_evidence":progress[item["hash"]]} if path else {}),
         "evidence": item["evidence"] if include_features else coverage_summary(item["evidence"], selected)} for item in values],
        **({"selection":selection} if path else {}),
        "note": "Only independently measured inputs appear here. Line coverage does not establish a vulnerability condition."}


def submit_context(server, target, condition, description, seed_sha256, call_path, citations, kind,
                   parent_context_id="", branch_goal=None):
    store = store_for(server)
    if kind not in ("sink", "path", "key_condition") or not condition.strip() or not description.strip():
        raise ValueError("give a context kind, concrete condition and description")
    if len(condition) > 4096 or len(description) > 4096 or len(call_path) > 32 or len(citations) > 16:
        raise ValueError("context exceeds the bounded description/path/citation limits")
    if parent_context_id:
        store.context(parent_context_id)
    seed = store.seed(seed_sha256)
    if seed is None:
        raise ValueError('read_seed_cov must first measure the evidence input; call it with '
                         'input_path="/ws/..." and use its returned sha256')
    cited = source_citations(server, citations)
    body = {"location": location(server, target), "condition": condition.strip(), "description": description.strip(),
        "seed_sha256": seed_sha256, "call_path": [location(server, item) for item in call_path],
        "citations": cited, "kind": kind, "vh_id": server.CTX.get("vh_id", ""),
        "origin": origin(server), "condition_status": "unproven", "parent_context_id": parent_context_id}
    observed = None
    if branch_goal is not None:
        observed = store.branch_observation(seed_sha256, body["location"], branch_goal)
        body["branch_goal"] = observed["goal"]
    key = store.add_context(body)
    return {"ok": True, "context_id": key, "target_line_reached": seed_coverage.location_hit(seed["evidence"], body["location"]),
            "condition_status": "unproven", **({"target_branch":observed} if observed is not None else {})}


def preflight_mutator(server, store, context_id, code):
    """Check the script on its real evidence seed inside the workspace."""
    from fbv3.files import atomic_create_text
    context = store.context(context_id)
    sha = context.get("seed_sha256", "")
    if not sha or store.seed(sha) is None:
        raise ValueError("mutator context needs a measured evidence input")
    source = store.verified_input(sha)
    script = store.root / "preflight" / (digest(code.encode()) + ".py")
    script.parent.mkdir(exist_ok=True)
    if script.parent.is_symlink() or not script.parent.resolve().is_relative_to(store.root):
        raise ValueError("mutator preflight directory leaves its context evidence")
    try:
        atomic_create_text(script, code)
    except FileExistsError:
        pass
    if script.is_symlink() or not script.is_file() or script.read_bytes() != code.encode():
        raise ValueError("saved preflight script differs from the submitted code")
    temporary = Path(tempfile.mkdtemp(prefix="mutator-check-", dir=server._ws_root() / "coverage"))
    output = temporary / "output.bin"
    try:
        result = server._dexec(["python3", "-S", "-P", "/opt/fbv3/mutator_runner.py",
            server._to_container(script), server._to_container(source), server._to_container(output)],
            timeout=12, workdir="/ws", env={"PYTHONHASHSEED":"0", "PYTHONPATH":"", "PYTHONHOME":""})
        try:
            report = json.loads(result["stdout"].strip().splitlines()[-1])
            if not isinstance(report, dict):
                raise ValueError("runner result must be an object")
        except (ValueError, IndexError):
            raise RuntimeError("mutator preflight did not return a valid runner result "
                f"(exit {result.get('exit_code')}): " + str(result.get("stderr", ""))[-500:]) from None
        if result["exit_code"] or report.get("ok") is not True:
            raise ValueError("mutator failed on its measured evidence input: " + str(report.get("error", "runner failed")))
        data = read_input(output)
        if type(report.get("size")) is not int or report["size"] != len(data):
            raise ValueError("mutator preflight produced an invalid output file")
        if file_digest(source) != sha or script.read_bytes() != code.encode():
            raise ValueError("mutator preflight input or code changed during execution")
        child = digest(data)
        return {"input_sha256":sha,"output_sha256":child,"size":len(data),
                "unchanged":child == sha,"runner":report}
    finally:
        shutil.rmtree(temporary, ignore_errors=True)


def submit_mutator(server, context_id, code, dataflow_trace, replaces_mutator_id=""):
    store = store_for(server)
    validate_code(code)
    if replaces_mutator_id:
        original = store.mutator(replaces_mutator_id)
        if original["context_id"] != context_id or original["body"].get("code") == code:
            raise ValueError("replacement must change the original mutator's code for the same context")
    if not dataflow_trace or len(dataflow_trace) > 32:
        raise ValueError("trace the controlled bytes from the harness to the condition")
    trace = []
    for step in dataflow_trace:
        if not isinstance(step, dict) or any(not isinstance(step.get(k), str) or not step[k].strip() or len(step[k]) > 4096
                                            for k in ("function", "variable", "source", "citation")):
            raise ValueError("each trace step needs function, variable, source and citation")
        value = step["citation"]
        if value.startswith("/ws/harness/"):
            citation = "/ws/harness/" + source_citation(server._ws_root() / "harness", value.removeprefix("/ws/harness/"))[0]
        else:
            citation = source_citation(server._ws_root() / "src", value)[0]
        trace.append({key:step[key] for key in ("function", "variable", "source")} | {"citation":citation})
    preflight = preflight_mutator(server,store,context_id,code)
    key = store.add_mutator(context_id, {"code": code, "dataflow_trace": trace, "origin": origin(server),
        **({"replaces_mutator_id":replaces_mutator_id} if replaces_mutator_id else {})})
    return {"ok": True, "mutator_id": key, "status": "pending", "preflight":preflight,
            "note": "The script ran on its measured evidence input. The runtime worker will independently replay and measure its mutations."}


def report_attempt(server, target, seed_sha256, observation, call_path, citations, context_id="", reach_witnesses=None,
                   execution_witnesses=None):
    store = store_for(server)
    if not observation.strip() or len(observation) > 4096 or len(call_path) > 32 or len(citations) > 16:
        raise ValueError("give a bounded explanation of the attempted path and its remaining blocker")
    cited = source_citations(server, citations)
    witnesses = [] if reach_witnesses is None else reach_witnesses
    if not isinstance(witnesses, list) or len(witnesses) > 8 or any(not isinstance(key,str) for key in witnesses):
        raise ValueError("give at most eight debugger witness identities")
    witnesses = list(dict.fromkeys(witnesses))
    for key in witnesses:
        store.retain_reach_witness(key, seed_sha256)
    executions = [] if execution_witnesses is None else execution_witnesses
    if not isinstance(executions, list) or len(executions) > 8 or any(not isinstance(key,str) for key in executions):
        raise ValueError("give at most eight execution witness identities")
    executions = list(dict.fromkeys(executions))
    for key in executions:
        store.retain_execution_witness(key, seed_sha256)
    key = store.add_exploration_attempt({"target": location(server, target), "seed_sha256": seed_sha256,
        "observation": observation.strip(), "call_path": [location(server, item) for item in call_path],
        "citations": cited, "context_id": context_id, "vh_id": server.CTX.get("vh_id", ""),
        "origin": origin(server), **({"reach_witnesses":witnesses} if witnesses else {}),
        **({"execution_witnesses":executions} if executions else {})})
    attempt = store.exploration_attempt(key)
    return {"ok": True, "attempt_id": key, **{field: attempt[field] for field in
        ("target_line_reached", "call_path", "covered_prefix", "condition_status", "path_order")}}


def _seed_reference(server, store, sha):
    if not sha:
        return {}
    seed = store.seed(sha)
    if seed is None:
        raise ValueError("saved context references an unmeasured input")
    return {"sha256":sha, "size":seed["size"], "input_path":server._to_container(store.input_path(sha)),
            "coverage_export":server._to_container(store.root / "exports" / (sha + ".json.gz"))}


def _reach_witnesses(server, store, attempt):
    result = []
    for key in attempt.get("reach_witnesses", []):
        value = store.reach_witness(key, attempt["seed_sha256"])
        result.append({"sha256":key, **{name:value.get(name) for name in
            ("target", "reachability", "identity_unchanged", "input_sha256", "binary_sha256", "runtime_sha256")},
            "record":server._to_container(store.root / "reach-witnesses/records" / (key + ".json")),
            "gdb_log":server._to_container(store.root / "reach-witnesses/logs" / (value["gdb_log_sha256"] + ".log"))})
    return result


def _execution_witnesses(server, store, attempt):
    result = []
    for key in attempt.get("execution_witnesses", []):
        value = store.execution_witness(key, attempt["seed_sha256"])
        result.append({"sha256":key, **{name:value.get(name) for name in
            ("execution_complete", "incomplete_reason", "identity_unchanged", "exit_code", "crashed",
             "input_sha256", "binary_sha256", "runtime_sha256")},
            "record":server._to_container(store.root / "execution-witnesses/records" / (key + ".json")),
            "output_log":server._to_container(store.root / "execution-witnesses/logs" / (value["output_log_sha256"] + ".log"))})
    return result


def _mutator_summary(row):
    return {**{key:row[key] for key in ("id", "context_id", "status", "trials", "gains", "failures")},
            **({"replaces_mutator_id":row["body"]["replaces_mutator_id"]}
               if row.get("body", {}).get("replaces_mutator_id") else {})}


def guidance_status(server, attempt_id="", context_id="", mutator_id=""):
    store = store_for(server)
    if sum(bool(value) for value in (attempt_id, context_id, mutator_id)) > 1:
        raise ValueError("select one attempt_id, context_id or mutator_id")
    if attempt_id:
        attempt = store.exploration_attempt(attempt_id)
        return {"ok": True, "identity": store.identity, "exploration_attempt":attempt,
                "seed":_seed_reference(server,store,attempt["seed_sha256"]),
                "reach_witnesses":_reach_witnesses(server,store,attempt),
                "execution_witnesses":_execution_witnesses(server,store,attempt)}
    if context_id:
        context = store.context(context_id)
        prerequisites = [row for row in store.contexts() if row.get("parent_context_id") == context_id]
        mutators = [_mutator_summary(row) for row in store.mutators(
            include_paused=True, context_id=context_id, limit=21)]
        return {"ok":True, "identity":store.identity, "context":{"id":context_id, **context},
                "seed":_seed_reference(server,store,context.get("seed_sha256", "")),
                "prerequisites":[{"id":row["id"], "location":row.get("location"),
                    "condition":row.get("condition", "")[:400], "seed_sha256":row.get("seed_sha256", "")}
                    for row in prerequisites[:10]], "prerequisites_complete":len(prerequisites)<=10,
                "mutators":mutators[:20], "mutators_complete":len(mutators)<=20}
    if mutator_id:
        row = store.mutator(mutator_id)
        body, code = row["body"], row["body"]["code"]
        trace = body.get("dataflow_trace", [])
        compact_trace = [{key:str(step.get(key, ""))[:500] for key in ("function", "variable", "source", "citation")}
                         for step in trace[:8]]
        return {"ok":True, "identity":store.identity, "mutator":{**_mutator_summary(row),
                "code":code[:6000], "code_complete":len(code)<=6000, "code_sha256":digest(code.encode()),
                "code_path":server._to_container(store.mutator_script(mutator_id)),
                "definition_path":server._to_container(store.mutator_definition(mutator_id)),
                "dataflow_trace":compact_trace, "dataflow_trace_complete":compact_trace == trace,
                "origin":body.get("origin", {})}}
    contexts = store.contexts()
    mutators = [_mutator_summary(row) for row in store.mutators(include_paused=True, limit=21)]
    exploration = [{"id": row["id"], "target": row["target"], "seed_sha256": row["seed_sha256"],
        "context_id": row.get("context_id", ""), "target_line_reached": row["target_line_reached"],
        "covered_prefix": row["covered_prefix"], "path_locations": len(row["call_path"]),
        "condition_status": row["condition_status"], "path_order": row["path_order"],
        "observation": row["observation"][:800]} for row in store.recent_exploration_attempts()]
    return {"ok": True, **store.summary(), "recent_attempts": store.recent_attempts(),
        "recent_contexts":[{"id":row["id"], "location":row.get("location"), "kind":row.get("kind", ""),
            "condition":row.get("condition", "")[:400], "seed_sha256":row.get("seed_sha256", ""),
            "parent_context_id":row.get("parent_context_id", ""),
            **({"branch_goal":row["branch_goal"]} if "branch_goal" in row else {})} for row in contexts[-20:]],
        "mutators":mutators[:20], "mutators_complete":len(mutators)<=20,
        "repair_candidates":store.repair_candidates(),
        "recent_exploration_attempts": exploration,
        "exploration_frontier":store.exploration_frontier()}


def query_call_graph(server, function, source_file="", depth=2, direction="callees"):
    from fbv3.fuzz.coverage import load_index
    from fbv3.fuzz.source_calls import SourceCalls, identity
    if direction not in ("callees", "callers", "both"):
        raise ValueError("direction must be callees, callers, or both")
    rows = load_index(Path(server.CTX["function_index"]))
    def read_source(filename, limit):
        with server._to_host(filename).open("rb") as stream:
            return stream.read(limit)
    graph = SourceCalls(rows, read_source)
    roots = [graph.rows[key] for key in graph.aliases.get(function, []) if not source_file or
             seed_coverage.source_name(key[1]) == seed_coverage.source_name(source_file)]
    if len(roots) != 1:
        return {"ok": False, "error": "select one indexed function using its full name and source_file",
                "candidates": [{"name": r.name, "file": r.file, "line": r.start_line,
                                "end_line":r.end_line} for r in roots[:20]]}
    maximum = max(0, min(4, int(depth)))
    if maximum and direction in ("callers", "both"):
        graph.scan_all()
    pending, seen, nodes, edges, edge_ids = deque([(identity(roots[0]), 0)]), set(), [], [], set()
    truncated = False
    while pending and len(nodes) < 64:
        key, level = pending.popleft()
        if key in seen:
            continue
        seen.add(key)
        row = graph.rows[key]
        nodes.append({"name": row.name, "file": row.file, "line": row.start_line, "end_line":row.end_line,
                      "executed": row.execution_count > 0})
        if level >= maximum:
            continue
        for edge, neighbor in graph.neighbors(key, direction):
            if edge in edge_ids:
                continue
            if len(edges) >= 128:
                truncated = True
                break
            edge_ids.add(edge)
            caller, callee, line = edge
            edges.append({"caller": list(caller), "callee": list(callee), "callsite": f"{caller[1]}:{line}"})
            pending.append((neighbor, level + 1))
        if len(edges) >= 128:
            break
    return {"ok": True, "source": "source_call_candidates", "direction": direction,
            "nodes": nodes, "edges": edges, "scanned_functions": len(graph.scanned),
            "indexed_functions": len(graph.rows), "source_bytes": graph.bytes_read,
            "unavailable_files": sorted(graph.unavailable_files)[:16],
            "truncated": truncated or graph.truncated or bool(pending),
            "note": "Source matches are candidate edges; use reach_probe for a witnessed runtime call path."}
