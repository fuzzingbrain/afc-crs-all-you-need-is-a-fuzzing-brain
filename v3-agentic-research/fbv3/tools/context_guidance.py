"""Validated MCP operations for the shared runtime-guidance evidence store."""

from __future__ import annotations

import json
import subprocess

from fbv3.directed.context import ContextStore, MAX_INPUT, file_digest
from fbv3.fuzz import seed_coverage
from fbv3.program_analysis import _citation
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
    citation, _ = _citation(server._ws_root() / "src", value)
    filename, lines = citation.rsplit(":", 1)
    return {"file": seed_coverage.source_name(filename), "line": int(lines.split("-")[0])}


def ensure_seed(server, store, data: bytes):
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
    manifest = json.loads((store.root / "manifest.json").read_text())
    if file_digest(server._to_host(binary)) != manifest["coverage_sha256"]:
        raise ValueError("coverage binary changed; restart guidance with its new identity")
    measured, error = seed_coverage.measure(SessionWorkspace(), binary=binary,
        input_path=server._to_container(store.input_path(sha)), timeout_s=server._tool_timeout(40))
    if error:
        raise ValueError(error)
    if file_digest(server._to_host(binary)) != manifest["coverage_sha256"]:
        raise ValueError("coverage binary changed during measurement")
    store.add_seed(data, measured)
    return store.seed(sha)


def read_seed_cov(server, target="", input_path="", max_seeds=5):
    store = store_for(server)
    limit = max(1, min(20, int(max_seeds)))
    selected = location(server, target) if target else None
    if input_path:
        values = [ensure_seed(server, store, server._read_generated(server._to_host(input_path)))]
    else:
        values = store.seeds(selected, limit)
    return {"ok": True, "identity": store.identity, "seeds": [
        {"sha256": item["hash"], "size": item["size"], "input_path": server._to_container(store.input_path(item["hash"])),
         "evidence": item["evidence"]} for item in values],
        "note": "Only independently measured inputs appear here. Line coverage does not establish a vulnerability condition."}


def submit_context(server, target, condition, description, seed_sha256, call_path, citations, kind):
    store = store_for(server)
    if kind not in ("sink", "path", "key_condition") or not condition.strip() or not description.strip():
        raise ValueError("give a context kind, concrete condition and description")
    seed = store.seed(seed_sha256)
    if seed is None:
        raise ValueError("read_seed_cov must first measure the evidence input")
    cited = list(dict.fromkeys(_citation(server._ws_root() / "src", item)[0] for item in citations))
    if not cited:
        raise ValueError("cite the source behind the condition")
    body = {"location": location(server, target), "condition": condition.strip(), "description": description.strip(),
        "seed_sha256": seed_sha256, "call_path": [location(server, item) for item in call_path],
        "citations": cited, "kind": kind, "vh_id": server.CTX.get("vh_id", ""),
        "session_id": server.CTX.get("session_id", ""), "condition_status": "unproven"}
    key = store.add_context(body)
    return {"ok": True, "context_id": key, "target_line_reached": seed_coverage.location_hit(seed["evidence"], body["location"]),
            "condition_status": "unproven"}


def submit_mutator(server, context_id, code, dataflow_trace):
    store = store_for(server)
    validate_code(code)
    if not dataflow_trace:
        raise ValueError("trace the controlled bytes from the harness to the condition")
    trace = []
    for step in dataflow_trace:
        if not isinstance(step, dict) or any(not isinstance(step.get(k), str) or not step[k].strip()
                                            for k in ("function", "variable", "source", "citation")):
            raise ValueError("each trace step needs function, variable, source and citation")
        trace.append({**step, "citation": _citation(server._ws_root() / "src", step["citation"])[0]})
    key = store.add_mutator(context_id, {"code": code, "dataflow_trace": trace,
                                       "session_id": server.CTX.get("session_id", "")})
    return {"ok": True, "mutator_id": key, "status": "pending", "note": "The runtime worker will execute and assess it against real seeds."}


def guidance_status(server):
    store = store_for(server)
    return {"ok": True, **store.summary(), "mutators": [
        {k: row[k] for k in ("id", "context_id", "status", "trials", "gains", "failures")}
        for row in store.mutators()[:20]]}
