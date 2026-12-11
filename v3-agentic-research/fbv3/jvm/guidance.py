"""Source-cited JVM contexts backed by individual Jazzer/JaCoCo executions."""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import sqlite3
import tempfile
import time
from pathlib import Path

from fbv3.jvm.evidence import digest, save
from fbv3.jvm.probe import execute
from fbv3.program_analysis import _citation
from fbv3.sandbox.workspace import container_to_host
from fbv3.tools.container.mutator_runner import validate_code


def key(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def features(coverage):
    result = {("method", method) for method in coverage.get("covered_methods", [])}
    for file, lines in coverage.get("lines", {}).items():
        for line in lines:
            if line["instructions_covered"]:
                result.add(("line", file, line["line"]))
            # JaCoCo XML exposes counts, not true/false branch identities.
            for count in range(1, line["branches_covered"] + 1):
                result.add(("branch-count", file, line["line"], count))
    return {json.dumps(value, separators=(",", ":")) for value in result}


class Ledger:
    def __init__(self, ctx):
        self.ctx = ctx
        self.workspace = Path(ctx["ws_root"]).resolve()
        self.identity = ctx["jvm"]["runtime_sha256"]
        if not re.fullmatch(r"[0-9a-f]{64}", self.identity):
            raise ValueError("invalid JVM context identity")
        self.root = self.workspace / "state/jvm-context" / self.identity
        self.path = self.root / "evidence.sqlite3"

    def initialize(self, runtime, previous=None):
        if hashlib.sha256(json.dumps(runtime, sort_keys=True).encode()).hexdigest() != self.identity:
            raise ValueError("JVM guidance runtime identity does not match")
        if previous:
            for old in (Path(previous) / "shared/state/jvm-context" / self.identity,
                        Path(previous) / "results/context/jvm"):
                if (old / "manifest.json").is_file() and json.loads((old / "manifest.json").read_text()) == runtime:
                    shutil.copytree(old, self.root, dirs_exist_ok=True)
                    break
        self.root.mkdir(parents=True, exist_ok=True)
        (self.root / "inputs").mkdir(exist_ok=True)
        (self.root / "scripts").mkdir(exist_ok=True)
        save(self.root / "manifest.json", runtime)
        with sqlite3.connect(self.path) as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS seeds(hash TEXT PRIMARY KEY, body TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS features(value TEXT PRIMARY KEY);
                CREATE TABLE IF NOT EXISTS contexts(id TEXT PRIMARY KEY, body TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS mutators(id TEXT PRIMARY KEY, body TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS trials(mutator TEXT, parent TEXT, body TEXT NOT NULL,
                    PRIMARY KEY(mutator,parent));
            """)

    def require(self):
        if not self.path.is_file():
            raise ValueError("JVM runtime context guidance is not enabled")
        manifest = json.loads((self.root / "manifest.json").read_text())
        if hashlib.sha256(json.dumps(manifest, sort_keys=True).encode()).hexdigest() != self.identity:
            raise ValueError("JVM guidance manifest changed")
        return self

    def records(self, table):
        if table not in ("seeds", "contexts", "mutators", "trials"):
            raise ValueError("invalid guidance record type")
        with sqlite3.connect(self.path) as db:
            return [json.loads(row[0]) for row in db.execute("SELECT body FROM " + table + " ORDER BY rowid")]

    def get(self, table, identifier):
        column = "hash" if table == "seeds" else "id"
        if table not in ("seeds", "contexts", "mutators"):
            raise ValueError("invalid guidance record type")
        with sqlite3.connect(self.path) as db:
            row = db.execute(f"SELECT body FROM {table} WHERE {column}=?", (identifier,)).fetchone()
        if not row:
            raise ValueError("unknown JVM guidance " + table + " record: " + identifier)
        value = json.loads(row[0])
        if table == "seeds":
            saved = container_to_host(self.workspace, value["witness"])
            witness = json.loads(saved.read_text())
            if (witness.get("runtime_sha256") != self.identity or witness.get("input_sha256") != identifier
                    or digest(saved.parent / "input") != identifier
                    or digest(saved.parent / "execution.log") != witness["log_sha256"]
                    or digest(saved.parent / "coverage.xml") != witness["coverage"]["xml_sha256"]
                    or witness["coverage"] != value["coverage"]):
                raise ValueError("retained JVM guidance witness changed")
        return value

    def put(self, table, body):
        if table not in ("contexts", "mutators"):
            raise ValueError("invalid guidance record type")
        identifier = key(body)
        with sqlite3.connect(self.path) as db:
            db.execute("INSERT OR IGNORE INTO " + table + " VALUES (?,?)", (identifier, json.dumps({"id": identifier, **body})))
        return identifier

    def measured(self, witness):
        path = container_to_host(self.workspace, witness["witness"])
        saved = json.loads(path.read_text())
        if saved.get("runtime_sha256") != self.identity or saved != {k: v for k, v in witness.items() if k != "witness"}:
            raise ValueError("JVM probe witness does not match this runtime")
        sha = saved["input_sha256"]
        if digest(path.parent / "input") != sha or digest(path.parent / "execution.log") != saved["log_sha256"]:
            raise ValueError("JVM probe input or execution log changed")
        coverage = saved.get("coverage")
        if not coverage or digest(path.parent / "coverage.xml") != coverage["xml_sha256"]:
            raise ValueError("JVM probe has no intact JaCoCo coverage")
        with sqlite3.connect(self.path) as db:
            exists = db.execute("SELECT 1 FROM seeds WHERE hash=?", (sha,)).fetchone()
        if exists:
            # Repeated execution can be nondeterministic. Keep novelty bound to
            # the first retained witness instead of crediting unretained counts.
            return self.get("seeds", sha), 0
        destination = self.root / "inputs" / sha
        if not destination.exists():
            shutil.copyfile(path.parent / "input", destination)
        if digest(destination) != sha:
            raise ValueError("saved JVM guidance input changed")
        retained = self.root / "evidence" / sha
        if not retained.exists():
            retained.mkdir(parents=True)
            for name in ("input", "execution.log", "coverage.xml", "coverage.json", "witness.json"):
                shutil.copyfile(path.parent / name, retained / name)
        evidence_path = "/ws/" + (retained / "witness.json").relative_to(self.workspace).as_posix()
        body = {"sha256": sha, "size": destination.stat().st_size, "witness": evidence_path,
                "coverage": coverage, "fault": saved.get("fault"), "exit_code": saved["exit_code"]}
        with sqlite3.connect(self.path) as db:
            db.execute("INSERT OR IGNORE INTO seeds VALUES (?,?)", (sha, json.dumps(body)))
            before = db.total_changes
            db.executemany("INSERT OR IGNORE INTO features VALUES (?)", [(f,) for f in sorted(features(coverage))])
            added = db.total_changes - before
        return body, added

    def input(self, sha):
        self.get("seeds", sha)
        path = self.root / "inputs" / sha
        if digest(path) != sha:
            raise ValueError("saved JVM guidance input changed")
        return path

    def summary(self):
        with sqlite3.connect(self.path) as db:
            counts = {name: db.execute("SELECT COUNT(*) FROM " + name).fetchone()[0]
                      for name in ("seeds", "features", "contexts", "mutators", "trials")}
        counts.update(identity=self.identity, gains=sum(t.get("new_features", 0) > 0 for t in self.records("trials")))
        return counts


def location(ctx, value):
    cited = _citation(Path(ctx["ws_root"]) / "src", value)[0]
    file, line = cited.rsplit(":", 1)
    prefix = ctx["jvm"]["project"] + "/"
    if not file.startswith(prefix):
        raise ValueError("JVM context must name this project's source")
    return {"file": file[len(prefix):], "line": int(line.split("-")[0])}


def hit(coverage, selected):
    return any(x["line"] == selected["line"] and x["instructions_covered"] > 0
               for x in coverage.get("lines", {}).get(selected["file"], []))


def read_seed_cov(server, target="", input_path="", max_seeds=5, include_features=False, call_path=None):
    ledger = Ledger(server.CTX).require()
    if input_path:
        witness = execute(server.CTX, server._to_host(input_path), server._tool_timeout(180))
        ledger.measured(witness)
        values = [ledger.get("seeds", witness["input_sha256"])]
    else:
        values = ledger.records("seeds")[-4000:]
    selected = location(server.CTX, target) if target else None
    if selected:
        values.sort(key=lambda item: hit(item["coverage"], selected), reverse=True)
    out = []
    for item in values[:max(1, min(max_seeds, 20))]:
        coverage = item["coverage"]
        out.append({"sha256": item["sha256"], "size": item["size"], "input_path": server._to_container(ledger.input(item["sha256"])),
            "witness": item["witness"], "evidence": coverage if include_features else {
                "counters": coverage["counters"], "covered_methods": coverage["covered_methods"],
                "lines": {selected["file"]: coverage["lines"].get(selected["file"], [])} if selected else {}},
            **({"target_line_reached": hit(coverage, selected)} if selected else {})})
    return {"ok": True, "identity": ledger.identity, "seeds": out,
            "note": "JaCoCo supplies actual line and branch counts; it does not identify true/false branch sides or prove call order."}


def submit_context(server, target, condition, description, seed_sha256, call_path, citations, kind,
                   parent_context_id="", branch_goal=None):
    from fbv3.tools.context_guidance import source_citations, origin
    ledger = Ledger(server.CTX).require()
    seed = ledger.get("seeds", seed_sha256)
    if not condition.strip() or not description.strip() or len(condition) > 4096 or len(description) > 4096:
        raise ValueError("give a bounded concrete JVM condition and description")
    if branch_goal is not None:
        raise ValueError("JaCoCo does not expose the requested LLVM true/false branch identity; use a source-cited condition")
    if parent_context_id:
        ledger.get("contexts", parent_context_id)
    body = {"location": location(server.CTX, target), "condition": condition, "description": description,
        "seed_sha256": seed_sha256, "call_path": [location(server.CTX, item) for item in call_path],
        "citations": source_citations(server, citations), "kind": kind, "condition_status": "unproven",
        "parent_context_id": parent_context_id, "origin": origin(server)}
    identifier = ledger.put("contexts", body)
    return {"ok": True, "context_id": identifier, "target_line_reached": hit(seed["coverage"], body["location"]),
            "condition_status": "unproven"}


def run_mutation(ctx, ledger, mutator, parent, command, timeout):
    previous = {(t["mutator_id"], t["parent_sha256"]) for t in ledger.records("trials")}
    pair = (mutator["id"], parent)
    if pair in previous:
        return next(t for t in ledger.records("trials") if (t["mutator_id"], t["parent_sha256"]) == pair)
    source = ledger.input(parent)
    script = ledger.root / "scripts" / (mutator["id"] + ".py")
    if not script.exists():
        script.write_text(mutator["code"])
    if script.read_text() != mutator["code"]:
        raise ValueError("saved JVM mutator changed")
    work = Path(tempfile.mkdtemp(prefix="jvm-mutation-", dir=ledger.workspace / "coverage"))
    to_container = lambda p: "/ws/" + p.relative_to(ledger.workspace).as_posix()
    trial = {"mutator_id": mutator["id"], "parent_sha256": parent, "new_features": 0}
    try:
        result = command(["python3", "-S", "-P", "/opt/fbv3/mutator_runner.py", to_container(script),
                          to_container(source), to_container(work / "input")], min(12, timeout))
        trial["runner"] = result
        info = json.loads(result["stdout"].strip().splitlines()[-1])
        if result["exit_code"] or not info.get("ok"):
            raise ValueError(str(info.get("error") or result.get("stderr") or "mutator failed"))
        if (work / "input").stat().st_size > 4 * 1024 * 1024 or digest(source) != parent:
            raise ValueError("invalid JVM mutation output or changed seed")
        witness = execute(ctx, work / "input", max(1, timeout - 12))
        measured, added = ledger.measured(witness)
        trial.update(output_sha256=measured["sha256"], witness=measured["witness"], new_features=added,
                     fault=measured["fault"], status="measured")
    except (ValueError, RuntimeError, OSError, IndexError) as exc:
        trial.update(status="failed", error=str(exc))
    finally:
        shutil.rmtree(work, ignore_errors=True)
    with sqlite3.connect(ledger.path) as db:
        db.execute("INSERT OR IGNORE INTO trials VALUES (?,?,?)", (*pair, json.dumps(trial)))
    return trial


def submit_mutator(server, context_id, code, dataflow_trace, replaces_mutator_id=""):
    from fbv3.tools.context_guidance import origin, source_citations
    ledger = Ledger(server.CTX).require()
    context = ledger.get("contexts", context_id)
    validate_code(code)
    if replaces_mutator_id and ledger.get("mutators", replaces_mutator_id)["context_id"] != context_id:
        raise ValueError("replacement must belong to the same JVM context")
    if not dataflow_trace or len(dataflow_trace) > 32:
        raise ValueError("trace the controlled bytes into the JVM condition")
    for step in dataflow_trace:
        if not isinstance(step, dict) or any(not isinstance(step.get(k), str) or not step[k].strip()
                                            for k in ("function", "variable", "source", "citation")):
            raise ValueError("each dataflow step needs function, variable, source and citation")
    source_citations(server, [step["citation"] for step in dataflow_trace])
    identifier = ledger.put("mutators", {"context_id": context_id, "code": code, "dataflow_trace": dataflow_trace,
        "replaces_mutator_id": replaces_mutator_id, "origin": origin(server)})
    trial = run_mutation(server.CTX, ledger, ledger.get("mutators", identifier), context["seed_sha256"],
        lambda args, timeout: server._dexec(args, timeout=timeout, workdir="/ws", env={"PYTHONHASHSEED": "0"}),
        server._tool_timeout(180))
    return {"ok": trial["status"] == "measured", "mutator_id": identifier, "trial": trial}


def guidance_status(server, attempt_id="", context_id="", mutator_id=""):
    ledger = Ledger(server.CTX).require()
    return {"ok": True, "summary": ledger.summary(),
        "contexts": [ledger.get("contexts", context_id)] if context_id else ledger.records("contexts"),
        "mutators": [ledger.get("mutators", mutator_id)] if mutator_id else ledger.records("mutators"),
        "trials": ledger.records("trials")[-20:]}
