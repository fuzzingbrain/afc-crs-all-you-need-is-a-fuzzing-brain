"""Source-cited JVM contexts backed by individual Jazzer/JaCoCo executions."""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import sqlite3
import tempfile
import time
import uuid
from functools import cached_property
from pathlib import Path

from fbv3.jvm.evidence import bundle_manifest, coverage_xml, digest, fault, fault_format, input_coverage, read_input, recipe_sources, save, unclassified_exception
from fbv3.jvm.probe import execute, publish_input, response as probe_response
from fbv3.citations import source_citation
from fbv3.sandbox.workspace import container_to_host
from fbv3.tools.container.mutator_runner import validate_code

MAX_CACHED_COVERAGE_BYTES = 16 * 1024 * 1024
MAX_CACHED_BRANCH_BYTES = 16 * 1024 * 1024
MAX_CACHED_EDGE_BYTES = 64 * 1024


def key(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def ordinary_coverage(value):
    return {name: item for name, item in value.items() if name not in ("xml_sha256", "bytecode_branches")}


def features(coverage):
    result = {("method", method) for method in coverage.get("covered_methods", [])}
    for file, lines in coverage.get("lines", {}).items():
        for line in lines:
            if line["instructions_covered"]:
                result.add(("line", file, line["line"]))
            # JaCoCo XML exposes counts, not true/false branch identities.
            for count in range(1, line["branches_covered"] + 1):
                result.add(("branch-count", file, line["line"], count))
    result.update(("bytecode-edge", edge) for edge in coverage.get("bytecode_branches", {}).get("covered_ids", []))
    return {json.dumps(value, separators=(",", ":")) for value in result}


class Ledger:
    def __init__(self, ctx):
        self.ctx = ctx
        self.workspace = Path(ctx["ws_root"]).resolve()
        self.identity = ctx["jvm"]["runtime_sha256"]
        if not re.fullmatch(r"[0-9a-f]{64}", self.identity):
            raise ValueError("invalid JVM context identity")
        self.root = self.workspace / "state/jvm-context" / self.identity
        self.canonical_root = self.root
        self.path = self.root / "evidence.sqlite3"
        self._coverage_cache = None
        self._branch_cache = None
        self._branch_receipt_cache = None
        self._branch_edge_cache = None

    @cached_property
    def sources(self):
        self.require()
        recipe = json.loads((self.root / "manifest.json").read_text())["recipe"]
        return recipe_sources(Path(self.ctx["jvm"]["source"]), recipe)

    def initialize(self, runtime, previous=None):
        if hashlib.sha256(json.dumps(runtime, sort_keys=True).encode()).hexdigest() != self.identity:
            raise ValueError("JVM guidance runtime identity does not match")
        from fbv3.provenance import source_fingerprint
        if runtime.get("source_sha256") != source_fingerprint(Path(self.ctx["jvm"]["source"])):
            raise ValueError("JVM guidance source does not match the compiled runtime")
        if self.path.is_file():
            self.require()
            self.rebuild_features()
            return
        if previous:
            for old in (Path(previous) / "shared/state/jvm-context" / self.identity,
                        Path(previous) / "results/context/jvm"):
                if (old / "manifest.json").is_file() and json.loads((old / "manifest.json").read_text()) == runtime:
                    if self.root.exists():
                        raise ValueError("refusing to overwrite a partial JVM context ledger")
                    if old.is_symlink() or any(p.is_symlink() for p in old.rglob("*")):
                        raise ValueError("saved JVM context ledger contains a symlink")
                    self.root.parent.mkdir(parents=True, exist_ok=True)
                    with tempfile.TemporaryDirectory(prefix=".jvm-restore-", dir=self.root.parent) as temporary:
                        staging = Path(temporary) / "ledger"
                        shutil.copytree(old, staging)
                        verified = Ledger(self.ctx)
                        verified.root, verified.path = staging, staging / "evidence.sqlite3"
                        verified.require().rebuild_features()
                        staging.replace(self.root)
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
            from fbv3.directed.conditions import initialize as initialize_conditions
            initialize_conditions(db)

    def require(self):
        if not self.path.is_file():
            raise ValueError("JVM runtime context guidance is not enabled")
        manifest = json.loads((self.root / "manifest.json").read_text())
        if hashlib.sha256(json.dumps(manifest, sort_keys=True).encode()).hexdigest() != self.identity:
            raise ValueError("JVM guidance manifest changed")
        return self

    def records(self, table, *, limit=0):
        if table not in ("seeds", "contexts", "mutators", "trials"):
            raise ValueError("invalid guidance record type")
        with sqlite3.connect(self.path) as db:
            if limit:
                rows = reversed(db.execute("SELECT body FROM " + table + " ORDER BY rowid DESC LIMIT ?", (max(1, int(limit)),)).fetchall())
            else:
                rows = db.execute("SELECT body FROM " + table + " ORDER BY rowid")
            values = [json.loads(row[0]) for row in rows]
        if table in ("contexts", "mutators"):
            return [self.get(table, value["id"]) for value in values]
        return values

    def seed_hashes(self):
        with sqlite3.connect(self.path) as db:
            return {row[0] for row in db.execute("SELECT hash FROM seeds")}

    def find_seed(self, identifier):
        """Return a revalidated historical measurement for these exact bytes."""
        with sqlite3.connect(self.path) as db:
            present = db.execute("SELECT 1 FROM seeds WHERE hash=?", (identifier,)).fetchone()
        if not present:
            return None
        cfg = self.ctx["jvm"]
        if cfg.get("runtime_files") and bundle_manifest(Path(cfg["build_out"])) != cfg["runtime_files"]:
            raise ValueError("JVM runtime changed before retained measurement reuse")
        value = self.get("seeds", identifier)
        relative = container_to_host(self.workspace, value["witness"]).relative_to(self.canonical_root)
        saved = self.root / relative
        from fbv3.jvm.seeding import _read
        witness = json.loads(_read(self.root, saved, 4 * 1024 * 1024))
        output = _read(self.root, saved.parent / "execution.log", 32 * 1024 * 1024)
        decoded = fault(output.decode(errors="replace"), cfg.get("recipe", {}).get("target_class", ""),
                        format=fault_format(cfg.get("recipe", {})))
        unknown = unclassified_exception(output.decode(errors="replace"), witness.get("exit_code")) if not decoded else None
        if (witness.get("runtime_sha256") != self.identity or witness.get("input_sha256") != identifier
                or hashlib.sha256(output).hexdigest() != witness.get("log_sha256")
                or type(witness.get("exit_code")) is not int or value.get("exit_code") != witness["exit_code"]
                or value.get("coverage") != witness.get("coverage") or value.get("fault") != witness.get("fault")
                or value.get("fault") != decoded
                or value.get("unclassified_exception") != witness.get("unclassified_exception")
                or "unclassified_exception" in witness and witness["unclassified_exception"] != unknown):
            raise ValueError("retained JVM execution observation changed")
        return {**value, **({"unclassified_exception": unknown} if unknown else {})}

    def get(self, table, identifier):
        column = "hash" if table == "seeds" else "id"
        if table not in ("seeds", "contexts", "mutators"):
            raise ValueError("invalid guidance record type")
        if not isinstance(identifier, str) or not re.fullmatch(r"[0-9a-f]{64}", identifier):
            raise ValueError("invalid JVM guidance record identity")
        with sqlite3.connect(self.path) as db:
            row = db.execute(f"SELECT body FROM {table} WHERE {column}=?", (identifier,)).fetchone()
        if not row:
            raise ValueError("unknown JVM guidance " + table + " record: " + identifier)
        value = json.loads(row[0])
        if table == "seeds":
            relative = container_to_host(self.workspace, value["witness"]).relative_to(self.canonical_root)
            saved = self.root / relative
            if not saved.resolve().is_relative_to(self.root.resolve()):
                raise ValueError("saved JVM witness leaves the ledger")
            witness = json.loads(saved.read_text())
            if (value.get("sha256") != identifier or witness.get("runtime_sha256") != self.identity or witness.get("input_sha256") != identifier
                    or digest(saved.parent / "input") != identifier
                    or digest(saved.parent / "execution.log") != witness["log_sha256"]
                    or digest(saved.parent / "coverage.xml") != witness["coverage"]["xml_sha256"]
                    or witness.get("branch_analysis_error") != value.get("branch_analysis_error")
                    or witness.get("unclassified_exception") != value.get("unclassified_exception")
                    or witness["coverage"] != value["coverage"]
                    or witness["coverage"] != self.measured_coverage(saved.parent / "coverage.xml", witness["coverage"].get("format", ""))):
                raise ValueError("retained JVM guidance witness changed")
            if "bytecode_branches" in value["coverage"]:
                self.verify_branch_inventory(value["coverage"])
            if "branch_upgrade" in value:
                previous = value["branch_upgrade"]
                if not isinstance(previous, dict) or set(previous) != {"witness", "sha256"}:
                    raise ValueError("original JVM branch-upgrade witness changed")
                from fbv3.jvm.seeding import _read
                old_path = self.root / container_to_host(self.workspace, previous["witness"]).relative_to(self.canonical_root)
                raw = _read(self.root, old_path, 4 * 1024 * 1024)
                old = json.loads(raw)
                if (hashlib.sha256(raw).hexdigest() != previous["sha256"]
                        or old.get("runtime_sha256") != self.identity or old.get("input_sha256") != identifier
                        or "bytecode_branches" in old.get("coverage", {})
                        or ordinary_coverage(old["coverage"]) != ordinary_coverage(value["coverage"])
                        or old.get("fault") != value.get("fault") or old.get("exit_code") != value.get("exit_code")
                        or digest(old_path.parent / "input") != identifier
                        or digest(old_path.parent / "execution.log") != old["log_sha256"]
                        or digest(old_path.parent / "coverage.xml") != old["coverage"]["xml_sha256"]):
                    raise ValueError("original JVM branch-upgrade witness changed")
        elif value.get("id") != identifier or key({k: v for k, v in value.items() if k != "id"}) != identifier:
            raise ValueError("saved JVM guidance record changed")
        if table == "contexts" and "jvm_call" in value:
            from fbv3.jvm.call_trace import context_evidence
            if context_evidence(self, value["seed_sha256"], value["jvm_call"]) != value["jvm_call"]:
                raise ValueError("saved JVM context call evidence changed")
        return value

    def _branch_measurement(self, directory, methods, coverage_key, *, include_records):
        """Reuse only the compact result of byte-identical retained evidence."""
        from fbv3.jvm.branch_details import retained
        if not (directory / "branch-analysis.json").is_file():
            self._branch_cache = None
            return None
        source = Path(self.ctx["jvm"]["source"]).resolve()
        filenames = sorted({row["file"] for row in methods if row.get("file")})
        encoding = self.ctx["jvm"].get("recipe", {}).get("source_encoding", "utf-8")
        def receipt_identity():
            files = []
            for name in filenames:
                path = (source / name).resolve()
                files.append((name, digest(path) if path.is_relative_to(source) and path.is_file() else None))
            return (coverage_key, encoding, key(files), *(digest(directory / name) for name in
                ("coverage.exec", "branches.tsv.gz", "branch-analysis.json", "branch-tool.java")))
        identity = receipt_identity()
        cached = self._branch_cache
        if not include_records and cached and cached[0] == identity:
            return json.loads(cached[1]), None
        from fbv3.jvm.branch_receipt_cache import ReceiptCache, identity as static_receipt
        if self._branch_receipt_cache is None:
            self._branch_receipt_cache = ReceiptCache()
        receipt = static_receipt(directory / "branches.tsv.gz")
        static_key = (identity[1], identity[2], key({row["name"]: row["file"] for row in methods if row.get("file")}),
                      identity[5], identity[6])
        if not include_records:
            compact = self._branch_receipt_cache.compact(static_key, receipt, identity[3])
            if compact is not None:
                if receipt_identity() != identity:
                    raise ValueError("JVM branch evidence changed during measurement")
                raw = json.dumps(compact, separators=(",", ":")).encode()
                self._branch_cache = (identity, raw) if len(raw) <= MAX_CACHED_BRANCH_BYTES else None
                return compact, None
        branches = retained(directory, methods, source_root=source, source_encoding=encoding)
        if branches:
            self._branch_receipt_cache.remember(static_key, receipt, directory / "branches.tsv.gz", *branches)
            if receipt_identity() != identity:
                raise ValueError("JVM branch evidence changed during measurement")
            raw = json.dumps(branches[0], separators=(",", ":")).encode()
            self._branch_cache = (identity, raw) if len(raw) <= MAX_CACHED_BRANCH_BYTES else None
        else:
            self._branch_cache = None
        return branches

    def _measurement(self, xml, measurement_format="", *, include_records=True):
        from fbv3.jvm.coverage_report import selection
        # Repeated context queries often validate the same input. Re-hash the
        # XML on every read, but reuse its independently decoded content. Keep
        # only one bounded serialized value so callers cannot mutate the cache.
        sha = digest(xml)
        cache_key = (sha, measurement_format)
        cached = self._coverage_cache
        if cached and cached[0] == cache_key:
            coverage, methods = json.loads(cached[1])
        else:
            from fbv3.jvm.evidence import INPUT_COVERAGE_FORMAT
            measured = coverage_xml(xml, Path(self.ctx["jvm"]["source"]), sources=self.sources,
                                    covered_lines_only=measurement_format == INPUT_COVERAGE_FORMAT)
            if measured["xml_sha256"] != sha:
                raise ValueError("JVM coverage XML changed during measurement")
            coverage = input_coverage(measured, measurement_format=measurement_format)
            methods = [{"name": row["name"], "file": row["file"]} for row in measured["methods"]]
            raw = json.dumps((coverage, methods), separators=(",", ":")).encode()
            self._coverage_cache = (cache_key, raw) if len(raw) <= MAX_CACHED_COVERAGE_BYTES else None
        if selected := selection(xml.parent / "coverage-classfiles.tsv"):
            coverage["classfile_selection"] = selected
        records = None
        if branches := self._branch_measurement(xml.parent, methods, cache_key, include_records=include_records):
            coverage["bytecode_branches"], records = branches
        return coverage, records

    def measured_coverage(self, xml, measurement_format=""):
        return self._measurement(xml, measurement_format, include_records=False)[0]

    def branch_inventory(self, coverage):
        return self._branch_inventory(coverage, decode=True)

    def verify_branch_inventory(self, coverage):
        self._branch_inventory(coverage, decode=False)

    def _branch_inventory(self, coverage, *, decode):
        from fbv3.jvm.branch_details import inventory_bytes
        identity = coverage.get("bytecode_branches", {}).get("inventory_sha256", "")
        if not re.fullmatch(r"[0-9a-f]{64}", identity):
            raise ValueError("input has no verified JVM bytecode edge inventory")
        path = self.root / "branches" / (identity + ".json")
        if not decode and digest(path) == identity:
            return None
        raw = path.read_bytes()
        records = json.loads(raw)
        # New inventories are already canonical. Retain compatibility with
        # older files whose equivalent JSON was reformatted during delivery.
        if hashlib.sha256(raw).hexdigest() != identity and hashlib.sha256(inventory_bytes(records)).hexdigest() != identity:
            raise ValueError("saved JVM branch inventory changed")
        return records if decode else None

    def branch_edge(self, seed_sha256, goal):
        if (not isinstance(goal, dict) or set(goal) != {"kind", "edge_id"} or goal.get("kind") != "jvm_bytecode"
                or not re.fullmatch(r"[0-9a-f]{64}", str(goal.get("edge_id", "")))):
            raise ValueError("JVM branch_goal must copy a measured jvm_bytecode edge_id")
        coverage = self.get("seeds", seed_sha256)["coverage"]
        row = self._branch_record(coverage, goal["edge_id"])
        if row is None:
            raise ValueError("JVM branch_goal does not identify a measured edge")
        return {"goal": goal, "record": row, "taken": row["id"] in coverage["bytecode_branches"]["covered_ids"]}

    def _branch_record(self, coverage, edge_id):
        """Keep one checked edge, without retaining a complete large inventory."""
        identity = coverage.get("bytecode_branches", {}).get("inventory_sha256", "")
        if not re.fullmatch(r"[0-9a-f]{64}", identity):
            raise ValueError("input has no verified JVM bytecode edge inventory")
        path = self.root / "branches" / (identity + ".json")
        cache_key = (identity, edge_id, digest(path))
        cached = self._branch_edge_cache
        if cached and cached[0] == cache_key:
            return json.loads(cached[1])
        row = next((row for row in self.branch_inventory(coverage) if row["id"] == edge_id), None)
        if digest(path) != cache_key[-1]:
            raise ValueError("saved JVM branch inventory changed during lookup")
        raw = json.dumps(row, separators=(",", ":")).encode()
        self._branch_edge_cache = (cache_key, raw) if len(raw) <= MAX_CACHED_EDGE_BYTES else None
        return row

    def branch_observation(self, seed_sha256, selected, goal):
        observation = self.branch_edge(seed_sha256, goal)
        row = observation["record"]
        if row["file"] != selected["file"] or row["line"] != selected["line"]:
            raise ValueError("JVM branch_goal does not identify an edge at the target source location")
        return observation

    def rebuild_features(self):
        """Reconstruct the acceleration index only from independently checked XML."""
        from fbv3.jvm.call_trace import verify_all
        verify_all(self)
        values = set()
        with sqlite3.connect(self.path) as db:
            seeds = {row[0] for row in db.execute("SELECT hash FROM seeds")}
        for identifier in sorted(seeds):
            values.update(features(self.get("seeds", identifier)["coverage"]))
        contexts = {}
        for context in self.records("contexts"):
            if context["seed_sha256"] not in seeds:
                raise ValueError("saved JVM context has no measured seed")
            contexts[context["id"]] = context
        mutators = self.records("mutators")
        for mutator in mutators:
            if mutator["context_id"] not in contexts:
                raise ValueError("saved JVM mutator has no verified context")
            validate_code(mutator["code"])
        by_mutator = {row["id"]: row for row in mutators}
        for trial in self.records("trials"):
            if recovery := trial.get("measurement_recovery"):
                from fbv3.jvm.mutation_policy import measurement_failed
                original = recovery.get("previous_trial", {})
                if (not measurement_failed(original) or original.get("measurement_recovery")
                        or recovery.get("previous_trial_sha256") != key(original)
                        or any(original.get(field) != trial.get(field) for field in ("mutator_id", "parent_sha256"))
                        or trial.get("status") == "measured" and (
                            original.get("output_sha256") != trial.get("output_sha256")
                            or trial.get("measurement_reused") is not True or trial.get("new_features") != 0)):
                    raise ValueError("saved JVM mutation recovery changed")
            if trial.get("status") != "measured":
                continue
            mutator = by_mutator.get(trial.get("mutator_id"))
            if mutator is None or trial.get("parent_sha256") not in seeds or trial.get("output_sha256") not in seeds:
                raise ValueError("saved JVM mutation lacks its measured inputs")
            context = contexts[mutator["context_id"]]
            if "branch_goal" in context and trial.get("target_branch") != mutation_observation(
                    self, context, trial["parent_sha256"], trial["output_sha256"]):
                raise ValueError("saved JVM mutation branch observation changed")
        with sqlite3.connect(self.path) as db:
            from fbv3.directed.conditions import verify as verify_conditions, initialize as initialize_conditions
            for task, observation in verify_conditions(db, self.identity, contexts, seeds,
                    {row["id"]: row["context_id"] for row in mutators}):
                root = contexts[task["root_context_id"]]
                expected = {"parent_seed_sha256": root["seed_sha256"], **condition_observation(self, root, observation["seed_sha256"])}
                if any(observation.get(k) is not v if type(v) is bool else observation.get(k) != v for k, v in expected.items()):
                    raise ValueError("saved JVM condition observation changed")
            initialize_conditions(db)
            db.execute("DELETE FROM features")
            db.executemany("INSERT INTO features VALUES (?)", [(v,) for v in sorted(values)])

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
        if not coverage:
            raise ValueError("JVM probe has no intact JaCoCo coverage")
        verified, records = self._measurement(path.parent / "coverage.xml", coverage.get("format", ""))
        if coverage != verified:
            raise ValueError("JVM probe has no intact JaCoCo coverage")
        if records is not None:
            from fbv3.jvm.branch_details import inventory_bytes
            inventory_path = self.root / "branches" / (coverage["bytecode_branches"]["inventory_sha256"] + ".json")
            from fbv3.files import atomic_create_text
            inventory_path.parent.mkdir(exist_ok=True)
            try:
                atomic_create_text(inventory_path, inventory_bytes(records).decode())
            except FileExistsError:
                self.branch_inventory(coverage)
        with sqlite3.connect(self.path, timeout=30) as db:
            db.execute("BEGIN IMMEDIATE")
            upgrade = None
            if db.execute("SELECT 1 FROM seeds WHERE hash=?", (sha,)).fetchone():
                previous = self.get("seeds", sha)
                # A newly validated engine can add exact edges to old line-only
                # evidence. Preserve the original witness and every ordinary
                # observation; nondeterministic repeated execution cannot replace it.
                if ("bytecode_branches" in previous["coverage"] or "bytecode_branches" not in coverage
                        or ordinary_coverage(previous["coverage"]) != ordinary_coverage(coverage)):
                    return previous, 0
                previous = self.find_seed(sha)
                output = (path.parent / "execution.log").read_text(errors="replace")
                cfg = self.ctx["jvm"]
                observed = fault(output, cfg.get("recipe", {}).get("target_class", ""),
                                 format=fault_format(cfg.get("recipe", {})))
                unknown = unclassified_exception(output, saved["exit_code"]) if not observed else None
                if (observed != saved.get("fault") or unknown != saved.get("unclassified_exception")
                        or previous.get("fault") != observed or previous.get("exit_code") != saved["exit_code"]
                        or previous.get("unclassified_exception") != unknown):
                    return previous, 0
                old_path = self.root / container_to_host(self.workspace, previous["witness"]).relative_to(self.canonical_root)
                upgrade = {"witness": previous["witness"], "sha256": digest(old_path)}
            destination = self.root / "inputs" / sha
            retained = self.root / "evidence" / (sha + "-branches-" + uuid.uuid4().hex if upgrade else sha)
            retained.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.TemporaryDirectory(prefix=".jvm-evidence-", dir=retained.parent) as temporary:
                staging = Path(temporary) / "witness"
                staging.mkdir()
                for name in ("input", "execution.log", "coverage.xml", "coverage.json", "witness.json"):
                    shutil.copyfile(path.parent / name, staging / name)
                if (path.parent / "coverage-classfiles.tsv").is_file():
                    shutil.copyfile(path.parent / "coverage-classfiles.tsv", staging / "coverage-classfiles.tsv")
                if "bytecode_branches" in coverage:
                    for name in ("coverage.exec", "branches.tsv.gz", "branch-tool.java", "branch-analysis.json"):
                        shutil.copyfile(path.parent / name, staging / name)
                if retained.exists():
                    # No seed row exists, so an earlier interrupted publication
                    # was never accepted. Preserve it before publishing atomically.
                    orphan = self.root / "orphans" / (sha + "-" + uuid.uuid4().hex)
                    orphan.parent.mkdir(exist_ok=True)
                    retained.replace(orphan)
                staging.replace(retained)
            if destination.exists() and digest(destination) != sha:
                orphan = self.root / "orphans" / (sha + "-input-" + uuid.uuid4().hex)
                orphan.parent.mkdir(exist_ok=True)
                destination.replace(orphan)
            if not destination.exists():
                try:
                    destination.hardlink_to(retained / "input")
                except OSError:
                    with tempfile.TemporaryDirectory(prefix=".jvm-input-", dir=destination.parent) as temporary:
                        staging = Path(temporary) / "input"
                        shutil.copyfile(retained / "input", staging)
                        staging.replace(destination)
            evidence_path = "/ws/" + (retained / "witness.json").relative_to(self.workspace).as_posix()
            body = {"sha256": sha, "size": destination.stat().st_size, "witness": evidence_path,
                    "coverage": coverage, "fault": saved.get("fault"), "exit_code": saved["exit_code"]}
            if "branch_analysis_error" in saved:
                body["branch_analysis_error"] = saved["branch_analysis_error"]
            if "unclassified_exception" in saved:
                body["unclassified_exception"] = saved["unclassified_exception"]
            if upgrade:
                body["branch_upgrade"] = upgrade
                db.execute("UPDATE seeds SET body=? WHERE hash=?", (json.dumps(body), sha))
            else:
                db.execute("INSERT INTO seeds VALUES (?,?)", (sha, json.dumps(body)))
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
        trials = self.records("trials")
        from fbv3.jvm.mutation_policy import measurement_failed, states
        scheduling = states(self.records("mutators"), trials)
        from fbv3.jvm.call_trace import verify_all
        counts.update(verify_all(self))
        counts.update(identity=self.identity, attempts=counts["trials"],
            gains=sum(t.get("new_features", 0) > 0 for t in trials),
            mutation_errors=sum(t.get("status") == "failed" and not measurement_failed(t) for t in trials),
            mutation_measurement_errors=sum(measurement_failed(t) for t in trials),
            recovered_measurements=sum(t.get("status") == "measured" and bool(t.get("measurement_recovery")) for t in trials),
            mutators_paused=sum(value["status"] == "paused" for value in scheduling.values()),
            engine_scheduling="jazzer_corpus")
        return counts

    def publish(self, destination, summary=None):
        """Publish a checked, portable ledger after its writers have stopped."""
        from fbv3.locks import file_lock
        destination = Path(destination).absolute()
        evidence = destination.relative_to(self.workspace.parent).as_posix()
        if (destination.is_symlink() or destination.exists() and not destination.is_dir()
                or destination.resolve().is_relative_to(self.root.resolve())
                or self.root.is_symlink() or any(path.is_symlink() for path in self.root.rglob("*"))):
            raise ValueError("JVM context publication requires separate regular directories")
        with file_lock(destination.parent / (destination.name + ".publish.lock"), "publish JVM context evidence", wait_s=2):
            with tempfile.TemporaryDirectory(prefix=".jvm-publish-", dir=destination.parent) as temporary:
                staged = Path(temporary) / "ledger"
                shutil.copytree(self.root, staged, ignore=shutil.ignore_patterns("evidence.sqlite3", "evidence.sqlite3-*"))
                with sqlite3.connect(self.path) as original, sqlite3.connect(staged / "evidence.sqlite3") as saved:
                    original.backup(saved)
                verified = Ledger(self.ctx)
                verified.root, verified.path = staged, staged / "evidence.sqlite3"
                verified.require().rebuild_features()
                result = {**(summary or {}), **verified.summary(), "evidence": evidence}
                save(staged / "summary.json", result)
                previous = Path(temporary) / "previous"
                if destination.exists():
                    destination.replace(previous)
                try:
                    staged.replace(destination)
                except BaseException:
                    if previous.exists():
                        previous.replace(destination)
                    raise
        return result


def location(ctx, value):
    from fbv3.jvm.source_encoding import source as encoding
    cited = source_citation(Path(ctx["ws_root"]) / "src", value, encoding=encoding(ctx["jvm"].get("recipe", {})))[0]
    file, line = cited.rsplit(":", 1)
    prefix = ctx["jvm"]["project"] + "/"
    if not file.startswith(prefix):
        raise ValueError("JVM context must name this project's source")
    return {"file": file[len(prefix):], "line": int(line.split("-")[0])}


def hit(coverage, selected):
    return any(x["line"] == selected["line"] and x["instructions_covered"] > 0
               for x in coverage.get("lines", {}).get(selected["file"], []))


def _edge_transition(ledger, context, parent, child):
    # A saved source association belongs to its original measurement version.
    # Later measurements may correct that line while retaining the exact edge.
    anchor = ledger.branch_observation(context["seed_sha256"], context["location"], context["branch_goal"])
    before = anchor if parent == context["seed_sha256"] else ledger.branch_edge(parent, context["branch_goal"])
    after = before if child == parent else ledger.branch_edge(child, context["branch_goal"])
    physical = ("id", "function", "file", "class_sha256", "instruction", "opcode", "edge", "destination", "kind")
    identity = tuple(anchor["record"].get(key) for key in physical)
    if any(tuple(value["record"].get(key) for key in physical) != identity for value in (before, after)):
        raise ValueError("JVM condition transition changed its compiled edge identity")
    return before["taken"], after["taken"]


def condition_observation(ledger, root, child):
    if "branch_goal" in root:
        before, after = _edge_transition(ledger, root, root["seed_sha256"], child)
        return {"kind": "jvm_bytecode", "goal": root["branch_goal"], "before": before, "after": after,
                "transition": after and not before, "condition_status": "unproven"}
    before = hit(ledger.get("seeds", root["seed_sha256"])["coverage"], root["location"])
    after = hit(ledger.get("seeds", child)["coverage"], root["location"])
    return {"kind": "jacoco_line", "location": root["location"], "before": before, "after": after,
            "transition": after and not before, "condition_status": "unproven"}


def mutation_observation(ledger, context, parent, child):
    before, after = _edge_transition(ledger, context, parent, child)
    return {"goal": context["branch_goal"], "parent_taken": before, "child_taken": after,
            "transition": after and not before, "condition_status": "unproven"}


def read_seed_cov(server, target="", input_path="", max_seeds=5, include_features=False, call_path=None):
    ledger = Ledger(server.CTX).require()
    if input_path:
        path = server._to_host(input_path)
        data = read_input(path)
        identifier = hashlib.sha256(data).hexdigest()
        measured = ledger.find_seed(identifier)
        if measured is None:
            witness = execute(server.CTX, path, server._tool_timeout(180))
            measured, _ = ledger.measured(witness)
        else:
            publish_input(server.CTX["jvm"], data, identifier,
                          measured["fault"] or measured.get("unclassified_exception"), measured["exit_code"])
        values = [measured]
    else:
        values = ledger.records("seeds", limit=4000)
    selected = location(server.CTX, target) if target else None
    if selected:
        values.sort(key=lambda item: hit(item["coverage"], selected), reverse=True)
    out = []
    for item in values[:max(1, min(max_seeds, 20))]:
        coverage = item["coverage"]
        evidence = coverage if include_features else probe_response({"coverage": coverage, "witness": item["witness"], "runtime_sha256": ledger.identity},
            (server.CTX.get("function") or {}).get("name", ""))["coverage"]
        if not include_features:
            evidence["lines"] = ({selected["file"]: [line for line in coverage["lines"].get(selected["file"], [])
                if abs(line["line"] - selected["line"]) <= 5]} if selected else {})
        branches = None
        if selected and "bytecode_branches" in coverage:
            all_records = [row for row in ledger.branch_inventory(coverage)
                           if row["file"] == selected["file"] and row["line"] == selected["line"]]
            covered = set(coverage["bytecode_branches"]["covered_ids"])
            branches = {"kind": "jvm_bytecode", "records": [{**row, "covered": row["id"] in covered} for row in all_records[:128]],
                        "total": len(all_records), "truncated": len(all_records) > 128}
        from fbv3.jvm.branch_tool import validated_engine
        upgrade_available = ("bytecode_branches" not in coverage
            and validated_engine((item.get("branch_analysis_error") or {}).get("engine_files")))
        out.append({"sha256": item["sha256"], "size": item["size"], "input_path": server._to_container(ledger.input(item["sha256"])),
            "witness": item["witness"], "evidence": evidence,
            **({"unclassified_exception": item["unclassified_exception"]} if item.get("unclassified_exception") else {}),
            **({"branch_analysis_error": item["branch_analysis_error"]} if "branch_analysis_error" in item else {}),
            **({"branch_upgrade_available": True} if upgrade_available else {}),
            **({"target_branches": branches} if branches is not None else {}),
            **({"target_line_reached": hit(coverage, selected)} if selected else {})})
    return {"ok": True, "identity": ledger.identity, "seeds": out,
            "note": "Default evidence includes bounded method names and covered source lines within five lines of the target. "
                    "Use include_features=true for all covered features or read the retained coverage_json for the complete source inventory. "
                    "Validated engines also expose exact outgoing bytecode edge IDs in target_branches. "
                    "If branch_upgrade_available is true, run jvm_probe on that input to obtain fresh precise evidence. "
                    "bytecode_context shows a bounded original instruction window; it is not a symbolic stack proof. "
                    "Source-level true/false polarity and call order remain unproven."}


def submit_context(server, target, condition, description, seed_sha256, call_path, citations, kind,
                   parent_context_id="", branch_goal=None, jvm_call=None):
    from fbv3.tools.context_guidance import source_citations, origin
    ledger = Ledger(server.CTX).require()
    seed = ledger.get("seeds", seed_sha256)
    if not condition.strip() or not description.strip() or len(condition) > 4096 or len(description) > 4096:
        raise ValueError("give a bounded concrete JVM condition and description")
    if parent_context_id:
        ledger.get("contexts", parent_context_id)
    body = {"location": location(server.CTX, target), "condition": condition, "description": description,
        "seed_sha256": seed_sha256, "call_path": [location(server.CTX, item) for item in call_path],
        "citations": source_citations(server, citations), "kind": kind, "condition_status": "unproven",
        "parent_context_id": parent_context_id, "origin": origin(server)}
    if jvm_call is not None:
        from fbv3.jvm.call_trace import context_evidence
        body["jvm_call"] = context_evidence(ledger, seed_sha256, jvm_call)
    observed = None
    if branch_goal is not None:
        observed = ledger.branch_observation(seed_sha256, body["location"], branch_goal)
        if observed["taken"]:
            raise ValueError("the selected JVM edge is already taken by this seed; choose an untaken edge or a different measured seed")
        body["branch_goal"] = observed["goal"]
    identifier = ledger.put("contexts", body)
    return {"ok": True, "context_id": identifier, "target_line_reached": hit(seed["coverage"], body["location"]),
            "condition_status": "unproven", **({"target_branch": observed} if observed is not None else {}),
            **({"jvm_call": body["jvm_call"]} if "jvm_call" in body else {})}


def run_mutation(ctx, ledger, mutator, parent, command, timeout):
    deadline = time.monotonic() + timeout
    def remaining():
        seconds = deadline - time.monotonic()
        if seconds < 1:
            raise RuntimeError("JVM mutation deadline exhausted")
        return int(seconds)
    if mutator != ledger.get("mutators", mutator["id"]):
        raise ValueError("saved JVM mutator changed")
    pair = (mutator["id"], parent)
    with sqlite3.connect(ledger.path) as db:
        saved = db.execute("SELECT body FROM trials WHERE mutator=? AND parent=?", pair).fetchone()
    previous_raw = saved[0] if saved else None
    previous = json.loads(previous_raw) if previous_raw is not None else None
    if previous is not None:
        from fbv3.jvm.mutation_policy import recoverable_measurement
        if not recoverable_measurement(previous, ledger.seed_hashes()):
            return previous
    source = ledger.input(parent)
    script = ledger.root / "scripts" / (mutator["id"] + ".py")
    from fbv3.files import atomic_create_text
    try:
        atomic_create_text(script, mutator["code"])
    except FileExistsError:
        pass
    if script.read_text() != mutator["code"]:
        raise ValueError("saved JVM mutator changed")
    work = Path(tempfile.mkdtemp(prefix="jvm-mutation-", dir=ledger.workspace / "coverage"))
    to_container = lambda p: "/ws/" + p.relative_to(ledger.workspace).as_posix()
    trial = {"mutator_id": mutator["id"], "parent_sha256": parent, "new_features": 0}
    if previous is not None:
        trial["measurement_recovery"] = {"previous_trial": previous, "previous_trial_sha256": key(previous)}
    failure_stage = "mutation"
    try:
        result = command(["python3", "-S", "-P", "/opt/fbv3/mutator_runner.py", to_container(script),
                          to_container(source), to_container(work / "input")], min(12, remaining()))
        trial["runner"] = result
        try:
            info = json.loads(result["stdout"].strip().splitlines()[-1])
            if not isinstance(info, dict):
                raise ValueError("runner result must be an object")
        except (ValueError, IndexError):
            raise RuntimeError("JVM mutator did not return a valid runner result "
                f"(exit {result.get('exit_code')}): " + str(result.get("stderr", ""))[-500:]) from None
        if result["exit_code"] or info.get("ok") is not True:
            raise ValueError(str(info.get("error") or result.get("stderr") or "mutator failed"))
        output_data = read_input(work / "input")
        output_sha = hashlib.sha256(output_data).hexdigest()
        if digest(source) != parent:
            raise ValueError("invalid JVM mutation output or changed seed")
        trial["output_sha256"] = output_sha
        if previous is not None and output_sha != previous["output_sha256"]:
            raise ValueError("JVM mutation recovery output differs from the original execution")
        failure_stage = "measurement"
        measured = ledger.find_seed(output_sha)
        if previous is not None and measured is None:
            raise ValueError("JVM mutation recovery lost its retained measurement")
        if measured is None:
            witness = execute(ctx, work / "input", remaining())
            trial["witness"] = witness["witness"]
            measured, added = ledger.measured(witness)
        else:
            added = 0
            trial["measurement_reused"] = True
            publish_input(ctx["jvm"], output_data, output_sha,
                          measured["fault"] or measured.get("unclassified_exception"), measured["exit_code"])
        trial.update(output_sha256=measured["sha256"], witness=measured["witness"], new_features=added,
                     fault=measured["fault"], status="measured")
        if measured.get("unclassified_exception"):
            trial["unclassified_exception"] = measured["unclassified_exception"]
        context = ledger.get("contexts", mutator["context_id"])
        if "branch_goal" in context:
            trial["target_branch"] = mutation_observation(ledger, context, parent, measured["sha256"])
    except (ValueError, RuntimeError, OSError, IndexError) as exc:
        trial.update(status="failed", failure_stage=failure_stage, error=str(exc))
    finally:
        shutil.rmtree(work, ignore_errors=True)
    with sqlite3.connect(ledger.path) as db:
        if previous_raw is None:
            db.execute("INSERT OR IGNORE INTO trials VALUES (?,?,?)", (*pair, json.dumps(trial)))
        else:
            db.execute("UPDATE trials SET body=? WHERE mutator=? AND parent=? AND body=?",
                       (json.dumps(trial), *pair, previous_raw))
        return json.loads(db.execute("SELECT body FROM trials WHERE mutator=? AND parent=?", pair).fetchone()[0])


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
    from fbv3.jvm.mutation_policy import states
    mutators, trials = ledger.records("mutators"), ledger.records("trials")
    return {"ok": True, "summary": ledger.summary(),
        "contexts": [ledger.get("contexts", context_id)] if context_id else ledger.records("contexts"),
        "mutators": [ledger.get("mutators", mutator_id)] if mutator_id else mutators,
        "mutation_scheduling": states(mutators, trials), "trials": trials[-20:]}
