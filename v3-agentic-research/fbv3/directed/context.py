"""Persistent execution evidence shared by agents and runtime guidance."""

from __future__ import annotations

import gzip
import hashlib
import json
import re
import sqlite3
import os
import stat
import tempfile
import shutil
import uuid
from contextlib import contextmanager, closing
import time
from pathlib import Path

from fbv3.files import atomic_text, atomic_create_text
from fbv3.fuzz.seed_coverage import location_hit, merge_line_spans

MAX_INPUT = 8 * 1024 * 1024
INFRASTRUCTURE_RETRIES = 3
INFRASTRUCTURE_RETRY_SECONDS = 30


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def file_digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def read_input(path: Path) -> bytes:
    """Read the opened regular file within the context input-size bound."""
    if path.is_symlink():
        raise ValueError("context input is a symbolic link")
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_INPUT:
            raise ValueError("context input must be a bounded regular file")
        data = stream.read(MAX_INPUT + 1)
        if len(data) > MAX_INPUT:
            raise ValueError("context input grew beyond its size limit")
        return data


def canonical(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def checked_definition(text: str, key: str, kind: str, prefix: str = "") -> dict:
    body = json.loads(text)
    if not isinstance(body, dict) or digest((prefix + canonical(body)).encode()) != key:
        raise ValueError(f"saved {kind} was modified")
    return body


def replacement_id(body: dict) -> str:
    value = body.get("replaces_mutator_id", "")
    if not isinstance(value, str) or value and not re.fullmatch(r"[0-9a-f]{64}", value):
        raise ValueError("invalid mutator replacement identity")
    return value


def observed_path(evidence: dict, locations: list[dict]) -> dict:
    """Coverage of candidate locations does not establish their execution order."""
    path = [{"file": loc["file"], "line": loc["line"], "line_reached": location_hit(evidence, loc)}
            for loc in locations]
    prefix = next((i for i, loc in enumerate(path) if not loc["line_reached"]), len(path))
    return {"call_path": path, "covered_prefix": prefix, "path_order": "unproven"}


def copy_regular(source: Path, destination: Path, *, maximum: int | None = None, deadline=None, stopped=None) -> None:
    """Copy the opened regular file, not a path that can change during export."""
    from fbv3.budget import remaining_timeout
    remaining_timeout(1, deadline, stopped)
    if source.is_symlink():
        raise ValueError("context evidence must not be a symbolic link")
    descriptor = os.open(source, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or maximum is not None and info.st_size > maximum:
            raise ValueError("invalid context evidence file")
        with destination.open("xb") as output:
            copied = 0
            for data in iter(lambda: stream.read(1024 * 1024), b""):
                remaining_timeout(1, deadline, stopped)
                copied += len(data)
                if maximum is not None and copied > maximum:
                    raise ValueError("context evidence grew beyond its size limit")
                output.write(data)


def coverage_features(raw: bytes, evidence: dict, input_sha256: str, *, branch_checks=()) -> list[str]:
    from fbv3.fuzz.seed_coverage import branch_observation, summarize
    if evidence.get("input_sha256", input_sha256) != input_sha256:
        raise ValueError("saved context coverage belongs to a different input")
    if digest(raw) != evidence["export_sha256"]:
        raise ValueError("saved context coverage was modified")
    data = json.loads(raw)
    version = evidence.get("summary_version", 1)
    summary = summarize(data, version=version)
    if data.get("type") != "llvm.coverage.json.export" or summary != {
            "features": evidence["features"], "lines": evidence["lines"]}:
        raise ValueError("saved context coverage summary does not match its LLVM export")
    for location, goal, expected in branch_checks:
        observed = branch_observation(data, location, goal)
        if expected is not None and observed["count"] != expected:
            raise ValueError("saved target branch count does not match its LLVM export")
    return (summary if version == 2 else summarize(data, version=2))["features"]


def verify_coverage_export(path: Path, evidence: dict, input_sha256: str, *, branch_checks=()) -> list[str]:
    with gzip.open(path, "rb") as stream:
        return coverage_features(stream.read(), evidence, input_sha256, branch_checks=branch_checks)


def witness_ids(body: dict, field="reach_witnesses") -> list[str]:
    if field not in ("reach_witnesses", "execution_witnesses"):
        raise ValueError("invalid exploration witness category")
    values = body.get(field, [])
    if (not isinstance(values, list) or len(values) > 8 or any(
            not isinstance(key, str) or not re.fullmatch(r"[0-9a-f]{64}", key) for key in values)):
        raise ValueError("invalid exploration " + field + " references")
    return values


def witness_references(db, field="reach_witnesses") -> dict[str, str]:
    references = {}
    tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    rows = list(db.execute("SELECT seed,body FROM exploration_attempts")) if "exploration_attempts" in tables else []
    for seed, text in rows:
        for key in witness_ids(json.loads(text), field):
            if key in references and references[key] != seed:
                raise ValueError(field + " witness references different inputs")
            references[key] = seed
    if field == "execution_witnesses":
        for value in mutation_execution_references(db):
            key, seed = value["identity"], value["input_sha256"]
            if key in references and references[key] != seed:
                raise ValueError(field + " witness references different inputs")
            references[key] = seed
    return references


def mutation_execution_references(db) -> list[dict]:
    tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    values = []
    for table in ("attempts", "attempt_errors"):
        if table not in tables:
            continue
        for mutator, text in db.execute("SELECT mutator,result FROM " + table):
            result = json.loads(text)
            if not isinstance(result, dict) or "execution_witness" not in result:
                continue
            key, child = result["execution_witness"], result.get("child_sha256")
            if (not isinstance(key,str) or not re.fullmatch(r"[0-9a-f]{64}",key)
                    or not isinstance(child,str) or not re.fullmatch(r"[0-9a-f]{64}",child)
                    or type(result.get("exit_code")) is not int or not isinstance(result.get("crash_class"),str)):
                raise ValueError("invalid mutation execution witness reference")
            values.append({"identity":key,"input_sha256":child,"mutator_id":mutator,
                           "exit_code":result["exit_code"],"crash_class":result["crash_class"]})
    return values


def verify_mutation_executions(root: Path, manifest: dict, references: list[dict], *, deadline=None, stopped=None) -> None:
    from fbv3.budget import remaining_timeout
    from fbv3.fuzz.target_witness import read
    for expected in references:
        remaining_timeout(1, deadline, stopped)
        actual = read(root / "execution-witnesses", expected["identity"],
                      input_path=root / "inputs" / expected["input_sha256"], manifest=manifest)
        if (actual.get("identity_unchanged") is not True or any(actual.get(key) != value
                for key,value in expected.items() if key != "identity")):
            raise ValueError("saved mutation result does not match its execution witness")


def verify_execution_identity(value: dict, manifest: dict, prefix: str) -> None:
    expected = {"binary_sha256":manifest.get(prefix + "_sha256")}
    if isinstance(value,dict) and "runtime_sha256" in value:
        expected["runtime_sha256"] = manifest.get(prefix + "_runtime_sha256")
    if value != expected or not expected["binary_sha256"]:
        raise ValueError("saved " + prefix + " execution identity does not match its context")


def _attempt_gained(result: dict) -> bool:
    return bool(result.get("new_features") or result.get("target_line_newly_reached")
                or result.get("target_branch_newly_taken") or result.get("crashed"))


def _mutator_status(trials: int, gains: int, failures: int) -> str:
    if failures >= 3 or trials >= 32 and gains == 0:
        return "paused"
    return "active" if gains else "pending"


def verify_ledger(db, manifest=None) -> dict:
    """Validate content-addressed definitions before they can be restored or cited."""
    tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if not {"seeds", "contexts", "mutators", "attempts"}.issubset(tables):
        raise ValueError("saved context evidence is missing required tables")
    if db.execute("PRAGMA foreign_key_check").fetchone() is not None:
        raise ValueError("saved context evidence has broken references")
    if manifest is not None:
        for text, in db.execute("SELECT evidence FROM seeds"):
            evidence = json.loads(text)
            if "runtime" in evidence:
                verify_execution_identity(evidence["runtime"],manifest,"coverage")
    witness_references(db)
    witness_references(db, "execution_witnesses")
    contexts = {key: checked_definition(body,key,"context definition")
                for key, body in db.execute("SELECT id,body FROM contexts")}
    branch_checks = {}
    for key, body in contexts.items():
        if body.get("parent_context_id") and body["parent_context_id"] not in contexts:
            raise ValueError("saved context prerequisite is missing")
        if body.get("seed_sha256") and db.execute("SELECT 1 FROM seeds WHERE hash=?", (body["seed_sha256"],)).fetchone() is None:
            raise ValueError("saved context evidence seed is missing")
        if "branch_goal" in body:
            from fbv3.fuzz.seed_coverage import normalize_branch_goal
            if not body.get("seed_sha256") or normalize_branch_goal(body["branch_goal"]) != body["branch_goal"]:
                raise ValueError("saved context branch identity is invalid")
            branch_checks.setdefault(body["seed_sha256"], []).append((body["location"], body["branch_goal"], None))
    mutator_contexts, mutator_stats, mutator_codes, replacements = {}, {}, {}, {}
    for key, context, body, status, trials, gains, failures in db.execute(
            "SELECT id,context_id,body,status,trials,gains,failures FROM mutators"):
        definition = checked_definition(body,key,"context mutator",context + "\0")
        mutator_codes[key] = digest(canonical(definition.get("code")).encode())
        replacements[key] = replacement_id(definition)
        mutator_contexts[key] = context
        mutator_stats[key] = {"actual":(trials,gains,failures,status), "expected":[0,0,0]}
    for key, previous in replacements.items():
        if previous and (previous == key or previous not in mutator_codes
                or mutator_contexts[previous] != mutator_contexts[key]
                or mutator_codes[previous] == mutator_codes[key]):
            raise ValueError("saved mutator replacement has invalid provenance")
    for table in ("attempts", "attempt_errors"):
        if table not in tables:
            continue
        for mutator, parent, text in db.execute("SELECT mutator,parent,result FROM " + table):
            result = json.loads(text)
            if not isinstance(result, dict):
                raise ValueError("saved mutation attempt is not an object")
            if table == "attempts":
                stats = mutator_stats[mutator]["expected"]
                stats[0] += 1
                stats[1] += _attempt_gained(result)
                stats[2] += bool(result.get("error"))
            if manifest is not None and "sanitizer_runtime" in result:
                verify_execution_identity(result["sanitizer_runtime"],manifest,"sanitizer")
            if "new_features" in result and (type(result["new_features"]) is not int or result["new_features"] < 0):
                raise ValueError("saved mutation feature gain is invalid")
            if "target_line_newly_reached" in result:
                context = contexts[mutator_contexts[mutator]]
                measured = [db.execute("SELECT evidence FROM seeds WHERE hash=?", (sha,)).fetchone()
                            for sha in (parent, result.get("child_sha256", ""))]
                if "location" not in context or any(row is None for row in measured):
                    raise ValueError("saved mutation line observation lacks measured input")
                before, after = (location_hit(json.loads(row[0]), context["location"]) for row in measured)
                if result["target_line_newly_reached"] is not (after and not before):
                    raise ValueError("saved mutation line observation does not match its measured inputs")
            if "target_branch" not in result:
                if "target_branch_newly_taken" in result:
                    raise ValueError("saved mutation branch observation is missing")
                continue
            branch = result["target_branch"]
            context = contexts[mutator_contexts[mutator]]
            counts = [branch.get("parent_count"), branch.get("child_count")] if isinstance(branch,dict) else []
            if (len(counts) != 2 or any(type(count) is not int or count < 0 for count in counts)
                    or branch.get("goal") != context.get("branch_goal") or "branch_goal" not in context
                    or result.get("target_branch_newly_taken") is not (counts[0] == 0 and counts[1] > 0)):
                raise ValueError("saved mutation branch observation is invalid")
            for sha, count in ((parent, counts[0]), (result.get("child_sha256", ""), counts[1])):
                if db.execute("SELECT 1 FROM seeds WHERE hash=?", (sha,)).fetchone() is None:
                    raise ValueError("saved mutation branch observation lacks measured input")
                branch_checks.setdefault(sha, []).append((context["location"], context["branch_goal"], count))
    for stats in mutator_stats.values():
        expected = stats["expected"]
        if stats["actual"] != (*expected, _mutator_status(*expected)):
            raise ValueError("saved mutator statistics do not match its completed attempts")
    if "exploration_attempts" in tables:
        for key, seed, body in db.execute("SELECT id,seed,body FROM exploration_attempts"):
            decoded = checked_definition(body,key,"exploration attempt")
            if decoded.get("seed_sha256") != seed:
                raise ValueError("saved exploration attempt was modified")
            row = db.execute("SELECT evidence FROM seeds WHERE hash=?", (seed,)).fetchone()
            if row is None or decoded.get("context_id") and decoded["context_id"] not in contexts:
                raise ValueError("saved exploration attempt has missing evidence")
            evidence = json.loads(row[0])
            expected = observed_path(evidence, decoded["call_path"])
            if (any(decoded.get(k) != value for k, value in expected.items())
                    or decoded.get("target_line_reached") is not location_hit(evidence, decoded["target"])
                    or decoded.get("condition_status") != "unproven"):
                raise ValueError("saved exploration coverage does not match its measured seed")
    if manifest is not None:
        from fbv3.directed.conditions import verify as verify_conditions
        observations = verify_conditions(db, digest(canonical(manifest).encode()), contexts,
            {row[0] for row in db.execute("SELECT hash FROM seeds")}, mutator_contexts)
        for task, observation in observations:
            root = contexts[task["root_context_id"]]
            parent, child = root["seed_sha256"], observation["seed_sha256"]
            if observation.get("kind") != "llvm_branch" or observation.get("goal") != root.get("branch_goal"):
                raise ValueError("saved condition observation changed its original branch")
            counts = (observation.get("parent_count"), observation.get("child_count"))
            if (any(type(n) is not int or n < 0 for n in counts)
                    or observation.get("parent_seed_sha256") != parent
                    or observation.get("transition") is not (counts[0] == 0 and counts[1] > 0)):
                raise ValueError("saved condition observation has invalid branch counts")
            for sha, count in zip((parent, child), counts):
                branch_checks.setdefault(sha, []).append((root["location"], root["branch_goal"], count))
    return branch_checks


class ContextStore:
    def __init__(self, root: Path, identity: str):
        if not re.fullmatch(r"[0-9a-f]{64}", identity):
            raise ValueError("invalid context identity")
        workspace = Path(root).resolve()
        self.root = workspace / "state/context" / identity
        if not self.root.resolve().is_relative_to(workspace):
            raise ValueError("context state leaves its workspace")
        self.identity = identity
        self.path = self.root / "evidence.sqlite3"

    def manifest(self) -> dict:
        value = json.loads((self.root / "manifest.json").read_text())
        if digest(canonical(value).encode()) != self.identity:
            raise ValueError("saved context manifest was modified")
        return value

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.path, timeout=30)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        try:
            with db:
                yield db
        finally:
            db.close()

    def initialize(self, manifest: dict) -> None:
        if digest(canonical(manifest).encode()) != self.identity:
            raise ValueError("context manifest does not match its identity")
        self.root.mkdir(parents=True, exist_ok=True)
        for name in ("inputs", "exports"):
            (self.root / name).mkdir(exist_ok=True)
        atomic_text(self.root / "manifest.json", canonical(manifest) + "\n")
        with self.connect() as db:
            self._initialize_schema(db)

    @staticmethod
    def _initialize_schema(db, *, rebuild_features: bool = True) -> None:
        db.executescript("""
                CREATE TABLE IF NOT EXISTS seeds(hash TEXT PRIMARY KEY, size INTEGER NOT NULL,
                    evidence TEXT NOT NULL, measured REAL NOT NULL);
                CREATE INDEX IF NOT EXISTS seeds_by_measurement ON seeds(measured DESC);
                CREATE TABLE IF NOT EXISTS features(feature TEXT PRIMARY KEY) WITHOUT ROWID;
                CREATE TABLE IF NOT EXISTS metadata(key TEXT PRIMARY KEY, value TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS contexts(id TEXT PRIMARY KEY, body TEXT NOT NULL, created REAL NOT NULL);
                CREATE TABLE IF NOT EXISTS mutators(id TEXT PRIMARY KEY, context_id TEXT NOT NULL REFERENCES contexts(id),
                    body TEXT NOT NULL, status TEXT NOT NULL, trials INTEGER NOT NULL DEFAULT 0,
                    gains INTEGER NOT NULL DEFAULT 0, failures INTEGER NOT NULL DEFAULT 0, created REAL NOT NULL);
                CREATE TABLE IF NOT EXISTS attempts(mutator TEXT NOT NULL REFERENCES mutators(id),
                    parent TEXT NOT NULL REFERENCES seeds(hash), result TEXT NOT NULL,
                    created REAL NOT NULL, PRIMARY KEY(mutator,parent));
                CREATE TABLE IF NOT EXISTS attempt_errors(id INTEGER PRIMARY KEY,
                    mutator TEXT NOT NULL REFERENCES mutators(id), parent TEXT NOT NULL REFERENCES seeds(hash),
                    result TEXT NOT NULL, created REAL NOT NULL);
                CREATE INDEX IF NOT EXISTS attempt_errors_by_parent ON attempt_errors(mutator,parent,created);
                CREATE TABLE IF NOT EXISTS exploration_attempts(id TEXT PRIMARY KEY,
                    seed TEXT NOT NULL REFERENCES seeds(hash), body TEXT NOT NULL, created REAL NOT NULL);
                CREATE INDEX IF NOT EXISTS exploration_attempts_by_time ON exploration_attempts(created DESC);
        """)
        from fbv3.directed.conditions import initialize as initialize_conditions
        initialize_conditions(db)
        if rebuild_features and db.execute("SELECT 1 FROM metadata WHERE key='feature_index_v1'").fetchone() is None:
            db.execute("DELETE FROM metadata WHERE key='feature_index_v2'")
            for row in db.execute("SELECT evidence FROM seeds"):
                db.executemany("INSERT OR IGNORE INTO features VALUES (?)",
                               ((feature,) for feature in json.loads(row[0])["features"]))
            db.execute("INSERT INTO metadata VALUES ('feature_index_v1','complete')")

    def _upgrade_feature_index(self, db) -> None:
        """Index old LLVM exports before attributing any version-2 novelty."""
        if db.execute("SELECT 1 FROM metadata WHERE key='feature_index_v2'").fetchone():
            return
        db.execute("DELETE FROM features")
        for sha, text in db.execute("SELECT hash,evidence FROM seeds"):
            features = verify_coverage_export(self.root / "exports" / (sha + ".json.gz"), json.loads(text), sha)
            db.executemany("INSERT OR IGNORE INTO features VALUES (?)", ((feature,) for feature in features))
        db.execute("INSERT INTO metadata VALUES ('feature_index_v2','complete')")

    def restore_from(self, workspace: Path, *, previous_identity: str = "", manifest: dict | None = None,
                     deadline=None, stopped=None) -> bool:
        """Copy checked evidence, including a verified v1 runtime migration."""
        from fbv3.budget import remaining_timeout
        previous = ContextStore(workspace, previous_identity or self.identity)
        if self.root.exists() or not previous.path.is_file():
            return False
        remaining_timeout(1, deadline, stopped)
        original_manifest = previous.manifest()
        target_manifest = original_manifest if manifest is None else manifest
        if digest(canonical(target_manifest).encode()) != self.identity:
            raise ValueError("restored context manifest does not match its identity")
        if previous.identity != self.identity:
            # The only supported identity migration adds complete runtime
            # bundle hashes. Never relabel evidence from another source,
            # harness, sanitizer, or executable.
            legacy = {k:v for k,v in target_manifest.items()
                      if k not in ("sanitizer_runtime_sha256", "coverage_runtime_sha256")}
            legacy["format"] = "fbv3-context-v1"
            if target_manifest.get("format") != "fbv3-context-v2" or legacy != original_manifest:
                raise ValueError("unsupported context identity migration")
            from fbv3.fuzz.runtime_identity import compatible
            current = self.root.parents[2]
            for kind, prefix in (("address", "sanitizer"), ("coverage", "coverage")):
                remaining_timeout(1, deadline, stopped)
                runtime = current / "out" / kind
                expected = target_manifest.get(prefix + "_runtime_sha256")
                if (not expected or compatible(Path(workspace), runtime, kind, target_manifest["binary"], deadline=deadline) != expected
                        or file_digest(runtime / target_manifest["binary"]) != target_manifest[prefix + "_sha256"]):
                    return False
        self.root.parent.mkdir(parents=True, exist_ok=True)
        staging = self.root.parent / (".restore-" + uuid.uuid4().hex)
        staging.mkdir()
        try:
            for name in ("inputs", "exports"):
                (staging / name).mkdir()
            with closing(sqlite3.connect(previous.path.as_uri() + "?mode=ro", uri=True)) as src:
                with closing(sqlite3.connect(staging / "evidence.sqlite3")) as dst:
                    src.backup(dst, pages=128, progress=lambda *args: remaining_timeout(1, deadline, stopped))
                    remaining_timeout(1, deadline, stopped)
                    branch_checks = verify_ledger(dst,original_manifest)
                    witnesses = witness_references(dst)
                    executions = witness_references(dst, "execution_witnesses")
                    mutation_executions = mutation_execution_references(dst)
                    self._initialize_schema(dst, rebuild_features=False)
                    children = {json.loads(row[0]).get("child_sha256", "") for row in
                                dst.execute("SELECT result FROM attempts")}
                    children.update(json.loads(row[0]).get("child_sha256", "") for row in
                                    dst.execute("SELECT result FROM attempt_errors"))
                    restored_seeds = set()
                    # Rebuild the derived index while checking the exports we
                    # must already read. A resumed worker must not repeat this
                    # whole pass during its first new seed measurement.
                    with dst:
                        dst.execute("DELETE FROM features")
                        dst.execute("DELETE FROM metadata WHERE key IN ('feature_index_v1','feature_index_v2')")
                        for sha, evidence in dst.execute("SELECT hash,evidence FROM seeds"):
                            remaining_timeout(1, deadline, stopped)
                            source = previous.input_path(sha)
                            export = previous.root / "exports" / (sha + ".json.gz")
                            copied_input = staging / "inputs" / sha
                            copied_export = staging / "exports" / export.name
                            copy_regular(source, copied_input, maximum=MAX_INPUT, deadline=deadline, stopped=stopped)
                            if file_digest(copied_input) != sha:
                                raise ValueError("saved context input was modified")
                            copy_regular(export, copied_export, deadline=deadline, stopped=stopped)
                            features = verify_coverage_export(copied_export, json.loads(evidence), sha,
                                                              branch_checks=branch_checks.get(sha, ()))
                            remaining_timeout(1, deadline, stopped)
                            dst.executemany("INSERT OR IGNORE INTO features VALUES (?)", ((feature,) for feature in features))
                            restored_seeds.add(sha)
                        dst.executemany("INSERT INTO metadata VALUES (?, 'complete')",
                                        ((key,) for key in ('feature_index_v1','feature_index_v2')))
            for sha in children - {""} - restored_seeds:
                source = previous.input_path(sha)
                copied_input = staging / "inputs" / sha
                copy_regular(source, copied_input, maximum=MAX_INPUT, deadline=deadline, stopped=stopped)
                if file_digest(copied_input) != sha:
                    raise ValueError("saved context mutation was modified")
            from fbv3.fuzz.reach_witness import copy as copy_witness
            for key, seed in witnesses.items():
                copy_witness(previous.root / "reach-witnesses", staging / "reach-witnesses", key,
                    input_path=staging / "inputs" / seed, manifest=original_manifest, deadline=deadline, stopped=stopped)
            from fbv3.fuzz.target_witness import copy as copy_execution
            for key, seed in executions.items():
                copy_execution(previous.root / "execution-witnesses", staging / "execution-witnesses", key,
                    input_path=staging / "inputs" / seed, manifest=original_manifest, deadline=deadline, stopped=stopped)
            verify_mutation_executions(staging, original_manifest, mutation_executions, deadline=deadline, stopped=stopped)
            atomic_text(staging / "manifest.json", canonical(target_manifest) + "\n")
            atomic_text(staging / "restored_from.json", canonical({"workspace": str(workspace),
                "identity": previous.identity, "restored_identity": self.identity}) + "\n")
            remaining_timeout(1, deadline, stopped)
            staging.rename(self.root)
            return True
        finally:
            shutil.rmtree(staging, ignore_errors=True)

    def input_path(self, sha: str) -> Path:
        if not re.fullmatch(r"[0-9a-f]{64}", sha):
            raise ValueError("expected a full SHA-256 input identity")
        return self.root / "inputs" / sha

    def verified_input(self, sha: str, *, deadline=None) -> Path:
        from fbv3.triage import sha256
        path = self.input_path(sha)
        if (path.parent.is_symlink() or path.is_symlink() or not path.is_file()
                or sha256(path, deadline=deadline) != sha):
            raise ValueError("saved context input was modified")
        return path

    def stage_input(self, data: bytes) -> str:
        if len(data) > MAX_INPUT:
            raise ValueError("input exceeds the measurement limit")
        sha = digest(data)
        path = self.input_path(sha)
        descriptor, temporary = tempfile.mkstemp(prefix=".input-", dir=path.parent)
        try:
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(data)
            try:
                os.link(temporary, path)
            except FileExistsError:
                self.verified_input(sha)
        finally:
            Path(temporary).unlink(missing_ok=True)
        return sha

    def add_seed(self, data: bytes, measurement: dict) -> str:
        return self.add_seed_with_delta(data, measurement)[0]

    def add_seed_with_delta(self, data: bytes, measurement: dict) -> tuple[str, int]:
        """Atomically record a measurement and count features new to all saved evidence."""
        if len(data) > MAX_INPUT:
            raise ValueError("input exceeds the measurement limit")
        sha = self.stage_input(data)
        raw = measurement["export"]
        if measurement["evidence"].get("input_sha256", sha) != sha:
            raise ValueError("coverage evidence belongs to a different input")
        if digest(raw) != measurement["evidence"]["export_sha256"]:
            raise ValueError("coverage export digest mismatch")
        if "runtime" in measurement["evidence"]:
            verify_execution_identity(measurement["evidence"]["runtime"],self.manifest(),"coverage")
        features = coverage_features(raw, measurement["evidence"], sha)
        from fbv3.locks import file_lock
        with file_lock(self.root / ".seed-write.lock", "save seed evidence", wait_s=30):
            if self.seed(sha) is not None:
                return sha, 0
            export = self.root / "exports" / (sha + ".json.gz")
            with gzip.open(export, "wb") as out:
                out.write(raw)
            with self.connect() as db:
                self._upgrade_feature_index(db)
                db.execute("INSERT INTO seeds VALUES (?,?,?,?)",
                           (sha, len(data), canonical(measurement["evidence"]), time.time()))
                before = db.total_changes
                db.executemany("INSERT OR IGNORE INTO features VALUES (?)",
                               ((feature,) for feature in features))
                added = db.total_changes - before
        return sha, added

    def seeds(self, location: dict | None = None, limit: int = 1000, *, lines_only: bool = False) -> list[dict]:
        """Read measured inputs, optionally retaining only line facts for scheduling."""
        limit = max(1, int(limit))
        values = []
        with self.connect() as db:
            suffix = " FROM seeds ORDER BY measured DESC" + (" LIMIT ?" if location is None else "")
            parameters = (limit,) if location is None else ()
            compact_query = lines_only
            try:
                rows = db.execute("SELECT " + ("hash,size,measured,json_extract(evidence,'$.lines') AS lines"
                                  if compact_query else "*") + suffix, parameters)
            except sqlite3.OperationalError as exc:
                if not compact_query or "no such function: json_extract" not in str(exc).lower():
                    raise
                # Python installations linked against older SQLite builds may
                # lack JSON1. They retain the same selection facts and order.
                compact_query = False
                rows = db.execute("SELECT *" + suffix, parameters)
            for row in rows:
                if compact_query:
                    value = {key:row[key] for key in ("hash", "size", "measured")}
                    value["evidence"] = {"lines":json.loads(row["lines"] or "{}")}
                else:
                    value = {**dict(row), "evidence": json.loads(row["evidence"])}
                if location is None or location_hit(value["evidence"], location):
                    if lines_only:
                        value["evidence"] = {"lines":{name:merge_line_spans(spans)
                            for name, spans in value["evidence"].get("lines", {}).items()}}
                    values.append(value)
                    if len(values) >= limit:
                        break
        return values

    def seed(self, sha: str) -> dict | None:
        self.input_path(sha)
        with self.connect() as db:
            row = db.execute("SELECT * FROM seeds WHERE hash=?", (sha,)).fetchone()
        return {**dict(row), "evidence": json.loads(row["evidence"])} if row else None

    def branch_evidence(self, sha: str, location: dict) -> dict:
        from fbv3.fuzz.seed_coverage import branches_at
        return branches_at(self._seed_export(sha), location)

    def branch_observation(self, sha: str, location: dict, goal: dict) -> dict:
        from fbv3.fuzz.seed_coverage import branch_observation
        return branch_observation(self._seed_export(sha), location, goal)

    def _seed_export(self, sha: str) -> dict:
        seed = self.seed(sha)
        if seed is None:
            raise ValueError("branch evidence requires a measured input")
        with gzip.open(self.root / "exports" / (sha + ".json.gz"), "rb") as stream:
            raw = stream.read()
        if digest(raw) != seed["evidence"]["export_sha256"]:
            raise ValueError("saved context coverage was modified")
        return json.loads(raw)

    def add_context(self, body: dict) -> str:
        text = canonical(body)
        key = digest(text.encode())
        with self.connect() as db:
            db.execute("INSERT OR IGNORE INTO contexts VALUES (?,?,?)", (key, text, time.time()))
        return key

    def context(self, key: str) -> dict:
        with self.connect() as db:
            row = db.execute("SELECT body FROM contexts WHERE id=?", (key,)).fetchone()
        if row is None:
            raise ValueError("unknown context")
        return checked_definition(row[0],key,"context definition")

    def contexts(self) -> list[dict]:
        with self.connect() as db:
            rows = db.execute("SELECT id,body FROM contexts ORDER BY created").fetchall()
        return [{**checked_definition(row["body"],row["id"],"context definition"), "id":row["id"]}
                for row in rows]

    def add_mutator(self, context: str, body: dict) -> str:
        self.context(context)
        if previous := replacement_id(body):
            original = self.mutator(previous)
            if original["context_id"] != context or original["body"].get("code") == body.get("code"):
                raise ValueError("replacement must change the original mutator's code for the same context")
        text = canonical(body)
        key = digest((context + "\0" + text).encode())
        with self.connect() as db:
            db.execute("INSERT OR IGNORE INTO mutators(id,context_id,body,status,created) VALUES (?,?,?,?,?)",
                       (key, context, text, "pending", time.time()))
        return key

    def _mutator_rows(self, fields: str, *, include_paused: bool = False,
                      context_id: str = "", limit: int | None = None):
        with self.connect() as db:
            # Retryable infrastructure failures still consumed a worker slot.
            # Count them for fair dispatch without treating them as code faults.
            conditions, parameters = ([] if include_paused else ["status IN ('pending','active')"]), []
            if context_id:
                conditions.append("context_id=?")
                parameters.append(context_id)
            query = "SELECT " + fields + " FROM mutators" + (" WHERE " + " AND ".join(conditions) if conditions else "")
            suffix = ""
            if limit is not None:
                suffix = " LIMIT ?"
                parameters.append(max(1, min(1000, int(limit))))
            try:
                rows = db.execute(query + " ORDER BY trials + (SELECT COUNT(*) FROM attempt_errors e WHERE e.mutator=mutators.id),"
                                  " gains DESC,created,id" + suffix, parameters).fetchall()
            except sqlite3.OperationalError as exc:
                if "no such table: attempt_errors" not in str(exc).lower():
                    raise
                # A historical ledger can be read before resume/export adds
                # the retry table. Reading it must not mutate that evidence.
                rows = db.execute(query + " ORDER BY trials,gains DESC,created,id" + suffix, parameters).fetchall()
        return rows

    def mutator_candidates(self) -> list[dict]:
        """Snapshot dispatch order without retaining every immutable script.

        Selection uses these counters only. Execution reloads and checks the
        selected definition before reading or running its code.
        """
        return [dict(row) for row in self._mutator_rows("id,context_id,status,trials,gains,failures")]

    def mutators(self, *, include_paused: bool = False, context_id: str = "",
                 limit: int | None = None) -> list[dict]:
        rows = self._mutator_rows("*", include_paused=include_paused, context_id=context_id, limit=limit)
        return [{**dict(row), "body":checked_definition(row["body"],row["id"],"context mutator",row["context_id"] + "\0")}
                for row in rows]

    def repair_candidates(self, excluded=(), limit: int = 3) -> list[dict]:
        """Return bounded, checked code failures for a later coverage session."""
        excluded = set(excluded)
        selected = []
        manifest = None
        with self.connect() as db:
            # A submitted script alone is not a repair. Stop retrying the old
            # definition only after its explicit replacement ran successfully.
            # Keep that relationship even if the replacement later pauses.
            for key, context, text in db.execute("SELECT id,context_id,body FROM mutators "
                    "WHERE trials>failures AND body LIKE '%\"replaces_mutator_id\"%'"):
                body = checked_definition(text,key,"context mutator",context + "\0")
                previous = replacement_id(body)
                if not previous:
                    continue
                original = db.execute("SELECT context_id,body FROM mutators WHERE id=?",(previous,)).fetchone()
                if original is None or original[0] != context or previous == key:
                    raise ValueError("saved mutator replacement has invalid provenance")
                old = checked_definition(original[1],previous,"context mutator",context + "\0")
                if old.get("code") == body.get("code"):
                    raise ValueError("saved mutator replacement has unchanged code")
                for parent, result_text in db.execute("SELECT parent,result FROM attempts WHERE mutator=?",(key,)):
                    result = json.loads(result_text)
                    child = result.get("child_sha256", "")
                    if (not result.get("error") and not result.get("unchanged")
                            and isinstance(child,str) and re.fullmatch(r"[0-9a-f]{64}",child) and child != parent
                            and isinstance(result.get("sanitizer_runtime"),dict)
                            and type(result.get("exit_code")) is int
                            and (result["exit_code"] == 0 or result.get("crashed") is True)):
                        manifest = self.manifest() if manifest is None else manifest
                        verify_execution_identity(result["sanitizer_runtime"],manifest,"sanitizer")
                        if manifest.get("sanitizer_runtime_sha256"):
                            witness = result.get("execution_witness")
                            if not witness:
                                continue
                            actual = self.execution_witness(witness,child)
                            if (actual.get("identity_unchanged") is not True
                                    or actual.get("execution_complete") is not True
                                    or actual.get("mutator_id") != key
                                    or actual.get("exit_code") != result["exit_code"]
                                    or actual.get("crash_class") != result.get("crash_class")
                                    or actual.get("crashed") is not bool(result.get("crashed"))):
                                raise ValueError("saved mutator repair does not match its execution witness")
                        excluded.add(previous)
                        break
            rows = db.execute("SELECT id,context_id,body,trials,gains,failures FROM mutators "
                              "WHERE status='paused' AND failures>=3 ORDER BY created,id")
            for key, context, body, trials, gains, failures in rows:
                if key in excluded:
                    continue
                checked_definition(body,key,"context mutator",context + "\0")
                errors = []
                for parent, text in db.execute("SELECT parent,result FROM attempts WHERE mutator=? "
                                               "ORDER BY created DESC LIMIT 4", (key,)):
                    result = json.loads(text)
                    if result.get("error"):
                        errors.append({"parent_sha256":parent, "error":str(result["error"])[:600],
                                       "error_kind":result.get("error_kind", ""), "phase":result.get("phase", "")})
                selected.append({"mutator_id":key, "context_id":context,
                    "trials":trials, "gains":gains, "failures":failures, "recent_errors":errors})
                if len(selected) >= max(1,min(20,limit)):
                    break
        return selected

    def mutator(self, key: str) -> dict:
        if not re.fullmatch(r"[0-9a-f]{64}", key):
            raise ValueError("expected a full mutator identity")
        with self.connect() as db:
            row = db.execute("SELECT * FROM mutators WHERE id=?", (key,)).fetchone()
        if row is None:
            raise ValueError("unknown mutator")
        body = checked_definition(row["body"],key,"context mutator",row["context_id"] + "\0")
        return {**dict(row), "body":body}

    def mutator_script(self, key: str) -> Path:
        """Materialize exactly the code identified by the immutable ledger row."""
        code = self.mutator(key)["body"]["code"]
        if not isinstance(code, str):
            raise ValueError("saved context mutator code must be text")
        return self._mutator_file(key, "py", code, "script", "code")

    def mutator_definition(self, key: str) -> Path:
        row = self.mutator(key)
        value = {"id":key, "context_id":row["context_id"], "body":row["body"]}
        return self._mutator_file(key, "json", canonical(value) + "\n", "definition", "record")

    def _mutator_file(self, key: str, suffix: str, content: str, label: str, recorded: str) -> Path:
        directory = self.root / "scripts"
        if directory.is_symlink() or not directory.resolve().is_relative_to(self.root):
            raise ValueError("context mutator script directory leaves its evidence store")
        directory.mkdir(exist_ok=True)
        path = directory / (key + "." + suffix)
        if path.is_symlink():
            raise ValueError(f"saved context mutator {label} must not be a symbolic link")
        if not path.exists():
            try:
                atomic_create_text(path, content)
            except FileExistsError:
                pass
        if path.is_symlink() or path.read_bytes() != content.encode("utf-8"):
            raise ValueError(f"saved context mutator {label} differs from its recorded {recorded}")
        return path

    def attempted(self, mutator: str, parent: str) -> bool:
        with self.connect() as db:
            return db.execute("SELECT 1 FROM attempts WHERE mutator=? AND parent=?", (mutator, parent)).fetchone() is not None

    def attempted_parents(self, mutator: str) -> set[str]:
        with self.connect() as db:
            rows = db.execute("""SELECT parent FROM attempts WHERE mutator=?
                UNION SELECT parent FROM attempt_errors WHERE mutator=? GROUP BY parent
                HAVING COUNT(*)>=? OR MAX(created)>?""", (mutator, mutator, INFRASTRUCTURE_RETRIES,
                                                         time.time() - INFRASTRUCTURE_RETRY_SECONDS))
            return {row[0] for row in rows}

    def recent_attempts(self, limit: int = 20) -> list[dict]:
        with self.connect() as db:
            rows = db.execute("""SELECT mutator,parent,result,created FROM attempts
                UNION ALL SELECT mutator,parent,result,created FROM attempt_errors
                ORDER BY created DESC LIMIT ?""", (max(1, min(100, limit)),)).fetchall()
        return [{**dict(row), "result": json.loads(row["result"])} for row in rows]

    def add_exploration_attempt(self, body: dict) -> str:
        seed = self.seed(body["seed_sha256"])
        if seed is None:
            raise ValueError("exploration attempts require a measured input")
        if body.get("context_id"):
            self.context(body["context_id"])
        for witness in witness_ids(body):
            self.reach_witness(witness, body["seed_sha256"])
        for witness in witness_ids(body, "execution_witnesses"):
            self.execution_witness(witness, body["seed_sha256"])
        body = {**body, **observed_path(seed["evidence"], body["call_path"]),
                "target_line_reached": location_hit(seed["evidence"], body["target"]),
                "condition_status": "unproven"}
        text = canonical(body)
        key = digest(text.encode())
        with self.connect() as db:
            db.execute("INSERT OR IGNORE INTO exploration_attempts VALUES (?,?,?,?)",
                       (key, body["seed_sha256"], text, time.time()))
        return key

    def retain_reach_witness(self, key: str, seed: str) -> dict:
        from fbv3.fuzz.reach_witness import copy as copy_witness
        if self.seed(seed) is None:
            raise ValueError("debugger witness requires a measured input")
        manifest = json.loads((self.root / "manifest.json").read_text())
        if digest(canonical(manifest).encode()) != self.identity:
            raise ValueError("saved context manifest was modified")
        return copy_witness(self.root.parents[2] / "state/reach-probes", self.root / "reach-witnesses", key,
                            input_path=self.input_path(seed), manifest=manifest)

    def reach_witness(self, key: str, seed: str) -> dict:
        from fbv3.fuzz.reach_witness import read
        manifest = json.loads((self.root / "manifest.json").read_text())
        if digest(canonical(manifest).encode()) != self.identity:
            raise ValueError("saved context manifest was modified")
        return read(self.root / "reach-witnesses", key, input_path=self.input_path(seed), manifest=manifest)

    def retain_execution_witness(self, key: str, seed: str) -> dict:
        from fbv3.fuzz.target_witness import copy as copy_witness
        if self.seed(seed) is None:
            raise ValueError("execution witness requires a measured input")
        return copy_witness(self.root.parents[2] / "state/target-runs", self.root / "execution-witnesses", key,
                            input_path=self.input_path(seed), manifest=self.manifest())

    def execution_witness(self, key: str, seed: str) -> dict:
        from fbv3.fuzz.target_witness import read
        return read(self.root / "execution-witnesses", key, input_path=self.input_path(seed), manifest=self.manifest())

    def exploration_attempt(self, key: str) -> dict:
        with self.connect() as db:
            row = db.execute("SELECT body FROM exploration_attempts WHERE id=?", (key,)).fetchone()
        if row is None:
            raise ValueError("unknown exploration attempt")
        return {**checked_definition(row[0],key,"exploration attempt"), "id":key}

    def recent_exploration_attempts(self, limit: int = 5) -> list[dict]:
        with self.connect() as db:
            rows = db.execute("SELECT id,body FROM exploration_attempts ORDER BY created DESC LIMIT ?",
                              (max(1, min(20, limit)),)).fetchall()
        return [{**checked_definition(body,key,"exploration attempt"), "id":key} for key, body in rows]

    def exploration_frontier(self, limit: int = 5) -> dict:
        """Rank a bounded recent window using independently measured line facts."""
        with self.connect() as db:
            rows = db.execute("SELECT id,body,created FROM exploration_attempts ORDER BY created DESC LIMIT 256").fetchall()
        ranked = []
        for key, text, created in rows:
            body = checked_definition(text,key,"exploration attempt")
            path = body["call_path"]
            prefix = {(step["file"], step["line"]) for step in path[:body["covered_prefix"]]}
            covered = {(step["file"], step["line"]) for step in path if step["line_reached"]}
            missing = next((step for step in path if not step["line_reached"]), None)
            candidate = missing or body["target"]
            item = {"attempt_id":key, "seed_sha256":body["seed_sha256"], "target":body["target"],
                "context_id":body.get("context_id", ""), "target_line_reached":body["target_line_reached"],
                "candidate_location":{"file":candidate["file"], "line":candidate["line"]},
                "candidate_line_reached_by_seed":False if missing else body["target_line_reached"],
                "candidate_kind":"uncovered_path_location" if missing else "target_condition",
                "covered_prefix":body["covered_prefix"], "distinct_covered_prefix":len(prefix),
                "path_locations":len(path), "observation":body["observation"][:400],
                "condition_status":"unproven", "path_order":"unproven"}
            ranked.append(((body["target_line_reached"], len(prefix), len(covered), created), item))
        ranked.sort(key=lambda item:item[0], reverse=True)
        return {"selection_scope":"most_recent_256", "attempts":[item for _, item in ranked[:max(1,min(20,limit))]]}

    def record_attempt(self, mutator: str, parent: str, result: dict) -> None:
        gained = _attempt_gained(result)
        failed = bool(result.get("error"))
        with self.connect() as db:
            if failed and result.get("error_kind") == "infrastructure":
                if db.execute("SELECT 1 FROM attempts WHERE mutator=? AND parent=?", (mutator, parent)).fetchone() is None:
                    db.execute("INSERT INTO attempt_errors(mutator,parent,result,created) VALUES (?,?,?,?)",
                               (mutator, parent, canonical(result), time.time()))
                return
            inserted = db.execute("INSERT OR IGNORE INTO attempts VALUES (?,?,?,?)",
                                  (mutator, parent, canonical(result), time.time())).rowcount
            if inserted:
                db.execute("UPDATE mutators SET trials=trials+1,gains=gains+?,failures=failures+? WHERE id=?",
                           (gained, failed, mutator))
                db.execute("UPDATE mutators SET status=CASE WHEN failures>=3 OR (trials>=32 AND gains=0) "
                           "THEN 'paused' WHEN gains>0 THEN 'active' ELSE 'pending' END WHERE id=?", (mutator,))

    def publish(self, destination: Path, extra_inputs=()) -> dict:
        """Preserve the ledger and inputs actually cited or executed in a report."""
        from fbv3.locks import file_lock
        destination = Path(destination)
        resolved = destination.resolve()
        if destination.is_symlink() or resolved.is_relative_to(self.root) or self.root.is_relative_to(resolved):
            raise ValueError("context report destination overlaps its source evidence")
        destination.parent.mkdir(parents=True, exist_ok=True)
        staging = Path(tempfile.mkdtemp(prefix=".context-publish-", dir=destination.parent))
        backup = destination.with_name(".context-previous-" + uuid.uuid4().hex)
        try:
            result = self._publish_into(staging, extra_inputs)
            with file_lock(destination.parent / ("." + destination.name + ".publish.lock"), "publish context evidence", wait_s=30):
                if destination.is_symlink() or (destination.exists() and not destination.is_dir()):
                    raise ValueError("context report destination must be a directory")
                if destination.exists():
                    destination.rename(backup)
                try:
                    staging.rename(destination)
                except BaseException:
                    if backup.exists():
                        backup.rename(destination)
                    raise
                shutil.rmtree(backup, ignore_errors=True)
            return result
        finally:
            shutil.rmtree(staging, ignore_errors=True)

    def _publish_into(self, destination: Path, extra_inputs) -> dict:
        destination.mkdir(parents=True, exist_ok=True)
        manifest = self.manifest()
        with closing(sqlite3.connect(self.path.as_uri() + "?mode=ro", uri=True)) as source:
            with closing(sqlite3.connect(destination / "evidence.sqlite3")) as target:
                source.backup(target)
                branch_checks = verify_ledger(target,manifest)
                witnesses = witness_references(target)
                executions = witness_references(target, "execution_witnesses")
                mutation_executions = mutation_execution_references(target)
                with target:
                    self._initialize_schema(target)
                contexts = target.execute("SELECT body FROM contexts").fetchall()
                attempts = target.execute("SELECT parent,result FROM attempts UNION ALL SELECT parent,result FROM attempt_errors").fetchall()
                selected = {json.loads(body).get("seed_sha256", "") for body, in contexts}
                selected.update(seed for seed, in target.execute("SELECT DISTINCT seed FROM exploration_attempts"))
                selected.update(extra_inputs)
                for parent, result in attempts:
                    selected.add(parent)
                    selected.add(json.loads(result).get("child_sha256", ""))
                selected.discard("")
                evidence_by_sha = {}
                for sha in selected:
                    self.input_path(sha)
                    row = target.execute("SELECT evidence FROM seeds WHERE hash=?", (sha,)).fetchone()
                    if row is not None:
                        evidence_by_sha[sha] = json.loads(row[0])
                summary = self._summary_from(target)
        copied, exports = 0, 0
        for sha in sorted(selected):
            source = self.input_path(sha)
            (destination / "inputs").mkdir(exist_ok=True)
            copied_input = destination / "inputs" / sha
            copy_regular(source, copied_input, maximum=MAX_INPUT)
            if file_digest(copied_input) != sha:
                raise ValueError("context report input was modified")
            copied += 1
            evidence = evidence_by_sha.get(sha)
            if evidence is not None:
                export = self.root / "exports" / (sha + ".json.gz")
                (destination / "exports").mkdir(exist_ok=True)
                copied_export = destination / "exports" / export.name
                copy_regular(export, copied_export)
                verify_coverage_export(copied_export, evidence, sha, branch_checks=branch_checks.get(sha, ()))
                exports += 1
        from fbv3.fuzz.reach_witness import copy as copy_witness
        for key, seed in witnesses.items():
            copy_witness(self.root / "reach-witnesses", destination / "reach-witnesses", key,
                         input_path=destination / "inputs" / seed, manifest=manifest)
        from fbv3.fuzz.target_witness import copy as copy_execution
        for key, seed in executions.items():
            copy_execution(self.root / "execution-witnesses", destination / "execution-witnesses", key,
                           input_path=destination / "inputs" / seed, manifest=manifest)
        verify_mutation_executions(destination, manifest, mutation_executions)
        atomic_text(destination / "manifest.json", canonical(manifest) + "\n")
        provenance_path = self.root / "restored_from.json"
        if provenance_path.is_file():
            provenance = json.loads(provenance_path.read_text())
            if (provenance.get("restored_identity", provenance.get("identity")) != self.identity
                    or not re.fullmatch(r"[0-9a-f]{64}", str(provenance.get("identity", "")))):
                raise ValueError("context restoration provenance has a different identity")
            atomic_text(destination / "restored_from.json", canonical(provenance) + "\n")
        result = {**summary, "included_inputs": copied, "included_exports": exports,
                  "included_reach_witnesses":len(witnesses),
                  "included_execution_witnesses":len(executions),
                  "export_scope": "context evidence seeds, exploration attempts, attempted mutations and witnessed engine selections"}
        atomic_text(destination / "summary.json", canonical(result) + "\n")
        return result

    def summary(self) -> dict:
        with self.connect() as db:
            return self._summary_from(db)

    def _summary_from(self, db) -> dict:
        counts = {name: db.execute(f"SELECT COUNT(*) FROM {name}").fetchone()[0]
                  for name in ("seeds", "contexts", "mutators", "attempts", "features", "exploration_attempts")}
        counts["mutator_states"] = {r[0]: r[1] for r in db.execute("SELECT status,COUNT(*) FROM mutators GROUP BY status")}
        counts["gains"] = db.execute("SELECT COALESCE(SUM(gains),0) FROM mutators").fetchone()[0]
        counts["infrastructure_errors"] = db.execute("SELECT COUNT(*) FROM attempt_errors").fetchone()[0]
        counts["retry_exhausted"] = db.execute("SELECT COUNT(*) FROM (SELECT mutator,parent FROM attempt_errors "
            "GROUP BY mutator,parent HAVING COUNT(*)>=?)", (INFRASTRUCTURE_RETRIES,)).fetchone()[0]
        counts["feature_summary_version"] = (2 if db.execute(
            "SELECT 1 FROM metadata WHERE key='feature_index_v2'").fetchone() else 1)
        return {"identity": self.identity, **counts}
