"""Persistent execution evidence shared by agents and runtime guidance."""

from __future__ import annotations

import gzip
import hashlib
import json
import re
import sqlite3
import os
import tempfile
import time
from pathlib import Path

from fbv3.files import atomic_text
from fbv3.fuzz.seed_coverage import location_hit

MAX_INPUT = 8 * 1024 * 1024


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def file_digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def canonical(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


class ContextStore:
    def __init__(self, root: Path, identity: str):
        if not re.fullmatch(r"[0-9a-f]{64}", identity):
            raise ValueError("invalid context identity")
        self.root = Path(root) / "state/context" / identity
        self.identity = identity
        self.path = self.root / "evidence.sqlite3"

    def connect(self):
        db = sqlite3.connect(self.path, timeout=30)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        return db

    def initialize(self, manifest: dict) -> None:
        if digest(canonical(manifest).encode()) != self.identity:
            raise ValueError("context manifest does not match its identity")
        self.root.mkdir(parents=True, exist_ok=True)
        for name in ("inputs", "exports"):
            (self.root / name).mkdir(exist_ok=True)
        atomic_text(self.root / "manifest.json", canonical(manifest) + "\n")
        with self.connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS seeds(hash TEXT PRIMARY KEY, size INTEGER NOT NULL,
                    evidence TEXT NOT NULL, measured REAL NOT NULL);
                CREATE TABLE IF NOT EXISTS contexts(id TEXT PRIMARY KEY, body TEXT NOT NULL, created REAL NOT NULL);
                CREATE TABLE IF NOT EXISTS mutators(id TEXT PRIMARY KEY, context_id TEXT NOT NULL REFERENCES contexts(id),
                    body TEXT NOT NULL, status TEXT NOT NULL, trials INTEGER NOT NULL DEFAULT 0,
                    gains INTEGER NOT NULL DEFAULT 0, failures INTEGER NOT NULL DEFAULT 0, created REAL NOT NULL);
                CREATE TABLE IF NOT EXISTS attempts(mutator TEXT NOT NULL REFERENCES mutators(id),
                    parent TEXT NOT NULL REFERENCES seeds(hash), result TEXT NOT NULL,
                    created REAL NOT NULL, PRIMARY KEY(mutator,parent));
            """)

    def input_path(self, sha: str) -> Path:
        if not re.fullmatch(r"[0-9a-f]{64}", sha):
            raise ValueError("expected a full SHA-256 input identity")
        return self.root / "inputs" / sha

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
                if file_digest(path) != sha:
                    raise ValueError("saved input digest mismatch")
        finally:
            Path(temporary).unlink(missing_ok=True)
        return sha

    def add_seed(self, data: bytes, measurement: dict) -> str:
        if len(data) > MAX_INPUT:
            raise ValueError("input exceeds the measurement limit")
        sha = self.stage_input(data)
        raw = measurement["export"]
        if digest(raw) != measurement["evidence"]["export_sha256"]:
            raise ValueError("coverage export digest mismatch")
        from fbv3.locks import file_lock
        with file_lock(self.root / ".seed-write.lock", "save seed evidence", wait_s=30):
            if self.seed(sha) is not None:
                return sha
            export = self.root / "exports" / (sha + ".json.gz")
            with gzip.open(export, "wb") as out:
                out.write(raw)
            with self.connect() as db:
                db.execute("INSERT INTO seeds VALUES (?,?,?,?)",
                           (sha, len(data), canonical(measurement["evidence"]), time.time()))
        return sha

    def seeds(self, location: dict | None = None, limit: int = 1000) -> list[dict]:
        with self.connect() as db:
            rows = db.execute("SELECT * FROM seeds ORDER BY measured DESC").fetchall()
        values = []
        for row in rows:
            value = {**dict(row), "evidence": json.loads(row["evidence"])}
            if location is None or location_hit(value["evidence"], location):
                values.append(value)
                if len(values) >= limit:
                    break
        return values

    def seed(self, sha: str) -> dict | None:
        self.input_path(sha)
        with self.connect() as db:
            row = db.execute("SELECT * FROM seeds WHERE hash=?", (sha,)).fetchone()
        return {**dict(row), "evidence": json.loads(row["evidence"])} if row else None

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
        return json.loads(row[0])

    def add_mutator(self, context: str, body: dict) -> str:
        self.context(context)
        text = canonical(body)
        key = digest((context + "\0" + text).encode())
        with self.connect() as db:
            db.execute("INSERT OR IGNORE INTO mutators(id,context_id,body,status,created) VALUES (?,?,?,?,?)",
                       (key, context, text, "pending", time.time()))
        return key

    def mutators(self) -> list[dict]:
        with self.connect() as db:
            rows = db.execute("SELECT * FROM mutators WHERE status IN ('pending','active') ORDER BY gains DESC,trials,created").fetchall()
        return [{**dict(row), "body": json.loads(row["body"])} for row in rows]

    def attempted(self, mutator: str, parent: str) -> bool:
        with self.connect() as db:
            return db.execute("SELECT 1 FROM attempts WHERE mutator=? AND parent=?", (mutator, parent)).fetchone() is not None

    def record_attempt(self, mutator: str, parent: str, result: dict) -> None:
        gained = bool(result.get("new_features") or result.get("target_line_newly_reached") or result.get("crashed"))
        failed = bool(result.get("error"))
        with self.connect() as db:
            inserted = db.execute("INSERT OR IGNORE INTO attempts VALUES (?,?,?,?)",
                                  (mutator, parent, canonical(result), time.time())).rowcount
            if inserted:
                db.execute("UPDATE mutators SET trials=trials+1,gains=gains+?,failures=failures+? WHERE id=?",
                           (gained, failed, mutator))
                db.execute("UPDATE mutators SET status=CASE WHEN failures>=3 OR (trials>=32 AND gains=0) "
                           "THEN 'paused' WHEN gains>0 THEN 'active' ELSE 'pending' END WHERE id=?", (mutator,))

    def summary(self) -> dict:
        with self.connect() as db:
            counts = {name: db.execute(f"SELECT COUNT(*) FROM {name}").fetchone()[0]
                      for name in ("seeds", "contexts", "mutators", "attempts")}
            counts["mutator_states"] = {r[0]: r[1] for r in db.execute("SELECT status,COUNT(*) FROM mutators GROUP BY status")}
            counts["gains"] = db.execute("SELECT COALESCE(SUM(gains),0) FROM mutators").fetchone()[0]
        return {"identity": self.identity, **counts}
