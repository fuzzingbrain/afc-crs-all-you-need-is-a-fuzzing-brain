"""Durable, bounded work queue for recursive condition decomposition."""
from __future__ import annotations

import hashlib
import json
import sqlite3
import time
import uuid
from contextlib import contextmanager
from pathlib import Path

MAX_DEPTH = 5
MAX_TASKS = 256
MAX_CHILDREN = 8
MAX_ATTEMPTS = 3


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def identifier(value):
    return hashlib.sha256(canonical(value).encode()).hexdigest()


def initialize(db):
    db.executescript("""
        CREATE TABLE IF NOT EXISTS condition_tasks(id TEXT PRIMARY KEY, body TEXT NOT NULL, kind TEXT NOT NULL,
            state TEXT NOT NULL, owner TEXT NOT NULL DEFAULT '', lease_until REAL NOT NULL DEFAULT 0,
            attempts INTEGER NOT NULL DEFAULT 0, last_error TEXT NOT NULL DEFAULT '', created REAL NOT NULL);
        CREATE INDEX IF NOT EXISTS condition_tasks_by_state ON condition_tasks(state,created);
        CREATE TABLE IF NOT EXISTS condition_resolutions(task TEXT PRIMARY KEY REFERENCES condition_tasks(id),
            body TEXT NOT NULL, sha256 TEXT NOT NULL, created REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS condition_observations(task TEXT NOT NULL REFERENCES condition_tasks(id),
            seed TEXT NOT NULL, body TEXT NOT NULL, sha256 TEXT NOT NULL, created REAL NOT NULL,
            PRIMARY KEY(task,seed));
    """)


def checked(text, expected):
    value = json.loads(text)
    if identifier(value) != expected:
        raise ValueError("saved condition definition changed")
    return value


class ConditionQueue:
    def __init__(self, path: Path, identity: str):
        self.path, self.identity = Path(path), identity
        if len(identity) != 64 or any(c not in "0123456789abcdef" for c in identity):
            raise ValueError("invalid condition runtime identity")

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

    def initialize(self):
        with self.connect() as db:
            initialize(db)
        return self

    def definition(self, *, context_id: str, root_context_id: str, function: dict,
                   necessary_condition: str, seed_sha256: str, kind="analyze", parent_id="", depth=0):
        if kind not in ("analyze", "mutate") or not 0 <= depth <= MAX_DEPTH:
            raise ValueError("invalid condition task kind or recursion depth")
        if not necessary_condition.strip() or len(necessary_condition) > 4096:
            raise ValueError("condition task needs one bounded necessary condition")
        if any(len(value) != 64 or any(c not in "0123456789abcdef" for c in value)
               for value in (context_id, root_context_id, seed_sha256)):
            raise ValueError("condition task needs exact context and measured-input identities")
        if (not isinstance(function, dict) or not function.get("name") or not function.get("file")
                or type(function.get("line")) is not int or function["line"] < 1
                or type(function.get("end_line")) is not int or function["end_line"] < function["line"]):
            raise ValueError("condition task needs an indexed function and source range")
        return {"format": "fbv3-condition-task-v1", "identity": self.identity, "kind": kind,
                "context_id": context_id, "root_context_id": root_context_id,
                "function": {key: function[key] for key in ("name", "file", "line", "end_line")},
                "necessary_condition": necessary_condition.strip(), "seed_sha256": seed_sha256,
                "parent_id": parent_id, "depth": depth}

    def _insert(self, db, body):
        if body.get("identity") != self.identity or self.definition(**{
                k: body[k] for k in ("context_id", "root_context_id", "function", "necessary_condition",
                                     "seed_sha256", "kind", "parent_id", "depth")}) != body:
            raise ValueError("invalid condition task definition")
        key = identifier(body)
        if db.execute("SELECT 1 FROM condition_tasks WHERE id=?", (key,)).fetchone():
            return key
        if db.execute("SELECT COUNT(*) FROM condition_tasks").fetchone()[0] >= MAX_TASKS:
            raise ValueError("condition task limit reached")
        parent = body["parent_id"]
        if parent:
            row = db.execute("SELECT body FROM condition_tasks WHERE id=?", (parent,)).fetchone()
            previous = checked(row[0], parent) if row else None
            delta = int(body["kind"] == "analyze")
            if (not previous or previous["kind"] != "analyze" or previous["root_context_id"] != body["root_context_id"]
                    or previous["seed_sha256"] != body["seed_sha256"] or previous["depth"] + delta != body["depth"]):
                raise ValueError("condition task does not preserve its parent context")
        elif body["depth"] or body["kind"] != "analyze" or body["root_context_id"] != body["context_id"]:
            raise ValueError("invalid root condition task")
        db.execute("INSERT INTO condition_tasks(id,body,kind,state,created) VALUES (?,?,?,'pending',?)",
                   (key, canonical(body), body["kind"], time.time()))
        return key

    def add(self, body):
        if body.get("parent_id"):
            raise ValueError("child condition tasks must be committed with their parent analysis")
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            return self._insert(db, body)

    def get(self, key):
        with self.connect() as db:
            row = db.execute("SELECT * FROM condition_tasks WHERE id=?", (key,)).fetchone()
            resolution = db.execute("SELECT body,sha256 FROM condition_resolutions WHERE task=?", (key,)).fetchone()
        if row is None:
            raise ValueError("unknown condition task")
        result = {"id": key, **checked(row["body"], key),
                  **{name: row[name] for name in ("state", "attempts", "last_error")}}
        if resolution:
            result["resolution"] = checked(resolution["body"], resolution["sha256"])
        return result

    def pending(self):
        with self.connect() as db:
            return db.execute("SELECT 1 FROM condition_tasks WHERE state='pending' OR "
                              "(state='running' AND lease_until<?) LIMIT 1", (time.time(),)).fetchone() is not None

    def claim(self, seconds=180):
        token, now = uuid.uuid4().hex, time.time()
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("UPDATE condition_tasks SET state=CASE WHEN attempts>=? THEN 'blocked' ELSE 'pending' END,"
                       "owner='',lease_until=0,last_error='previous condition session lease expired' "
                       "WHERE state='running' AND lease_until<?", (MAX_ATTEMPTS, now))
            row = db.execute("SELECT id FROM condition_tasks WHERE state='pending' "
                             "ORDER BY CASE WHEN kind='mutate' THEN 0 ELSE 1 END,created LIMIT 1").fetchone()
            if row is None:
                return None
            db.execute("UPDATE condition_tasks SET state='running',owner=?,lease_until=?,attempts=attempts+1 WHERE id=?",
                       (token, now + max(1, seconds), row[0]))
        return {**self.get(row[0]), "lease_token": token}

    def finish(self, key, token, resolution, children=()):
        if len(children) > MAX_CHILDREN:
            raise ValueError("condition analysis delegated too many paths")
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT state,owner FROM condition_tasks WHERE id=?", (key,)).fetchone()
            if row is None or tuple(row) != ("running", token):
                raise ValueError("condition task is not owned by this active session")
            child_ids = []
            for child in children:
                if child.get("parent_id") != key:
                    raise ValueError("condition child names another parent")
                child_id = self._insert(db, child)
                if child_id not in child_ids:
                    child_ids.append(child_id)
            body = {**resolution, "task_id": key, "children": child_ids}
            db.execute("INSERT INTO condition_resolutions VALUES (?,?,?,?)", (key, canonical(body), identifier(body), time.time()))
            db.execute("UPDATE condition_tasks SET state='complete',owner='',lease_until=0,last_error='' WHERE id=?", (key,))
        return {"task_id": key, "children": child_ids, "state": "complete"}

    def release(self, key, token, error):
        with self.connect() as db:
            db.execute("UPDATE condition_tasks SET state=CASE WHEN attempts>=? THEN 'blocked' ELSE 'pending' END,"
                       "owner='',lease_until=0,last_error=? WHERE id=? AND state='running' AND owner=?",
                       (MAX_ATTEMPTS, str(error)[-2000:], key, token))

    def observe(self, key, seed, observation):
        self.get(key)
        body = {**observation, "task_id": key, "seed_sha256": seed}
        with self.connect() as db:
            db.execute("INSERT OR IGNORE INTO condition_observations VALUES (?,?,?,?,?)",
                       (key, seed, canonical(body), identifier(body), time.time()))
        return body

    def summary(self):
        with self.connect() as db:
            return {"identity": self.identity,
                    "states": {row[0]: row[1] for row in db.execute("SELECT state,COUNT(*) FROM condition_tasks GROUP BY state")},
                    "observations": db.execute("SELECT COUNT(*) FROM condition_observations").fetchone()[0],
                    "limits": {"depth": MAX_DEPTH, "tasks": MAX_TASKS, "children": MAX_CHILDREN, "attempts": MAX_ATTEMPTS}}


def verify(db, identity, contexts, seeds, mutators):
    """Check task ancestry and immutable accepted work in an exported ledger."""
    if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='condition_tasks'").fetchone() is None:
        return []
    queue = ConditionQueue(Path(), identity)
    tasks = {}
    for key, text, kind, state, attempts in db.execute("SELECT id,body,kind,state,attempts FROM condition_tasks"):
        body = checked(text, key)
        if (queue.definition(**{name: body[name] for name in ("context_id", "root_context_id", "function",
                "necessary_condition", "seed_sha256", "kind", "parent_id", "depth")}) != body
                or kind != body["kind"] or state not in ("pending", "running", "complete", "blocked")
                or type(attempts) is not int or not 0 <= attempts <= MAX_ATTEMPTS
                or body["context_id"] not in contexts or body["root_context_id"] not in contexts
                or body["seed_sha256"] not in seeds
                or contexts[body["context_id"]].get("seed_sha256") != body["seed_sha256"]):
            raise ValueError("saved condition task has invalid evidence")
        tasks[key] = (body, state)
    if len(tasks) > MAX_TASKS:
        raise ValueError("saved condition queue exceeds its task bound")
    resolutions = {}
    for task, text, sha in db.execute("SELECT task,body,sha256 FROM condition_resolutions"):
        value = checked(text, sha)
        if task not in tasks or tasks[task][1] != "complete" or value.get("task_id") != task:
            raise ValueError("saved condition resolution has no completed task")
        children = value.get("children")
        if (not isinstance(children, list) or len(children) > MAX_CHILDREN or len(set(children)) != len(children)
                or any(child not in tasks or tasks[child][0]["parent_id"] != task for child in children)
                or value.get("mutator_id") and value["mutator_id"] not in mutators):
            raise ValueError("saved condition resolution has missing child work")
        resolutions[task] = value
    for key, (body, state) in tasks.items():
        if (state == "complete") != (key in resolutions):
            raise ValueError("saved condition task completion lacks its accepted result")
        parent = body["parent_id"]
        if parent:
            previous = tasks.get(parent, ({}, ""))[0]
            if (key not in resolutions.get(parent, {}).get("children", ()) or previous.get("kind") != "analyze"
                    or previous.get("root_context_id") != body["root_context_id"]
                    or previous.get("seed_sha256") != body["seed_sha256"]
                    or previous.get("depth", -2) + int(body["kind"] == "analyze") != body["depth"]):
                raise ValueError("saved condition recursion changed")
        elif body["depth"] or body["kind"] != "analyze" or body["root_context_id"] != body["context_id"]:
            raise ValueError("saved root condition task is invalid")
    observations = []
    for task, seed, text, sha in db.execute("SELECT task,seed,body,sha256 FROM condition_observations"):
        value = checked(text, sha)
        if task not in tasks or seed not in seeds or value.get("task_id") != task or value.get("seed_sha256") != seed:
            raise ValueError("saved condition observation lacks its measured input")
        observations.append((tasks[task][0], value))
    return observations
