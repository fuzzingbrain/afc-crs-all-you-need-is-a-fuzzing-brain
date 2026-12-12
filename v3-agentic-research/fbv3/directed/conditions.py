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


def branch_reached(value):
    """A line hit alone does not satisfy a necessary condition."""
    if value.get("transition") is not True or not isinstance(value.get("goal"), dict):
        return False
    if value.get("kind") == "llvm_branch":
        return (type(value.get("parent_count")) is int and value["parent_count"] == 0
                and type(value.get("child_count")) is int and value["child_count"] > 0)
    return (value.get("kind") == "jvm_bytecode" and value.get("before") is False
            and value.get("after") is True)


def validate_resolution(task, value):
    if task["kind"] == "analyze":
        paths = value.get("paths")
        if (value.get("kind") != "analysis" or not isinstance(paths, list) or not 1 <= len(paths) <= MAX_CHILDREN
                or any(not isinstance(path, dict) or path.get("kind") not in ("leaf", "callee", "skip", "blocked") for path in paths)):
            raise ValueError("condition analysis needs bounded classified paths")
    elif value.get("kind") == "mutation":
        mid = value.get("mutator_id", "")
        if len(mid) != 64 or any(c not in "0123456789abcdef" for c in mid):
            raise ValueError("condition mutation needs an exact accepted mutator")
    elif value.get("kind") != "no_mutator" or not value.get("reason") or not value.get("citations"):
        raise ValueError("condition mutation needs a tested script or source-cited blocker")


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
            if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='condition_tasks'").fetchone() is None:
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

    def _retire_satisfied(self, db):
        """Keep accepted work; retire only undispatched work for a reached branch."""
        pending = db.execute("SELECT id,body FROM condition_tasks WHERE state='pending'").fetchall()
        if not pending:
            return
        roots = {}
        for task_id, task_text, seed, text, sha in db.execute(
                "SELECT t.id,t.body,o.seed,o.body,o.sha256 FROM condition_observations o "
                "JOIN condition_tasks t ON t.id=o.task WHERE o.body LIKE '%\"transition\":true%'"):
            value = checked(text, sha)
            task = checked(task_text, task_id)
            if (branch_reached(value) and value.get("task_id") == task_id
                    and value.get("seed_sha256") == seed
                    and value.get("parent_seed_sha256") == task["seed_sha256"]):
                roots.setdefault(task["root_context_id"], seed)
        for key, text in pending:
            root = checked(text, key)["root_context_id"]
            if root in roots:
                db.execute("UPDATE condition_tasks SET state='satisfied',owner='',lease_until=0,last_error=? "
                           "WHERE id=? AND state='pending'",
                           ("original measured root branch reached by input " + roots[root], key))

    def retire_satisfied(self):
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self._retire_satisfied(db)

    def pending(self):
        with self.connect() as db:
            return db.execute("SELECT 1 FROM condition_tasks WHERE state='pending' OR "
                              "(state='running' AND lease_until<?) LIMIT 1", (time.time(),)).fetchone() is not None

    def recent(self, limit=20):
        with self.connect() as db:
            keys = [row[0] for row in db.execute("SELECT id FROM condition_tasks ORDER BY "
                "CASE state WHEN 'running' THEN 0 WHEN 'pending' THEN 1 WHEN 'blocked' THEN 2 ELSE 3 END,created DESC LIMIT ?",
                (max(1, min(20, limit)),))]
        return [self.get(key) for key in keys]

    def claim(self, seconds=180):
        token, now = uuid.uuid4().hex, time.time()
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("UPDATE condition_tasks SET state=CASE WHEN attempts>=? THEN 'blocked' ELSE 'pending' END,"
                       "owner='',lease_until=0,last_error='previous condition session lease expired' "
                       "WHERE state='running' AND lease_until<?", (MAX_ATTEMPTS, now))
            self._retire_satisfied(db)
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
            row = db.execute("SELECT state,owner,body FROM condition_tasks WHERE id=?", (key,)).fetchone()
            if row is None or tuple(row)[:2] != ("running", token):
                raise ValueError("condition task is not owned by this active session")
            definition = checked(row["body"], key)
            validate_resolution(definition, resolution)
            if children and definition["kind"] != "analyze":
                raise ValueError("only condition analysis can delegate child work")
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
            self._retire_satisfied(db)
        return {"task_id": key, "children": child_ids, "state": "complete"}

    def release(self, key, token, error):
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("UPDATE condition_tasks SET state=CASE WHEN attempts>=? THEN 'blocked' ELSE 'pending' END,"
                       "owner='',lease_until=0,last_error=? WHERE id=? AND state='running' AND owner=?",
                       (MAX_ATTEMPTS, str(error)[-2000:], key, token))
            self._retire_satisfied(db)

    def observe(self, key, seed, observation):
        self.get(key)
        body = {**observation, "task_id": key, "seed_sha256": seed}
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("INSERT OR IGNORE INTO condition_observations VALUES (?,?,?,?,?)",
                       (key, seed, canonical(body), identifier(body), time.time()))
            self._retire_satisfied(db)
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
                or kind != body["kind"] or state not in ("pending", "running", "complete", "blocked", "satisfied")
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
        validate_resolution(tasks[task][0], value)
        children = value.get("children")
        if (not isinstance(children, list) or len(children) > MAX_CHILDREN or len(set(children)) != len(children)
                or any(child not in tasks or tasks[child][0]["parent_id"] != task for child in children)
                or value.get("mutator_id") and (value["mutator_id"] not in mutators
                    or isinstance(mutators, dict) and mutators[value["mutator_id"]] != tasks[task][0]["context_id"])):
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
    satisfied = set()
    for task, seed, text, sha in db.execute("SELECT task,seed,body,sha256 FROM condition_observations"):
        value = checked(text, sha)
        if task not in tasks or seed not in seeds or value.get("task_id") != task or value.get("seed_sha256") != seed:
            raise ValueError("saved condition observation lacks its measured input")
        observations.append((tasks[task][0], value))
        root = tasks[task][0]["root_context_id"]
        if (branch_reached(value) and value.get("parent_seed_sha256") == contexts[root].get("seed_sha256")
                and value.get("goal") == contexts[root].get("branch_goal")):
            satisfied.add(root)
    if any(state == "satisfied" and body["root_context_id"] not in satisfied for body, state in tasks.values()):
        raise ValueError("saved satisfied condition task lacks its measured root branch")
    return observations


def _root_observation(ledger, root, child, *, jvm):
    if jvm:
        from fbv3.jvm.guidance import condition_observation
        return condition_observation(ledger, root, child)
    before = ledger.branch_observation(root["seed_sha256"], root["location"], root["branch_goal"])["count"]
    after = ledger.branch_observation(child, root["location"], root["branch_goal"])["count"]
    return {"kind": "llvm_branch", "goal": root["branch_goal"], "parent_count": before,
            "child_count": after, "transition": before == 0 and after > 0}


def reconcile(ledger, *, jvm=False, limit=128):
    """Recheck completed child mutations against the original measured root goal."""
    queue = ConditionQueue(ledger.path, ledger.identity).initialize()
    queue.retire_satisfied()
    with queue.connect() as db:
        resolutions = [(row[0], checked(row[1], row[2])) for row in db.execute(
            "SELECT task,body,sha256 FROM condition_resolutions")]
        observed = {(row[0], row[1]) for row in db.execute("SELECT task,seed FROM condition_observations")}
    added = 0
    for task_id, resolution in resolutions:
        mutator = resolution.get("mutator_id")
        if not mutator:
            continue
        task = queue.get(task_id)
        root = ledger.get("contexts", task["root_context_id"]) if jvm else ledger.context(task["root_context_id"])
        if not jvm and "branch_goal" not in root:
            continue
        with queue.connect() as db:
            records = db.execute("SELECT body FROM trials WHERE mutator=?" if jvm else
                                 "SELECT result FROM attempts WHERE mutator=?", (mutator,)).fetchall()
        for row in records:
            result = json.loads(row[0])
            child = result.get("output_sha256" if jvm else "child_sha256", "")
            if not child or (task_id, child) in observed or result.get("error") or jvm and result.get("status") != "measured":
                continue
            if not jvm and ledger.seed(child) is None:
                continue
            observation = _root_observation(ledger, root, child, jvm=jvm)
            queue.observe(task_id, child, {"parent_seed_sha256": root["seed_sha256"], **observation})
            observed.add((task_id, child))
            added += 1
            if added >= limit:
                return added
    return added


def observe_measured_seed(ledger, task_id, child, *, jvm=False):
    """Attach an already measured explicit input to an assigned branch goal."""
    queue = ConditionQueue(ledger.path, ledger.identity).initialize()
    task = queue.get(task_id)
    root = ledger.get("contexts", task["root_context_id"]) if jvm else ledger.context(task["root_context_id"])
    if "branch_goal" not in root or child == root["seed_sha256"]:
        return None
    with queue.connect() as db:
        previous = db.execute("SELECT body,sha256 FROM condition_observations WHERE task=? AND seed=?",
                              (task_id, child)).fetchone()
    if previous:
        return checked(previous[0], previous[1])
    observation = _root_observation(ledger, root, child, jvm=jvm)
    return queue.observe(task_id, child, {"parent_seed_sha256": root["seed_sha256"], **observation})


def task_prompt(queue, task, context):
    ancestry = []
    parent = task.get("parent_id", "")
    while parent and len(ancestry) <= MAX_DEPTH:
        item = queue.get(parent)
        ancestry.append({"function": item["function"], "condition": item["necessary_condition"]})
        parent = item["parent_id"]
    body = {key: value for key, value in task.items() if key != "lease_token"}
    common = ("Work on this one persistent condition task against the unchanged target. Read its complete "
              "indexed function, original context and measured input. Source-call edges are candidates; "
              "use execution/coverage tools to check assumptions. An explicit-input read_seed_cov may report "
              "condition_observation for the original exact branch goal. If its transition is true, the queue "
              "already retains that success; finish the assigned submission without repeating the same probe. "
              "Do not claim that a line hit proves a condition.\n" +
              canonical({"task": body, "root_context": context, "ancestors": list(reversed(ancestry))}))
    if task["kind"] == "analyze":
        return common + ("\nUse query_call_graph(depth=1) for the current function. Classify at most eight source-cited "
            "paths with submit_condition_analysis: leaf for a locally testable sufficient condition, callee for a "
            "checked callsite whose callee must satisfy a new necessary condition, skip for an irrelevant path, "
            "or blocked for a specific unresolved limitation. Every leaf/callee object requires a separate "
            "condition field containing its concrete logical predicate and target field containing one exact "
            "source file:line, such as src/parser.c:42. A callee also requires callee (exact indexed name), "
            "callee_file (indexed source file), and callsite (source file:line inside the parent). Its target "
            "must be inside the callee. Do not put explanatory text into target or callsite. An accepted "
            "submit_condition_analysis completes this assigned task; no separate report is required.")
    return common + ("\nTrace controlling bytes from the reviewed harness through the ancestor conditions. "
        "Use submit_mutator for this task's context_id; its script must execute successfully on the measured input. "
        "Then submit_condition_mutator with that exact mutator_id. If no defensible script can be produced, "
        "submit_condition_mutator with the source-cited blocker instead. An accepted "
        "submit_condition_mutator completes this assigned task; no separate report is required.")
