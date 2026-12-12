import sqlite3

import pytest

from fbv3.directed.conditions import ConditionQueue, MAX_ATTEMPTS, MAX_DEPTH, verify


def queue(tmp_path):
    return ConditionQueue(tmp_path / "evidence.sqlite3", "a" * 64).initialize()


def definition(q, **changes):
    return q.definition(**{"context_id": "b" * 64, "root_context_id": "b" * 64,
        "function": {"name": "parse", "file": "project/parser.c", "line": 10, "end_line": 20},
        "necessary_condition": "length == 4", "seed_sha256": "c" * 64, **changes})


def test_completed_analysis_survives_reopen_and_children_have_independent_leases(tmp_path):
    q = queue(tmp_path)
    root = q.add(definition(q))
    assert q.add(definition(q)) == root
    claimed = q.claim(60)
    assert claimed["id"] == root and q.claim() is None
    child = definition(q, context_id="d" * 64, parent_id=root, depth=1, necessary_condition="decoded tag == 4")
    with pytest.raises(ValueError, match="parent analysis"):
        q.add(child)
    result = q.finish(root, claimed["lease_token"], {"kind": "analysis", "paths": [{"kind": "callee"}]}, [child])
    restored = ConditionQueue(q.path, q.identity).initialize()
    assert restored.get(root)["state"] == "complete"
    pending = restored.claim()
    assert pending["id"] == result["children"][0] and pending["depth"] == 1
    with pytest.raises(ValueError, match="owned"):
        restored.finish(root, claimed["lease_token"], {})
    restored.finish(pending["id"], pending["lease_token"], {"kind": "analysis", "paths": [{"kind": "skip"}]})
    contexts = {key: {"seed_sha256": "c" * 64} for key in ("b" * 64, "d" * 64)}
    with sqlite3.connect(q.path) as db:
        assert verify(db, q.identity, contexts, {"c" * 64}, set()) == []


def test_abandoned_sessions_retry_only_to_the_bound(tmp_path):
    q = queue(tmp_path)
    task = q.add(definition(q))
    for attempt in range(MAX_ATTEMPTS):
        claimed = q.claim()
        assert claimed["attempts"] == attempt + 1
        q.release(task, "wrong token", "must not release")
        assert q.get(task)["state"] == "running"
        with q.connect() as db:
            db.execute("UPDATE condition_tasks SET lease_until=0 WHERE id=?", (task,))
    assert q.claim() is None
    assert q.get(task)["state"] == "blocked" and not q.pending()


def test_depth_and_parent_evidence_are_enforced_transactionally(tmp_path):
    q = queue(tmp_path)
    root = q.add(definition(q))
    claimed = q.claim()
    with pytest.raises(ValueError, match="depth"):
        definition(q, depth=MAX_DEPTH + 1)
    wrong = definition(q, parent_id=root, depth=1, seed_sha256="e" * 64)
    with pytest.raises(ValueError, match="parent context"):
        q.finish(root, claimed["lease_token"], {"kind": "analysis", "paths": [{"kind": "callee"}]}, [wrong])
    assert q.get(root)["state"] == "running"
    assert q.summary()["states"] == {"running": 1}
