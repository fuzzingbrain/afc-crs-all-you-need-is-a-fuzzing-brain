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


@pytest.mark.parametrize("measured", [
    {"kind": "llvm_branch", "parent_count": 0, "child_count": 1},
    {"kind": "jvm_bytecode", "before": False, "after": True},
])
def test_reached_root_retires_only_undispatched_descendants_with_a_checked_receipt(tmp_path, measured):
    q = queue(tmp_path)
    root = q.add(definition(q))
    lease = q.claim()
    children = [definition(q, context_id="d" * 64, parent_id=root, kind="mutate"),
                definition(q, context_id="e" * 64, parent_id=root, depth=1),
                definition(q, context_id="4" * 64, parent_id=root, depth=1)]
    initial = q.finish(root, lease["lease_token"],
        {"kind": "analysis", "paths": [{"kind": "leaf"}, {"kind": "callee"}, {"kind": "callee"}]}, children)
    mutation = q.claim()
    q.finish(mutation["id"], mutation["lease_token"], {"kind": "mutation", "mutator_id": "f" * 64})
    active = q.claim()
    unrelated = q.add(definition(q, context_id="1" * 64, root_context_id="1" * 64))
    goal = {"physical_edge": "unchanged"}
    q.observe(mutation["id"], "2" * 64, {**measured, "goal": goal, "transition": True,
                                           "parent_seed_sha256": "c" * 64})
    assert q.get(active["id"])["state"] == "running"
    assert q.get(initial["children"][2])["state"] == "satisfied"
    result = q.finish(active["id"], active["lease_token"],
        {"kind": "analysis", "paths": [{"kind": "leaf"}]},
        [definition(q, context_id="3" * 64, parent_id=active["id"], kind="mutate", depth=1)])
    retired = result["children"][0]
    assert q.get(retired)["state"] == "satisfied" and "resolution" not in q.get(retired)
    assert q.get(unrelated)["state"] == "pending"
    assert q.claim()["id"] == unrelated
    contexts = {key: {"seed_sha256": "c" * 64, "branch_goal": goal}
                for key in ("b" * 64, "d" * 64, "e" * 64, "4" * 64, "1" * 64, "3" * 64)}
    with q.connect() as db:
        assert len(verify(db, q.identity, contexts, {"c" * 64, "2" * 64}, {"f" * 64: "d" * 64})) == 1
        db.execute("DELETE FROM condition_observations")
        with pytest.raises(ValueError, match="measured root branch"):
            verify(db, q.identity, contexts, {"c" * 64, "2" * 64}, {"f" * 64: "d" * 64})


def test_source_line_or_nontransition_observation_does_not_retire_condition_work(tmp_path):
    q = queue(tmp_path)
    root = q.add(definition(q))
    lease = q.claim()
    child = q.finish(root, lease["lease_token"], {"kind": "analysis", "paths": [{"kind": "callee"}]},
                     [definition(q, context_id="d" * 64, parent_id=root, depth=1)])["children"][0]
    q.observe(root, "e" * 64, {"kind": "jacoco_line", "before": False, "after": True,
        "transition": True, "parent_seed_sha256": "c" * 64})
    q.observe(root, "f" * 64, {"kind": "llvm_branch", "goal": {"edge": 1}, "parent_count": 1,
        "child_count": 1, "transition": False, "parent_seed_sha256": "c" * 64})
    assert q.pending() and q.get(child)["state"] == "pending"
    assert q.claim()["id"] == child
