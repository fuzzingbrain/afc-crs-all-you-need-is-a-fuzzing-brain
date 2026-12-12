import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from fbv3.directed.conditions import ConditionQueue, canonical, identifier, reconcile
from fbv3.directed.context import ContextStore
from fbv3.fuzz.coverage import FunctionRow, write_index
from fbv3.fuzz.seed_coverage import summarize
from fbv3.tools import condition_guidance as api, context_guidance


def test_condition_tool_schema_requires_predicate_and_source_location_by_kind():
    from jsonschema import ValidationError as SchemaError, validate
    from pydantic import TypeAdapter, ValidationError
    from fbv3.tools.server import ConditionPath
    adapter = TypeAdapter(ConditionPath)
    schema = adapter.json_schema()
    base = {"description": "source-backed path", "citations": ["src/parser.c:40-48"]}
    good = [{**base, "kind": "leaf", "condition": "input length exceeds 4", "target": "src/parser.c:42"},
            {**base, "kind": "callee", "condition": "the decoder returns NULL", "target": "src/parser.c:12",
             "callee": "decode", "callee_file": "src/parser.c", "callsite": "src/parser.c:42"},
            {**base, "kind": "blocked"}]
    for item in good:
        validate(item, schema)
        assert adapter.validate_python(item).model_dump() == item
    invalid = [{k: v for k, v in good[0].items() if k != "condition"},
               {**good[0], "target": "true side of the length check"},
               {k: v for k, v in good[1].items() if k != "callee_file"},
               {**good[1], "callsite": "src/parser.c:40-42"},
               {**good[2], "target": "src/parser.c:42"}]
    for item in invalid:
        with pytest.raises(SchemaError):
            validate(item, schema)
        with pytest.raises(ValidationError):
            adapter.validate_python(item)


def test_jvm_condition_coordinates_remove_only_the_indexed_workspace_prefix():
    server = SimpleNamespace(CTX={"language": "jvm", "project": "okio", "jvm": {"project": "okio"}})
    function = {"file": "okio/okio/src/ByteString.kt", "line": 310, "end_line": 318}
    assert api.within(server, {"file": "okio/src/ByteString.kt", "line": 315}, function)
    assert api.within(server, {"file": "okio/src/ByteString.kt", "line": 315},
                      {**function, "file": "/src/okio/okio/src/ByteString.kt"})
    assert not api.within(server, {"file": "src/ByteString.kt", "line": 315}, function)
    assert not api.within(server, {"file": "okio/src/ByteString.kt", "line": 319}, function)


def test_native_condition_coordinates_do_not_alias_different_project_paths():
    server = SimpleNamespace(CTX={"language": "c", "project": "parser"})
    function = {"file": "/src/parser/parser.c", "line": 1, "end_line": 8}
    assert api.within(server, {"file": "parser/parser.c", "line": 4}, function)
    assert not api.within(server, {"file": "parser.c", "line": 4}, function)


def test_condition_callsite_preserves_the_complete_native_function_identity(monkeypatch):
    server = SimpleNamespace(CTX={"language": "c"})
    caller = {"name": "parse", "file": "/src/a.c", "line": 4, "end_line": 7}
    callee = {"name": "helper", "file": "/src/b.c", "line": 10, "end_line": 15}
    edge = {"caller": ["parse", "/src/a.c", 4], "callee": ["helper", "/src/b.c", 10], "callsite": "/src/a.c:5"}
    monkeypatch.setattr(api, "graph", lambda *args: {"edges": [edge]})
    monkeypatch.setattr(api, "_location", lambda server, implementation, value:
                        {"file": value.rsplit(":", 1)[0], "line": int(value.rsplit(":", 1)[1])})
    assert api._callsite(server, caller, callee, "a.c:5") == "/src/a.c:5"
    for changed in ({**callee, "file": "/src/c.c"}, {**callee, "line": 11}):
        with pytest.raises(ValueError, match="indexed candidate edge"):
            api._callsite(server, caller, changed, "a.c:5")
    edge["caller"][2] = 3
    with pytest.raises(ValueError, match="indexed candidate edge"):
        api._callsite(server, caller, callee, "a.c:5")


def measurement(taken):
    value = {"type": "llvm.coverage.json.export", "data": [{"files": [{"filename": "/src/a.c", "segments": [
        [1, 1, 1, True, True, False], [8, 1, 0, False, False, False]]}], "functions": [{
        "name": "parse", "filenames": ["/src/a.c"], "count": 1,
        "regions": [[4, 1, 7, 1, 1, 0, 0, 0]], "branches": [[5, 1, 5, 16, int(taken), int(not taken), 0, 0, 4]]}]}]}
    raw = json.dumps(value).encode()
    import hashlib
    return {"export": raw, "evidence": {**summarize(value), "export_sha256": hashlib.sha256(raw).hexdigest()}}


def setup(tmp_path):
    manifest = {"source": "original"}
    store = ContextStore(tmp_path, identifier(manifest))
    store.initialize(manifest)
    (tmp_path / "src").mkdir()
    (tmp_path / "src/a.c").write_text("int helper(int n) {\n return n;\n}\nint parse(int n) {\n if (helper(n)==4) return 1;\n return 0;\n}\n")
    index = tmp_path / "index.json"
    write_index([FunctionRow("helper", "/src/a.c", 1, 3, 1), FunctionRow("parse", "/src/a.c", 4, 7, 1)], index)
    parent, child = store.add_seed(b"parent", measurement(False)), store.add_seed(b"child", measurement(True))
    server = SimpleNamespace(CTX={"context_identity": store.identity, "function_index": str(index)},
        _ws_root=lambda: tmp_path, _to_host=lambda value: tmp_path / value.removeprefix("/"), _to_container=str)
    context = context_guidance.submit_context(server, "a.c:5", "helper returns 4", "take the guarded operation", parent,
        [], ["a.c:4-6"], "key_condition", branch_goal={"function": "parse", "start": [5, 1], "end": [5, 16], "side": "true"})
    return store, server, context["context_id"], parent, child


def assign(server, queue):
    task = queue.claim()
    server.CTX.update(condition_task_id=task["id"], condition_lease_token=task["lease_token"])
    return task


def test_condition_submission_receipt_matches_the_committed_task(tmp_path, monkeypatch):
    from fbv3.tools import server
    from fbv3.runtime.local_worker import accepted_submission
    store, helper, context, parent, child = setup(tmp_path)
    root = api.queue_condition(helper, context, "parse", "a.c")["condition_task_id"]
    queue = ConditionQueue(store.path, store.identity)
    task = assign(helper, queue)
    session = tmp_path / "sessions/condition"
    session.mkdir(parents=True)
    monkeypatch.setattr(server, "CTX", {**helper.CTX, "ws_root": str(tmp_path), "session_dir": str(session)})
    result = server.submit_condition_analysis(root, [{"kind": "blocked", "description": "needs a real callee measurement",
        "citations": ["a.c:4-6"]}])
    assert result["ok"] and queue.get(root)["state"] == "complete"
    for language in ("c", "jvm"):
        arguments = dict(language=language, condition_kind="analyze", condition_task_id=root)
        assert accepted_submission("breaker", "submit_condition_analysis", json.dumps(result), session, **arguments)
        assert not accepted_submission("breaker", "submit_report", '{"ok":true}', session, **arguments)
        assert not accepted_submission("breaker", "submit_condition_analysis", json.dumps({**result, "task_id": "0" * 64}), session, **arguments)
    receipt = session / "out/condition-result.json"
    original = json.loads(receipt.read_text())
    receipt.write_text(json.dumps({**original, "submission": "submit_condition_mutator"}))
    assert not accepted_submission("breaker", "submit_condition_analysis", json.dumps(result), session,
        language="c", condition_kind="analyze", condition_task_id=root)
    second = queue.add(queue.definition(context_id=context, root_context_id=context,
        function=task["function"], necessary_condition="return exactly 4", seed_sha256=parent))
    assigned = queue.claim()
    assert assigned["id"] == second
    server.CTX.update(condition_task_id=second, condition_lease_token=assigned["lease_token"])
    result = server.submit_condition_analysis(second, [{"kind": "leaf", "description": "direct argument comparison",
        "condition": "n == 4", "target": "a.c:5", "citations": ["a.c:4-6"]}])
    leaf = queue.claim()
    assert leaf["id"] in result["children"] and leaf["kind"] == "mutate"
    server.CTX.update(condition_task_id=leaf["id"], condition_lease_token=leaf["lease_token"])
    result = server.submit_condition_mutator(leaf["id"], reason="the actual harness input mapping is unavailable",
        citations=["a.c:4-6"])
    assert result["ok"] and queue.get(leaf["id"])["resolution"]["kind"] == "no_mutator"
    assert accepted_submission("breaker", "submit_condition_mutator", json.dumps(result), session,
        language="jvm", condition_kind="mutate", condition_task_id=leaf["id"])


def test_recursive_callee_work_rechecks_original_branch_and_survives_restore(tmp_path):
    store, server, context, parent, child = setup(tmp_path)
    root = api.queue_condition(server, context, "parse", "a.c")["condition_task_id"]
    queue = ConditionQueue(store.path, store.identity)
    assert assign(server, queue)["id"] == root
    path = {"kind": "callee", "description": "the comparison depends on helper's return", "condition": "return 4",
            "target": "a.c:2", "callee": "helper", "callee_file": "a.c", "callsite": "a.c:5", "citations": ["a.c:1-6"]}
    with pytest.raises(ValueError, match="outside|candidate edge"):
        api.submit_condition_analysis(server, root, [{**path, "callsite": "a.c:6"}])
    api.submit_condition_analysis(server, root, [path])
    task = assign(server, queue)
    assert task["depth"] == 1 and task["function"]["name"] == "helper"
    api.submit_condition_analysis(server, task["id"], [{"kind": "leaf", "description": "the argument is returned unchanged",
        "condition": "n == 4", "target": "a.c:2", "citations": ["a.c:1-3"]}])
    leaf = assign(server, queue)
    assert leaf["kind"] == "mutate"
    mutator = store.add_mutator(leaf["context_id"], {"code": "def mutate(seed): return b'child'", "dataflow_trace": []})
    api.submit_condition_mutator(server, leaf["id"], mutator)
    store.record_attempt(mutator, parent, {"child_sha256": child, "new_features": 1})
    assert reconcile(store) == 1 and reconcile(store) == 0
    assert queue.get(root)["state"] == "complete"
    restored = ContextStore(tmp_path / "continued", store.identity)
    assert restored.restore_from(tmp_path)
    assert ConditionQueue(restored.path, restored.identity).get(leaf["id"])["resolution"]["mutator_id"] == mutator
    assert store.publish(tmp_path / "published")["included_exports"] == 2
    # Even rewriting the record hash cannot turn a false count into LLVM evidence.
    with queue.connect() as db:
        text = db.execute("SELECT body FROM condition_observations").fetchone()[0]
        value = json.loads(text)
        assert value["transition"] and value["child_count"] == 1
        value["child_count"] = 2
        db.execute("UPDATE condition_observations SET body=?,sha256=?", (canonical(value), identifier(value)))
    with pytest.raises(ValueError, match="branch"):
        store.publish(tmp_path / "tampered")


def test_explicit_coverage_measurement_finishes_the_root_goal_before_child_dispatch(tmp_path, monkeypatch):
    from fbv3.tools import server
    store, helper, context, parent, child = setup(tmp_path)
    root = api.queue_condition(helper, context, "parse", "a.c")["condition_task_id"]
    queue = ConditionQueue(store.path, store.identity)
    task = assign(helper, queue)
    session = tmp_path / "sessions/condition"
    session.mkdir(parents=True)
    monkeypatch.setattr(server, "CTX", {**helper.CTX, "ws_root": str(tmp_path), "session_dir": str(session)})
    input_path = "/ws/" + str(store.input_path(child).relative_to(tmp_path))
    server.CTX['condition_lease_token'] = 'stale-owner'
    assert 'condition_observation' not in server.read_seed_cov('a.c:5', input_path)
    server.CTX['condition_lease_token'] = task['lease_token']
    result = server.read_seed_cov('a.c:5', input_path)
    assert result['ok'] and result['condition_observation']['transition'] is True
    assert server.read_seed_cov('a.c:5', input_path)['condition_observation'] == result['condition_observation']
    assert queue.get(root)['state'] == 'running'
    accepted = server.submit_condition_analysis(root, [{"kind": "callee", "description": "the helper's result controls the branch",
        "condition": "return 4", "target": "a.c:2", "callee": "helper", "callee_file": "a.c",
        "callsite": "a.c:5", "citations": ["a.c:1-6"]}])
    assert accepted['ok'] and queue.get(root)['state'] == 'complete'
    assert queue.get(accepted['children'][0])['state'] == 'satisfied' and not queue.pending()
    assert 'condition_observation' not in server.read_seed_cov('a.c:5', input_path)
    restored = ContextStore(tmp_path / 'continued', store.identity)
    assert restored.restore_from(tmp_path)
    assert ConditionQueue(restored.path, restored.identity).get(accepted['children'][0])['state'] == 'satisfied'
