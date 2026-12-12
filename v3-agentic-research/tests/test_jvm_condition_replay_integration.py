"""Replay condition scheduling against retained real Okio bytecode evidence."""
import hashlib
import json
import os
import shutil
import tarfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from fbv3.directed.conditions import ConditionQueue
from fbv3.jvm.evidence import digest, save
from fbv3.jvm.guidance import Ledger, submit_context
from fbv3.tools import condition_guidance

pytestmark = pytest.mark.docker


def test_real_okio_repeated_project_prefix_preserves_condition_recursion(tmp_path):
    location = os.environ.get("FBV3_TEST_OKIO_CONTEXT_RUN")
    if not location:
        pytest.skip("set a completed real Okio context run with retained bytecode and measured seeds")
    root = Path(location).resolve()
    result = json.loads((root / "result.json").read_text())
    assert result["status"] == "completed"
    assert result["source"]["source_commit"] == "8b870e8eaacecb1c1ceffbbb47246112604a1f92"
    assert not result["source"]["source_dirty"]
    runtime = json.loads((root / "lg/jvm/jvm-runtime.json").read_text())
    graph = root / "results/jvm-call-graph.json"
    indexed = json.loads(graph.read_text())
    workspace = tmp_path / "shared"
    source = workspace / "src/okio"
    shutil.copytree(root / "source", source, symlinks=True)
    identity = hashlib.sha256(json.dumps(runtime, sort_keys=True).encode()).hexdigest()
    ctx = {"language": "jvm", "project": "okio", "ws_root": str(workspace), "jvm": {
        "project": "okio", "source": str(source), "image": runtime["image"],
        "recipe": runtime["recipe"], "runtime_sha256": identity, "runtime_files": runtime["files"],
        "build_out": str(root / "lg/jvm/out/address"), "call_graph": str(graph),
        "call_graph_sha256": digest(graph)}}
    ledger = Ledger(ctx)
    ledger.initialize(runtime, previous=root)
    server = SimpleNamespace(CTX=ctx, _ws_root=lambda: workspace)
    queue = ConditionQueue(ledger.path, identity)
    def claim(expected):
        task = queue.claim()
        assert task["id"] == expected
        ctx.update(condition_task_id=task["id"], condition_lease_token=task["lease_token"])
        return task
    def finish_blocked(task_id, citation):
        return condition_guidance.submit_condition_analysis(server, task_id, [{"kind": "blocked",
            "description": "The retained harness normalizes the public input; this control does not assert infeasibility.",
            "citations": [citation]}])
    # Reproduce the exact queue rejection from the first matched Qwen run.
    context = next(row for row in ledger.records("contexts")
                   if row["location"] == {"file": "okio/src/commonMain/kotlin/okio/internal/ByteString.kt", "line": 315})
    method = "okio.internal.-ByteString.decodeHexDigit(C)I"
    queued = condition_guidance.queue_condition(server, context["id"], method,
        "okio/okio/src/commonMain/kotlin/okio/internal/ByteString.kt")["condition_task_id"]
    claim(queued)
    finish_blocked(queued, "okio/okio/src/commonMain/kotlin/okio/internal/ByteString.kt:311-318")
    # Also exercise the same coordinate conversion for an actual compiled edge.
    edge = next(e for e in indexed["edges"] if e["source"] == "bytecode"
        and e["caller"] == "okio.ByteString.<clinit>()V" and e["callee"] == "okio.ByteString.<init>([B)V")
    caller, callee = (indexed["methods"][edge[key]] for key in ("caller", "callee"))
    target = callee["file"] + ":" + str(callee["line"])
    fresh = submit_context(server, edge["callsite"], "the real constructor receives a byte array",
        "retain the compiled initializer-to-constructor edge", context["seed_sha256"],
        [edge["callsite"]], [edge["callsite"]], "key_condition")["context_id"]
    parent = condition_guidance.queue_condition(server, fresh, caller["name"], caller["file"])["condition_task_id"]
    claim(parent)
    resolved = condition_guidance.submit_condition_analysis(server, parent, [{"kind": "callee",
        "description": "the compiled initializer invokes the ByteString constructor",
        "condition": "the constructor receives a byte array", "target": target,
        "callee": callee["name"], "callee_file": callee["file"], "callsite": edge["callsite"],
        "citations": [edge["callsite"], target]}])
    child = resolved["children"][0]
    assert claim(child)["depth"] == 1
    finish_blocked(child, target)
    published = tmp_path / "published/results/context/jvm"
    ledger.publish(published)
    restored = Ledger({**ctx, "ws_root": str(tmp_path / "restored/shared")})
    restored.initialize(runtime, previous=tmp_path / "published")
    saved = ConditionQueue(restored.path, identity)
    assert all(saved.get(key)["state"] == "complete" for key in (queued, parent, child))
    save(tmp_path / "result.json", {"runtime_sha256": identity, "source_run": str(root),
        "compiled_edge": edge, "original_context": context["id"],
        "condition_tasks": [saved.get(key) for key in (queued, parent, child)]})


def test_real_saved_jvm_edge_can_satisfy_an_assigned_condition_before_mutation(tmp_path, monkeypatch):
    location = os.environ.get("FBV3_TEST_JVM_CONDITION_ARCHIVE")
    if not location:
        pytest.skip("set the retained json-sanitizer bytecode-guidance acceptance archive")
    archive = Path(location).resolve()
    assert digest(archive) == '247cf8bbdba7f99b2fa394cacdb6c9686eae00b592b0670e302f6c3192b15f36'
    extracted = tmp_path / 'original'
    with tarfile.open(archive) as saved:
        members = [item for item in saved if item.name.startswith(('evidence/old/source/',
            'evidence/old/lg/jvm/', 'evidence/portable-guidance/results/context/jvm/'))
            or item.name == 'evidence/old/result.json']
        saved.extractall(extracted, members=members, filter='data')
    original = extracted / 'evidence/old'
    runtime = json.loads((original / 'lg/jvm/jvm-runtime.json').read_text())
    identity = hashlib.sha256(json.dumps(runtime, sort_keys=True).encode()).hexdigest()
    assert identity == 'c0004baabafd731e74235232b376a906264ab24f5dc1723921c847558910fbd9'
    workspace = tmp_path / 'working/shared'
    source = workspace / 'src/json-sanitizer'
    shutil.copytree(original / 'source', source)
    ctx = {'language': 'jvm', 'project': 'json-sanitizer', 'ws_root': str(workspace),
        'session_dir': str(workspace / 'sessions/control'), 'session_id': 'control',
        'run_id': 'retained-jvm-condition', 'role': 'breaker', 'jvm': {
            'project': 'json-sanitizer', 'source': str(source), 'image': runtime['image'],
            'recipe': runtime['recipe'], 'runtime_sha256': identity, 'runtime_files': runtime['files'],
            'build_out': str(original / 'lg/jvm/out/address'), 'campaign': str(workspace / 'campaign')}}
    ledger = Ledger(ctx)
    ledger.initialize(runtime, previous=extracted / 'evidence/portable-guidance')
    queue = ConditionQueue(ledger.path, identity)
    old_context = next(row for row in ledger.records('contexts') if 'branch_goal' in row)
    with queue.connect() as db:
        old_task = next(json.loads(row[0]) for row in db.execute('SELECT body FROM condition_tasks')
                        if json.loads(row[0])['context_id'] == old_context['id']
                        and json.loads(row[0])['kind'] == 'analyze')
    from fbv3.tools import server
    monkeypatch.setattr(server, 'CTX', ctx)
    target = 'json-sanitizer/' + old_context['location']['file'] + ':' + str(old_context['location']['line'])
    fresh = submit_context(server, target, old_context['condition'],
        'Recheck the retained exact bytecode edge before dispatching another mutation',
        old_context['seed_sha256'], [], old_context['citations'], 'key_condition',
        branch_goal=old_context['branch_goal'])['context_id']
    root = queue.add(queue.definition(context_id=fresh, root_context_id=fresh,
        function=old_task['function'], necessary_condition=old_context['condition'], seed_sha256=old_context['seed_sha256']))
    lease = queue.claim()
    assert lease['id'] == root
    ctx.update(condition_task_id=root, condition_lease_token=lease['lease_token'])
    child_seed = '2574b71c86249bc36bf15157b4883f41da049924b6ddd4477f68af56d73d76b2'
    measured = server.read_seed_cov(target, '/ws/' + str(ledger.input(child_seed).relative_to(workspace)))
    assert measured['ok'] and measured['condition_observation']['transition'] is True
    assert measured['condition_observation']['kind'] == 'jvm_bytecode'
    accepted = server.submit_condition_analysis(root, [{'kind': 'leaf', 'target': target,
        'condition': old_context['condition'], 'description': 'The original independently measured edge is already reached',
        'citations': old_context['citations']}])
    assert accepted['ok'] and queue.get(accepted['children'][0])['state'] == 'satisfied'
    assert not queue.pending()
    delivered = workspace.parent / 'delivered'
    ledger.publish(delivered / 'results/context/jvm')
    restored = Ledger({**ctx, 'ws_root': str(tmp_path / 'restored/shared')})
    restored.initialize(runtime, previous=delivered)
    assert ConditionQueue(restored.path, identity).get(accepted['children'][0])['state'] == 'satisfied'
    save(tmp_path / 'control.json', {'classification': 'retained real JVM edge scheduling control; no new discovery',
        'archive_sha256': digest(archive), 'source': json.loads((original / 'result.json').read_text())['source'],
        'runtime_sha256': identity, 'original_context': old_context['id'], 'condition_task': root,
        'observation': measured['condition_observation'], 'child': queue.get(accepted['children'][0]),
        'restored_states': ConditionQueue(restored.path, identity).summary()['states']})
