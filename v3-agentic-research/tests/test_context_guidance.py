import gzip
import json
import subprocess
import sys
import os
import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest

from fbv3.directed.context import ContextStore, canonical, digest
from fbv3.fuzz.seed_coverage import location_hit, summarize
from fbv3.tools.container import mutator_runner


def measurement(branch=0):
    export = {"type": "llvm.coverage.json.export", "data": [{
        "files": [{"filename": "/src/a.c", "segments": [
            [1, 1, 1, True, True, False], [3, 1, 0, True, True, False],
            [5, 1, 1, True, True, False], [7, 1, 0, False, False, False]]}],
        "functions": [{"name": "parse", "filenames": ["/src/a.c"], "count": 1,
            "regions": [[1, 1, 7, 1, 1, 0, 0, 0]],
            "branches": [[2, 1, 2, 9, 1 - branch, branch, 0, 0, 4]]}]}]}
    raw = json.dumps(export).encode()
    return {"export": raw, "evidence": {**summarize(export), "export_sha256": digest(raw)}}


def test_single_input_evidence_preserves_branch_direction():
    first, second = measurement(0)["evidence"], measurement(1)["evidence"]
    assert set(first["features"]) != set(second["features"])
    assert location_hit(first, {"file": "/src/a.c", "line": 2})
    assert not location_hit(first, {"file": "a.c", "line": 4})
    assert not location_hit(first, {"file": "other.c", "line": 2})


def test_exact_input_lane_does_not_wait_for_corpus_replay_but_serializes_itself(tmp_path):
    from fbv3.fuzz import seed_coverage
    from fbv3.fuzz.isolated_coverage import IsolatedCoverage
    from fbv3.locks import file_lock
    calls = []
    def execute(argv, **kwargs):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, measurement()["export"], b"")
    ws = SimpleNamespace(root=tmp_path, coverage_lock_name=IsolatedCoverage.coverage_lock_name, exec=execute)
    arguments = {"binary":"/ws/fuzz", "input_path":"/ws/input", "expected_input_sha256":digest(b"input")}
    with file_lock(tmp_path / "coverage/.fbv3-export.lock", "corpus replay"):
        result, error = seed_coverage.measure(ws, timeout_s=10, **arguments)
    assert result["evidence"]["input_sha256"] == arguments["expected_input_sha256"] and not error
    with file_lock(tmp_path / "coverage/.fbv3-seed-export.lock", "another exact-input replay"):
        result, error = seed_coverage.measure(ws, timeout_s=1, **arguments)
    assert not result and "lock" in error and len(calls) == 1
    with pytest.raises(ValueError, match="image identity"):
        IsolatedCoverage(tmp_path, "mutable-image:latest", "run", 768, 1, 128)


def test_exact_input_measurement_rejects_changed_bytes_before_execution(tmp_path):
    from fbv3.fuzz.seed_coverage import measure
    (tmp_path / "coverage").mkdir()
    seed = tmp_path / "seed"
    seed.write_bytes(b"changed")
    ws = SimpleNamespace(root=tmp_path, exec=lambda argv, timeout: subprocess.run(
        argv, capture_output=True, timeout=timeout))
    result, error = measure(ws, binary="/bin/true", input_path=str(seed),
                            expected_input_sha256=digest(b"original"))
    assert result == {} and "input changed" in error
    assert seed.read_bytes() == b"changed"


def test_exact_input_measurement_checks_its_private_copy_after_execution(tmp_path):
    from fbv3.fuzz.seed_coverage import measure
    (tmp_path / "coverage").mkdir()
    seed = tmp_path / "seed"
    seed.write_bytes(b"original")
    target = tmp_path / "target"
    target.write_text('#!/bin/sh\nchmod 600 "$2"\nprintf changed > "$2"\n')
    target.chmod(0o755)
    ws = SimpleNamespace(root=tmp_path, exec=lambda argv, timeout: subprocess.run(
        argv, capture_output=True, timeout=timeout))
    result, error = measure(ws, binary=str(target), input_path=str(seed),
                            expected_input_sha256=digest(b"original"))
    assert result == {} and "input changed" in error
    assert seed.read_bytes() == b"original"


def test_context_rejects_coverage_bound_to_another_input(tmp_path):
    manifest = {"binary":"input-identity"}
    store = ContextStore(tmp_path, digest(canonical(manifest).encode()))
    store.initialize(manifest)
    measured = measurement()
    measured["evidence"]["input_sha256"] = digest(b"different")
    with pytest.raises(ValueError, match="different input"):
        store.add_seed(b"actual", measured)
    assert not store.seeds()


@pytest.mark.parametrize("route", ["worker", "tool"])
@pytest.mark.parametrize("changed", ["", "before_library", "during_library", "before_binary", "during_binary"])
def test_exact_measurement_checks_the_complete_runtime_before_publication(tmp_path, monkeypatch, route, changed):
    from fbv3.directed.guidance import RuntimeGuidance
    from fbv3.fuzz import runtime_identity, seed_coverage
    from fbv3.tools import context_guidance
    runtime = tmp_path / "out/coverage"
    runtime.mkdir(parents=True)
    binary, library = runtime / "fuzz", runtime / "libparser.so"
    binary.write_bytes(b"original executable")
    library.write_bytes(b"original dependency")
    saved = runtime_identity.record(tmp_path,"fuzz")["builds"]["coverage"]
    manifest = {"coverage_sha256":saved["binary_sha256"], "coverage_runtime_sha256":saved["runtime_sha256"]}
    store = ContextStore(tmp_path,digest(canonical(manifest).encode()))
    store.initialize(manifest)
    selected = binary if changed.endswith("binary") else library
    if changed.startswith("before"):
        selected.write_bytes(b"changed runtime")
    measured = []
    def run(*args, **kwargs):
        measured.append(True)
        if changed.startswith("during"):
            selected.write_bytes(b"changed runtime")
        return measurement(), ""
    monkeypatch.setattr(seed_coverage,"measure",run)
    host = lambda value:tmp_path / value.removeprefix("/ws/")
    if route == "worker":
        worker = RuntimeGuidance.__new__(RuntimeGuidance)
        worker.ws = SimpleNamespace(root=tmp_path,to_host=host,to_container=str)
        worker.store,worker.manifest = store,manifest
        worker.run = SimpleNamespace(lg=SimpleNamespace(binary="fuzz"))
        worker._left = lambda:100
        execute = lambda:worker.measure(b"input")
    else:
        server = SimpleNamespace(CTX={"coverage_bin":"/ws/out/coverage/fuzz"},
            _ws_root=lambda:tmp_path,_to_host=host,_to_container=str,_tool_timeout=lambda limit:limit)
        execute = lambda:context_guidance.ensure_seed(server,store,b"input")
    if changed:
        with pytest.raises(ValueError,match="coverage (binary|runtime) changed"):
            execute()
        assert not store.seeds()
        assert store.input_path(digest(b"input")).read_bytes() == b"input"
        assert bool(measured) == changed.startswith("during")
    else:
        assert execute()["evidence"]["runtime"] == saved
        assert store.seed(digest(b"input"))["evidence"]["runtime"] == saved


def test_measurement_runtime_identity_is_checked_on_insert_restore_and_export(tmp_path):
    manifest = {"coverage_sha256":digest(b"binary"),"coverage_runtime_sha256":digest(b"runtime")}
    store = ContextStore(tmp_path,digest(canonical(manifest).encode()))
    store.initialize(manifest)
    value = measurement()
    value["evidence"]["runtime"] = {"binary_sha256":manifest["coverage_sha256"],
                                  "runtime_sha256":digest(b"different runtime")}
    with pytest.raises(ValueError,match="execution identity"):
        store.add_seed(b"input",value)
    value["evidence"]["runtime"]["runtime_sha256"] = manifest["coverage_runtime_sha256"]
    sha = store.add_seed(b"input",value)
    assert ContextStore(tmp_path/"accepted",store.identity).restore_from(tmp_path)
    value["evidence"]["runtime"]["runtime_sha256"] = digest(b"modified runtime")
    with store.connect() as db:
        db.execute("UPDATE seeds SET evidence=? WHERE hash=?",(canonical(value["evidence"]),sha))
    with pytest.raises(ValueError,match="execution identity"):
        ContextStore(tmp_path/"rejected",store.identity).restore_from(tmp_path)
    with pytest.raises(ValueError,match="execution identity"):
        store.publish(tmp_path/"published",[sha])
    assert not (tmp_path/"published").exists()


def test_line_only_seed_selection_preserves_real_coverage_and_full_evidence(tmp_path):
    manifest={'binary':'compact-selection'}
    store=ContextStore(tmp_path,digest(canonical(manifest).encode()))
    store.initialize(manifest)
    sha=store.add_seed(b'input',measurement())
    full,=store.seeds()
    compact,=store.seeds(lines_only=True)
    assert compact=={**full,'evidence':{'lines':full['evidence']['lines']}}
    assert store.seed(sha)==full
    assert store.seeds({'file':'a.c','line':1},lines_only=True)==[compact]
    assert not store.seeds({'file':'a.c','line':99},lines_only=True)


def test_line_selection_supports_sqlite_without_json_functions(tmp_path, monkeypatch):
    import sqlite3
    from contextlib import contextmanager
    manifest = {"binary":"sqlite-selection"}
    store = ContextStore(tmp_path,digest(canonical(manifest).encode()))
    store.initialize(manifest)
    for data in (b"first",b"second"):
        store.add_seed(data,measurement())
    expected = store.seeds(limit=1,lines_only=True)
    original = store.connect
    error = "no such function: json_extract"
    @contextmanager
    def limited():
        with original() as db:
            class Connection:
                def execute(self, query, parameters=()):
                    if "json_extract" in query:
                        raise sqlite3.OperationalError(error)
                    return db.execute(query,parameters)
            yield Connection()
    monkeypatch.setattr(store,"connect",limited)
    assert store.seeds(limit=1,lines_only=True) == expected
    assert store.seeds({"file":"a.c","line":1},limit=1,lines_only=True) == expected
    error = "database is locked"
    with pytest.raises(sqlite3.OperationalError,match="locked"):
        store.seeds(lines_only=True)


def test_compact_covered_lines_do_not_bridge_missing_lines():
    from fbv3.fuzz.seed_coverage import merge_line_spans
    spans=[[9,12],[1,3],[2,4],[5,6],[9,10],[14,14]]
    merged=merge_line_spans(spans)
    assert merged==[[1,6],[9,12],[14,14]]
    assert all(location_hit({'lines':{'a.c':spans}},{'file':'a.c','line':line}) ==
               location_hit({'lines':{'a.c':merged}},{'file':'a.c','line':line}) for line in range(1,17))


def test_model_coverage_summary_retains_exact_line_and_branch_evidence(tmp_path):
    from fbv3.tools import context_guidance as api
    evidence = measurement(1)["evidence"]
    summary = api.coverage_summary(evidence, {"file":"a.c", "line":2})
    assert summary["target_line_reached"] and summary["lines_complete"]
    assert [feature for feature in summary["target_features"] if feature[0] == "branch"] == [
        ["branch", "a.c", 2, 1, 2, 9, 1]]
    assert "features" not in summary
    for line in range(1, 9):
        assert location_hit(summary, {"file":"a.c", "line":line}) == location_hit(evidence, {"file":"a.c", "line":line})
    sparse = {**evidence, "lines":{"a.c":[[line,line] for line in range(1,200,2)]}}
    bounded = api.coverage_summary(sparse)
    assert not bounded["lines_complete"] and len(bounded["lines"]["a.c"]) == 64
    assert not location_hit(bounded, {"file":"a.c", "line":2})
    manifest = {"binary":"summary"}
    store = ContextStore(tmp_path, digest(canonical(manifest).encode()))
    store.initialize(manifest)
    sha = store.add_seed(b"input", measurement(1))
    server = SimpleNamespace(CTX={"context_identity":store.identity}, _ws_root=lambda:tmp_path, _to_container=str)
    brief = api.read_seed_cov(server)["seeds"][0]
    full = api.read_seed_cov(server, include_features=True)["seeds"][0]
    assert brief["sha256"] == full["sha256"] == sha
    assert full["evidence"] == evidence and "features" not in brief["evidence"]
    assert digest(gzip.decompress(Path(brief["coverage_export"]).read_bytes())) == brief["evidence"]["export_sha256"]


def test_target_branch_counts_come_from_the_hash_checked_input_export(tmp_path):
    from fbv3.tools import context_guidance as api
    manifest = {"binary":"branch-counts"}
    store = ContextStore(tmp_path,digest(canonical(manifest).encode()))
    store.initialize(manifest)
    (tmp_path/'src').mkdir()
    (tmp_path/'src/a.c').write_text('/* source */\nx != 123\n' + '/* source */\n'*6)
    sha = store.add_seed(b'input',measurement(1))
    session = SimpleNamespace(CTX={'context_identity':store.identity},_ws_root=lambda:tmp_path,_to_container=str)
    item, = api.read_seed_cov(session,target='a.c:2')['seeds']
    assert item['evidence']['target_line_reached']
    assert item['target_branches'] == {'file':'a.c','line':2,'complete':True,'records':[
        {'function':'parse','start':[2,1],'end':[2,9],'true_count':0,'false_count':1,
         'source_expression':'x != 123','source_expression_complete':True}]}
    export = store.root/'exports'/(sha+'.json.gz')
    with gzip.open(export,'wb') as stream:
        stream.write(measurement(0)['export'])
    with pytest.raises(ValueError,match='coverage was modified'):
        api.read_seed_cov(session,target='a.c:2')


def test_uncovered_target_can_select_a_seed_by_measured_path_progress(tmp_path, monkeypatch):
    from fbv3.tools import context_guidance as api
    manifest = {'binary':'path-seed-selection'}
    store = ContextStore(tmp_path,digest(canonical(manifest).encode()))
    store.initialize(manifest)
    (tmp_path/'src').mkdir()
    (tmp_path/'src/a.c').write_text('/* source */\n'*8)
    deep = store.add_seed(b'older deeper input',measurement())
    raw = json.loads(measurement()['export'])
    raw['data'][0]['files'][0]['segments'][2][2] = 0
    encoded = json.dumps(raw).encode()
    short = store.add_seed(b'newer shallow input',{'export':encoded,
        'evidence':{**summarize(raw),'export_sha256':digest(encoded)}})
    session = SimpleNamespace(CTX={'context_identity':store.identity},_ws_root=lambda:tmp_path,_to_container=str)
    assert api.read_seed_cov(session,target='a.c:4')['seeds'] == []
    queries = []
    original = ContextStore.seeds
    def bounded(self, location=None, limit=1000, **kwargs):
        queries.append((location,limit,kwargs))
        return original(self,location,limit,**kwargs)
    monkeypatch.setattr(ContextStore,'seeds',bounded)
    result = api.read_seed_cov(session,target='a.c:4',call_path=['a.c:1']*8+['a.c:5','a.c:4'])
    assert queries == [(None,4000,{'lines_only':True})]
    assert result['selection'] == {'mode':'path_progress','scope':'most_recent_4000','candidates':2}
    assert [row['sha256'] for row in result['seeds']] == [deep,short]
    facts = result['seeds'][0]['path_evidence']
    assert facts['covered_prefix'] == 9 and facts['distinct_covered_prefix'] == 2
    assert facts['distinct_covered_locations'] == 2 and not facts['target_line_reached']
    assert facts['path_order'] == facts['condition_status'] == 'unproven'
    for arguments in ({'call_path':['a.c:1']}, {'target':'a.c:4','call_path':['a.c:1']*33},
                      {'target':'a.c:4','call_path':{}}):
        with pytest.raises(ValueError,match='path-based seed selection'):
            api.read_seed_cov(session,**arguments)


def test_branch_counts_remain_per_compiled_function_and_report_truncation():
    from fbv3.fuzz.seed_coverage import branches_at
    raw = json.loads(measurement()['export'])
    raw['data'][0]['functions'].append({**raw['data'][0]['functions'][0], 'name':'parse<int>'})
    result = branches_at(raw,{'file':'a.c','line':2},limit=1)
    assert not result['complete'] and len(result['records']) == 1
    assert result['records'][0]['true_count'] == 1 and result['records'][0]['false_count'] == 0


def test_branch_counts_resolve_macro_file_ids_without_merging_expansions():
    from fbv3.fuzz.seed_coverage import branches_at
    raw = json.loads(measurement()['export'])
    function = raw['data'][0]['functions'][0]
    function['filenames'] += ['/src/macros.h', '/src/macros.h']
    function['branches'] += [[20, 4, 20, 12, 0, 3, 1, 0, 4],
                             [20, 4, 20, 12, 0, 3, 2, 0, 4],
                             [20, 4, 20, 12, 1, 0, 99, 0, 4]]
    result = branches_at(raw, {'file':'macros.h', 'line':20})
    assert result['complete']
    assert [record['file_id'] for record in result['records']] == [1, 2]
    assert all(record['false_count'] == 3 for record in result['records'])
    assert not branches_at(raw, {'file':'a.c', 'line':20})['records']
    assert not branches_at(raw, {'file':'macros.h', 'line':20}, limit=1)['complete']
    idle = {**function, 'name':'a_idle', 'branches':[[20, 4, 20, 12, 0, 0, 1, 0, 4]]}
    raw['data'][0]['functions'].insert(0, idle)
    assert branches_at(raw, {'file':'macros.h', 'line':20}, limit=1)['records'][0]['function'] == 'parse'


def test_callsite_branch_counts_follow_only_the_exact_nested_macro_expansion(tmp_path):
    from fbv3.fuzz.seed_coverage import branches_at, branch_observation
    from fbv3.fuzz.coverage_source import SourceExpressions
    raw = json.loads(measurement()['export'])
    function = raw['data'][0]['functions'][0]
    function['filenames'] += ['/src/wrapper.h', '/src/macros.h', '/src/wrapper.h', '/src/macros.h']
    function['regions'] += [[5,4,5,11,1,0,1,1], [10,2,10,8,1,1,2,1],
                            [6,4,6,11,1,0,3,1], [10,2,10,8,1,3,4,1]]
    function['branches'] += [[20,4,20,12,0,3,2,0,4], [20,4,20,12,4,0,4,0,4]]
    result = branches_at(raw, {'file':'a.c','line':5})
    record, = result['records']
    assert record == {'function':'parse','start':[20,4],'end':[20,12], 'true_count':0,'false_count':3,
        'file_id':2,'expanded_file_id':0,'file':'macros.h',
        'expansion_at':{'file':'a.c','start':[5,4],'end':[5,11]}}
    (tmp_path/'macros.h').write_text('\n'*19 + '   x != 123\n')
    assert SourceExpressions(tmp_path).annotate(result, 'a.c')['records'][0]['source_expression'] == 'x != 123'
    goal = {key:record[key] for key in ('function','start','end','file_id','expanded_file_id')}
    goal['side'] = 'true'
    assert branch_observation(raw, {'file':'a.c','line':5}, goal)['count'] == 0
    with pytest.raises(ValueError, match='unambiguous'):
        branch_observation(raw, {'file':'a.c','line':6}, goal)
    assert branches_at(raw, {'file':'a.c','line':6})['records'][0]['true_count'] == 4
    assert not branches_at(raw, {'file':'a.c','line':7})['records']


def test_branch_goals_require_exact_unambiguous_compiled_coordinates():
    from fbv3.fuzz.seed_coverage import branch_observation
    raw = json.loads(measurement(1)['export'])
    goal = {'function':'parse','start':[2,1],'end':[2,9],'side':'true'}
    observed = branch_observation(raw, {'file':'a.c','line':2}, goal)
    assert observed['count'] == 0 and not observed['taken'] and observed['false_count'] == 1
    assert observed['goal']['file_id'] == observed['goal']['expanded_file_id'] == 0
    for invalid in ({**goal,'side':'both'}, {**goal,'start':[True,1]}, {**goal,'end':[1,1]},
                    {**goal,'file_id':-1}, {**goal,'true_count':0}, {**goal,'function':'other'}):
        with pytest.raises(ValueError, match='branch_goal'):
            branch_observation(raw, {'file':'a.c','line':2}, invalid)
    function = raw['data'][0]['functions'][0]
    function['filenames'] += ['/src/macros.h','/src/macros.h']
    function['branches'] += [[20,4,20,12,0,3,1,0,4], [20,4,20,12,4,0,2,0,4]]
    macro = {'function':'parse','start':[20,4],'end':[20,12],'side':'true','file_id':1}
    assert not branch_observation(raw, {'file':'macros.h','line':20}, macro)['taken']
    assert branch_observation(raw, {'file':'macros.h','line':20}, {**macro,'file_id':2})['count'] == 4
    raw['data'][0]['functions'].append(json.loads(measurement(0)['export'])['data'][0]['functions'][0])
    with pytest.raises(ValueError, match='unambiguous'):
        branch_observation(raw, {'file':'a.c','line':2}, goal)


def test_target_branch_counts_survive_resume_and_reject_rewritten_claims(tmp_path):
    from fbv3.tools import context_guidance as api
    manifest = {'binary':'branch-goal'}
    store = ContextStore(tmp_path,digest(canonical(manifest).encode()))
    store.initialize(manifest)
    (tmp_path/'src').mkdir()
    (tmp_path/'src/a.c').write_text('/* source */\nx != 123\n' + '/* source */\n'*6)
    parent = store.add_seed(b'parent',measurement(1))
    child = store.add_seed(b'child',measurement(0))
    session = SimpleNamespace(CTX={'context_identity':store.identity},_ws_root=lambda:tmp_path,_to_container=str)
    args = dict(target='a.c:2',condition='x != 123',description='select the missing true direction',
                seed_sha256=parent,call_path=[],citations=['a.c:2'],kind='key_condition')
    legacy = api.submit_context(session,**args)['context_id']
    assert api.submit_context(session,**args,branch_goal=None)['context_id'] == legacy
    result = api.submit_context(session,**args,
        branch_goal={'function':'parse','start':[2,1],'end':[2,9],'side':'true'})
    assert result['target_line_reached'] and not result['target_branch']['taken']
    assert result['condition_status'] == 'unproven'
    key = result['context_id']
    goal = store.context(key)['branch_goal']
    mutator = store.add_mutator(key,{'code':'def mutate(seed): return b"child"'})
    observation = {'child_sha256':child,'target_branch':{'goal':goal,'parent_count':0,'child_count':1},
                   'target_branch_newly_taken':True}
    store.record_attempt(mutator,parent,observation)
    assert store.summary()['gains'] == 1
    restored = ContextStore(tmp_path/'continued',store.identity)
    assert restored.restore_from(tmp_path)
    assert restored.context(key)['branch_goal'] == goal
    assert restored.branch_observation(child,{'file':'a.c','line':2},goal)['count'] == 1
    assert store.publish(tmp_path/'published')['included_exports'] == 2
    assert api.guidance_status(session)['recent_contexts'][-1]['branch_goal'] == goal
    # The boolean remains internally consistent, but the actual LLVM count is 1.
    observation['target_branch']['child_count'] = 42
    with store.connect() as db:
        db.execute('UPDATE attempts SET result=? WHERE mutator=?',(canonical(observation),mutator))
    with pytest.raises(ValueError,match='branch count does not match'):
        ContextStore(tmp_path/'invalid',store.identity).restore_from(tmp_path)
    with pytest.raises(ValueError,match='branch count does not match'):
        store.publish(tmp_path/'invalid-export')


@pytest.mark.parametrize("change", ["false_claim", "non_boolean", "unmeasured_child", "negative_features", "boolean_features"])
def test_mutation_line_gains_are_checked_against_both_measured_inputs(tmp_path, change):
    manifest = {"binary":"line-gain"}
    store = ContextStore(tmp_path / "original", digest(canonical(manifest).encode()))
    store.initialize(manifest)
    parent = store.add_seed(b"parent", measurement())
    export = json.loads(measurement()["export"])
    export["data"][0]["files"][0]["segments"][1][2] = 1
    raw = json.dumps(export).encode()
    child = store.add_seed(b"child", {"export":raw, "evidence":{**summarize(export), "export_sha256":digest(raw)}})
    context = store.add_context({"location":{"file":"a.c", "line":4}, "seed_sha256":parent})
    mutator = store.add_mutator(context, {"code":"def mutate(seed): return b'child'"})
    result = {"child_sha256":child, "new_features":0, "target_line_newly_reached":True}
    store.record_attempt(mutator, parent, result)
    assert store.publish(tmp_path / "good")["gains"] == 1
    assert ContextStore(tmp_path / "continued",store.identity).restore_from(tmp_path / "original")
    if change == "false_claim": result["target_line_newly_reached"] = False
    elif change == "non_boolean": result["target_line_newly_reached"] = 1
    elif change == "unmeasured_child": result["child_sha256"] = store.stage_input(b"unmeasured")
    elif change == "negative_features": result["new_features"] = -1
    else: result["new_features"] = True
    with store.connect() as db:
        db.execute("UPDATE attempts SET result=?", (canonical(result),))
    with pytest.raises(ValueError, match="saved mutation (line observation|feature gain)"):
        store.publish(tmp_path / "invalid-export")
    with pytest.raises(ValueError, match="saved mutation (line observation|feature gain)"):
        ContextStore(tmp_path / "invalid",store.identity).restore_from(tmp_path / "original")


def test_macro_feature_upgrade_preserves_old_evidence_without_false_gains(tmp_path):
    from fbv3.directed.context import file_digest
    raw = json.loads(measurement()['export'])
    fn = raw['data'][0]['functions'][0]
    fn['filenames'] += ['/src/macros.h','/src/macros.h','/usr/include/system.h']
    fn['branches'] += [[20,4,20,12,0,3,1,0,4], [20,4,20,12,0,3,2,0,4],
                       [20,4,20,12,1,0,3,0,4], [20,4,20,12,1,0,99,0,4]]
    fn['regions'] += [[20,4,20,12,3,1,0,0]]
    def measured(version):
        encoded = json.dumps(raw).encode()
        return {'export':encoded,'evidence':{**summarize(raw,version=version),
                **({'summary_version':version} if version != 1 else {}),'export_sha256':digest(encoded)}}
    legacy, current = measured(1), measured(2)
    extra = set(current['evidence']['features']) - set(legacy['evidence']['features'])
    assert {tuple(json.loads(item)[-3:]) for item in extra} == {('parse',1,0),('parse',2,0)}
    assert len(extra) == 3  # two independent branch expansions and one region
    manifest = {'binary':'versioned-macro-features'}
    original = ContextStore(tmp_path/'original',digest(canonical(manifest).encode()))
    original.initialize(manifest)
    old = original.add_seed(b'old real measurement',legacy)
    original.add_context({'seed_sha256':old,'condition':'retained legacy evidence'})
    # Recreate the feature index written by the preceding application version.
    with original.connect() as db:
        db.execute("DELETE FROM metadata WHERE key='feature_index_v2'")
        db.execute('DELETE FROM features')
        db.executemany('INSERT INTO features VALUES (?)',((value,) for value in legacy['evidence']['features']))
    before = file_digest(original.path)
    restored = ContextStore(tmp_path/'continued',original.identity)
    assert restored.restore_from(tmp_path/'original')
    restored.initialize(manifest)
    new, added = restored.add_seed_with_delta(b'same measured branches',current)
    assert added == 0 and restored.summary()['feature_summary_version'] == 2
    assert restored.summary()['features'] == len(current['evidence']['features'])
    assert restored.seed(old)['evidence'] == legacy['evidence']
    assert file_digest(original.path) == before
    fn['branches'][1][4:6] = [1,0]
    _, added = restored.add_seed_with_delta(b'new macro branch direction',measured(2))
    assert added == 1
    restored.add_context({'seed_sha256':new,'condition':'current evidence'})
    assert restored.publish(tmp_path/'published')['included_exports'] == 2
    with pytest.raises(ValueError,match='summary version'):
        summarize(raw,version=99)


def test_attempt_frontier_ranks_distinct_measured_locations_and_retains_uncertainty(tmp_path, monkeypatch):
    from fbv3.tools import context_guidance as api, server as real_server
    from fbv3.fuzz.coverage import FunctionRow, write_index
    manifest = {"binary":"attempt-frontier"}
    store = ContextStore(tmp_path, digest(canonical(manifest).encode()))
    store.initialize(manifest)
    (tmp_path/'src').mkdir()
    (tmp_path/'src/a.c').write_text('/* source */\n'*8)
    seed = store.add_seed(b'input', measurement())
    session = SimpleNamespace(CTX={'context_identity':store.identity}, _ws_root=lambda:tmp_path)
    def attempt(target, path, observation):
        return api.report_attempt(session, target=target, seed_sha256=seed, observation=observation,
            call_path=path, citations=['a.c:1-6'])['attempt_id']
    deep = attempt('a.c:4', ['a.c:1','a.c:5','a.c:4'], 'A deeper candidate path.')
    repeated = attempt('a.c:4', ['a.c:1']*8+['a.c:4'], 'Repeated locations do not prove deeper execution.')
    status = api.guidance_status(session)['exploration_frontier']
    assert status['selection_scope'] == 'most_recent_256'
    assert [row['attempt_id'] for row in status['attempts']] == [deep,repeated]
    first = status['attempts'][0]
    assert first['candidate_location'] == {'file':'a.c','line':4}
    assert first['distinct_covered_prefix'] == 2 and not first['candidate_line_reached_by_seed']
    assert first['condition_status'] == first['path_order'] == 'unproven'
    reached = attempt('a.c:5', ['a.c:1','a.c:5'], 'The target line ran; its semantic condition is unknown.')
    assert store.exploration_frontier(1)['attempts'][0]['attempt_id'] == reached
    index = tmp_path/'functions/index.json'
    write_index([FunctionRow('parse','/src/a.c',1,8,1)],index)
    monkeypatch.setattr(real_server,'CTX',{'context_identity':store.identity,'ws_root':str(tmp_path),
        'function_index':str(index),'function_index_source':'coverage'})
    assert real_server.coverage_frontier.__wrapped__(max_targets=1)['exploration_frontier'] == store.exploration_frontier(1)


def test_exploration_reports_preserve_measured_facts_across_sessions_and_exports(tmp_path):
    from fbv3.tools import context_guidance as api
    manifest = {"binary":"exploration-reports"}
    store = ContextStore(tmp_path, digest(canonical(manifest).encode()))
    store.initialize(manifest)
    (tmp_path / "src").mkdir()
    (tmp_path / "src/a.c").write_text("/* source line */\n" * 8)
    seed = store.add_seed(b"actual input", measurement())
    server = SimpleNamespace(CTX={"context_identity":store.identity, "session_id":"first"},
                             _ws_root=lambda:tmp_path, _to_container=str)
    args = {"target":"a.c:4", "seed_sha256":seed, "observation":"The branch remains unexplained.",
            "call_path":["a.c:1", "a.c:4", "a.c:5"], "citations":["a.c:1-5"]}
    report = api.report_attempt(server, **args)
    assert not report["target_line_reached"] and report["covered_prefix"] == 1
    assert [step["line_reached"] for step in report["call_path"]] == [True, False, True]
    assert report["path_order"] == report["condition_status"] == "unproven"
    assert api.report_attempt(server, **args)["attempt_id"] == report["attempt_id"]
    server.CTX["session_id"] = "next"
    status = api.guidance_status(server)
    assert status["exploration_attempts"] == 1
    assert status["recent_exploration_attempts"][0]["id"] == report["attempt_id"]
    full = api.guidance_status(server, report["attempt_id"])["exploration_attempt"]
    assert full["origin"]["session_id"] == "first" and full["citations"] == ["a.c:1-5"]
    published = tmp_path / "published"
    evidence = store.publish(published)
    assert evidence["included_inputs"] == evidence["included_exports"] == evidence["exploration_attempts"] == 1
    assert (published / "inputs" / seed).read_bytes() == b"actual input"
    restored = ContextStore(tmp_path / "continued", store.identity)
    assert restored.restore_from(tmp_path)
    restored.initialize(manifest)
    assert restored.exploration_attempt(report["attempt_id"]) == full

    # A recomputed record ID cannot turn a missing covered line into a hit.
    changed = {key:value for key,value in full.items() if key != "id"}
    changed["target_line_reached"] = True
    text = canonical(changed)
    with store.connect() as db:
        db.execute("UPDATE exploration_attempts SET id=?,body=? WHERE id=?",
                   (digest(text.encode()), text, report["attempt_id"]))
    with pytest.raises(ValueError, match="does not match its measured seed"):
        ContextStore(tmp_path / "invalid", store.identity).restore_from(tmp_path)
    with pytest.raises(ValueError, match="does not match its measured seed"):
        store.publish(tmp_path / "invalid-export")


def test_debugger_witnesses_are_bound_to_the_measured_input_and_survive_resume(tmp_path):
    from fbv3.fuzz import reach_witness
    from fbv3.tools import context_guidance as api
    manifest = {"format":"fbv3-context-v2", "source":digest(b"source"),
                "sanitizer_sha256":digest(b"executable"), "sanitizer_runtime_sha256":digest(b"runtime")}
    store = ContextStore(tmp_path, digest(canonical(manifest).encode()))
    store.initialize(manifest)
    (tmp_path / "src").mkdir()
    (tmp_path / "src/a.c").write_text("/* source line */\n" * 8)
    seed = store.add_seed(b"actual input", measurement())
    other = store.add_seed(b"different input", measurement())
    protected = tmp_path / "state/reach-probes"
    _, log_sha = reach_witness.retain_text(protected, "logs", "Breakpoint 1, parse ()\n#0 parse\n")
    witness = {"format":reach_witness.FORMAT, "input_sha256":seed,
        "source":{"source_content_sha256":manifest["source"]}, "binary_sha256":manifest["sanitizer_sha256"],
        "runtime_sha256":manifest["sanitizer_runtime_sha256"], "gdb_log_sha256":log_sha,
        "identity_unchanged":True, "target":"parse", "reachability":"reached"}
    _, witness_sha = reach_witness.retain_text(protected, "records", json.dumps(witness,indent=2)+"\n")
    session = SimpleNamespace(CTX={"context_identity":store.identity}, _ws_root=lambda:tmp_path, _to_container=str)
    args = {"target":"a.c:4", "seed_sha256":seed, "observation":"Debugger reached the function.",
            "call_path":["a.c:1","a.c:4"], "citations":["a.c:1-5"], "reach_witnesses":[witness_sha]}
    with pytest.raises(ValueError, match="different evidence"):
        api.report_attempt(session, **{**args,"seed_sha256":other})
    for changed in ({"source":{"source_content_sha256":digest(b"other source")}},
                    {"binary_sha256":digest(b"other binary")}, {"runtime_sha256":digest(b"other runtime")}):
        _, bad = reach_witness.retain_text(protected,"records",json.dumps({**witness,**changed})+"\n")
        with pytest.raises(ValueError, match="different evidence"):
            api.report_attempt(session, **{**args,"reach_witnesses":[bad]})
    attempt = api.report_attempt(session, **args)["attempt_id"]
    read = api.guidance_status(session, attempt_id=attempt)
    assert read["exploration_attempt"]["reach_witnesses"] == [witness_sha]
    assert read["reach_witnesses"][0]["reachability"] == "reached"
    assert Path(read["reach_witnesses"][0]["gdb_log"]).read_text().startswith("Breakpoint 1")
    assert not read["exploration_attempt"]["target_line_reached"]
    assert read["exploration_attempt"]["condition_status"] == "unproven"
    published = tmp_path / "published"
    assert store.publish(published)["included_reach_witnesses"] == 1
    assert reach_witness.read(published / "reach-witnesses", witness_sha,
        input_path=published / "inputs" / seed, manifest=manifest) == witness
    shutil.rmtree(protected)
    resumed = ContextStore(tmp_path / "resumed",store.identity)
    assert resumed.restore_from(tmp_path)
    assert resumed.reach_witness(witness_sha,seed) == witness
    assert resumed.exploration_attempt(attempt)["reach_witnesses"] == [witness_sha]
    (store.root / "reach-witnesses/logs" / (log_sha + ".log")).write_text("changed")
    with pytest.raises(ValueError, match="log was modified"):
        ContextStore(tmp_path / "corrupt",store.identity).restore_from(tmp_path)
    with pytest.raises(ValueError, match="log was modified"):
        store.publish(published)
    assert reach_witness.read(published / "reach-witnesses", witness_sha,
        input_path=published / "inputs" / seed, manifest=manifest) == witness


def test_execution_witnesses_bind_runtime_and_survive_report_restore(tmp_path):
    from fbv3.fuzz import reach_witness, target_witness
    from fbv3.tools import context_guidance as api
    manifest = {"format":"fbv3-context-v2", "source":digest(b"source"),
                "sanitizer_sha256":digest(b"executable"), "sanitizer_runtime_sha256":digest(b"runtime")}
    store = ContextStore(tmp_path, digest(canonical(manifest).encode()))
    store.initialize(manifest)
    (tmp_path / "src").mkdir()
    (tmp_path / "src/a.c").write_text("/* source line */\n" * 8)
    seed = store.add_seed(b"actual input", measurement())
    other = store.add_seed(b"different input", measurement())
    protected = tmp_path / "state/target-runs"
    _, log_sha = reach_witness.retain_text(protected,"logs","completed target execution\n")
    witness = {"format":target_witness.FORMAT,"input_sha256":seed,
        "source":{"source_content_sha256":manifest["source"]},"binary_sha256":manifest["sanitizer_sha256"],
        "runtime_sha256":manifest["sanitizer_runtime_sha256"],"output_log_sha256":log_sha,
        "identity_unchanged":True,"execution_complete":True,"exit_code":0,"crashed":False}
    _, witness_sha = reach_witness.retain_text(protected,"records",json.dumps(witness)+"\n")
    session = SimpleNamespace(CTX={"context_identity":store.identity},_ws_root=lambda:tmp_path,_to_container=str)
    args = {"target":"a.c:4","seed_sha256":seed,"observation":"This exact target run exited cleanly.",
            "call_path":["a.c:1","a.c:4"],"citations":["a.c:1-5"],"execution_witnesses":[witness_sha]}
    with pytest.raises(ValueError,match="different evidence"):
        api.report_attempt(session,**{**args,"seed_sha256":other})
    for changed in ({"source":{"source_content_sha256":digest(b"other source")}},
                    {"binary_sha256":digest(b"other binary")},{"runtime_sha256":digest(b"other runtime")}):
        _, bad = reach_witness.retain_text(protected,"records",json.dumps({**witness,**changed})+"\n")
        with pytest.raises(ValueError,match="different evidence"):
            api.report_attempt(session,**{**args,"execution_witnesses":[bad]})
    attempt = api.report_attempt(session,**args)["attempt_id"]
    read = api.guidance_status(session,attempt_id=attempt)
    assert read["execution_witnesses"][0]["execution_complete"]
    assert Path(read["execution_witnesses"][0]["output_log"]).read_text()=="completed target execution\n"
    assert read["exploration_attempt"]["condition_status"]=="unproven"
    published=tmp_path/"published"
    assert store.publish(published)["included_execution_witnesses"]==1
    assert target_witness.read(published/"execution-witnesses",witness_sha,
        input_path=published/"inputs"/seed,manifest=manifest)==witness
    shutil.rmtree(protected)
    resumed=ContextStore(tmp_path/"resumed",store.identity)
    assert resumed.restore_from(tmp_path)
    assert resumed.execution_witness(witness_sha,seed)==witness
    assert resumed.exploration_attempt(attempt)["execution_witnesses"]==[witness_sha]
    (store.root/"execution-witnesses/logs"/(log_sha+".log")).write_text("changed")
    with pytest.raises(ValueError,match="log was modified"):
        ContextStore(tmp_path/"corrupt",store.identity).restore_from(tmp_path)
    with pytest.raises(ValueError,match="log was modified"):
        store.publish(published)
    assert target_witness.read(published/"execution-witnesses",witness_sha,
        input_path=published/"inputs"/seed,manifest=manifest)==witness


@pytest.mark.parametrize("status", ["clean", "incomplete", "crash"])
def test_mutation_execution_logs_survive_publication_and_resume_without_child_coverage(tmp_path, status):
    from fbv3.fuzz import target_witness
    manifest={"format":"fbv3-context-v2","source":digest(b"source"),"binary":"fuzz",
              "sanitizer_sha256":digest(b"executable"),"sanitizer_runtime_sha256":digest(b"runtime")}
    runtime={"binary_sha256":manifest["sanitizer_sha256"],"runtime_sha256":manifest["sanitizer_runtime_sha256"]}
    store=ContextStore(tmp_path/"original",digest(canonical(manifest).encode()))
    store.initialize(manifest)
    parent=store.add_seed(b"parent",measurement())
    child=store.stage_input(b"executed child")
    context=store.add_context({"location":{"file":"a.c","line":2},"seed_sha256":parent})
    mutator=store.add_mutator(context,{"code":"def mutate(seed): return seed+b'!'"})
    code=124 if status=="incomplete" else 1 if status=="crash" else 0
    fault="heap-buffer-overflow" if status=="crash" else ""
    output="[timeout]" if status=="incomplete" else "complete retained sanitizer output\n"
    key=target_witness.retain_mutation(store.root/"execution-witnesses",input_path=store.input_path(child),
        manifest=manifest,runtime=runtime,output=output,exit_code=code,crash_class=fault,
        crashed=status=="crash",mutator_id=mutator)
    result={"child_sha256":child,"exit_code":code,"crash_class":fault,"execution_witness":key,
            "sanitizer_runtime":runtime,"crashed":status=="crash"}
    if status=="incomplete":result.update(error="replay timed out",error_kind="infrastructure")
    store.record_attempt(mutator,parent,result)
    assert store.seed(child) is None
    published=tmp_path/"published"
    assert store.publish(published)["included_execution_witnesses"]==1
    witness=target_witness.read(published/"execution-witnesses",key,input_path=published/"inputs"/child,manifest=manifest)
    assert witness["execution_complete"] is (status!="incomplete")
    assert (published/"execution-witnesses/logs"/(witness["output_log_sha256"]+".log")).read_text()==output
    resumed=ContextStore(tmp_path/"resumed",store.identity)
    assert resumed.restore_from(tmp_path/"original")
    assert target_witness.read(resumed.root/"execution-witnesses",key,input_path=resumed.input_path(child),manifest=manifest)==witness
    table="attempt_errors" if status=="incomplete" else "attempts"
    with store.connect() as db:
        db.execute("UPDATE "+table+" SET result=?",(canonical({**result,"exit_code":255}),))
    with pytest.raises(ValueError,match="result does not match its execution witness"):
        store.publish(published)
    with pytest.raises(ValueError,match="result does not match its execution witness"):
        ContextStore(tmp_path/"corrupt",store.identity).restore_from(tmp_path/"original")
    assert target_witness.read(published/"execution-witnesses",key,input_path=published/"inputs"/child,manifest=manifest)==witness


def test_debugger_evidence_copy_is_atomic_when_interrupted(tmp_path, monkeypatch):
    import threading
    from fbv3.budget import BudgetExpired
    from fbv3.directed import context
    from fbv3.fuzz import reach_witness
    source, destination = tmp_path / "source", tmp_path / "destination"
    data = b"input"
    seed = tmp_path / digest(data)
    seed.write_bytes(data)
    manifest = {"source":"source", "sanitizer_sha256":"binary", "sanitizer_runtime_sha256":"runtime"}
    _, log_sha = reach_witness.retain_text(source, "logs", "complete debugger log\n")
    value = {"format":reach_witness.FORMAT, "input_sha256":seed.name, "source":{"source_content_sha256":"source"},
             "binary_sha256":"binary", "runtime_sha256":"runtime", "gdb_log_sha256":log_sha}
    _, key = reach_witness.retain_text(source,"records",json.dumps(value)+"\n")
    original = context.copy_regular
    stopped = threading.Event()
    def interrupted(src,dst,**kw):
        original(src,dst,**kw)
        if src.suffix == ".json":
            stopped.set()
            raise BudgetExpired("stop after copying the first file")
    with monkeypatch.context() as scoped:
        scoped.setattr(context,"copy_regular",interrupted)
        with pytest.raises(BudgetExpired):
            reach_witness.copy(source,destination,key,input_path=seed,manifest=manifest,stopped=stopped)
    assert not list(destination.rglob("*.json")) and not list(destination.rglob(".copy-*"))
    assert reach_witness.copy(source,destination,key,input_path=seed,manifest=manifest) == value


def test_context_and_attempt_citations_accept_checked_harness_contracts(tmp_path):
    from fbv3.tools import context_guidance as api
    manifest = {"binary":"context-citations"}
    store = ContextStore(tmp_path, digest(canonical(manifest).encode()))
    store.initialize(manifest)
    (tmp_path/'src').mkdir()
    (tmp_path/'src/a.c').write_text('/* actual source */\n'*8)
    (tmp_path/'harness').mkdir()
    (tmp_path/'harness/fuzzer.c').write_text('/* input contract */\n'*3)
    sha = store.add_seed(b'input', measurement())
    session = SimpleNamespace(CTX={'context_identity':store.identity}, _ws_root=lambda:tmp_path)
    citations = ['a.c:2', '/ws/harness/fuzzer.c:1-3']
    context = dict(target='a.c:2', condition='a source condition', description='input contract',
                   seed_sha256=sha, call_path=['a.c:1'], citations=citations, kind='key_condition')
    key = api.submit_context(session, **context)['context_id']
    assert store.context(key)['citations'] == citations
    attempt = dict(target='a.c:4', seed_sha256=sha, observation='blocked by the input contract',
                   call_path=['a.c:1','a.c:4'], citations=citations, context_id=key)
    saved = store.exploration_attempt(api.report_attempt(session, **attempt)['attempt_id'])
    assert saved['citations'] == citations and not saved['target_line_reached']
    for operation, arguments in ((api.submit_context, context), (api.report_attempt, attempt)):
        with pytest.raises(ValueError, match='target source location'):
            operation(session, **{**arguments, 'citations':citations[1:]})
        for invalid in ('/ws/harness/fuzzer.c:4', '/ws/harness/../src/a.c:2'):
            with pytest.raises(ValueError, match='citation'):
                operation(session, **{**arguments, 'citations':[citations[0],invalid]})
        with pytest.raises(ValueError, match='Resolve function names with query_call_graph'):
            operation(session, **{**arguments, 'target':'parse'})
    assert store.summary()['contexts'] == store.summary()['exploration_attempts'] == 1


def test_guidance_status_reopens_prior_contexts_and_complete_mutator_evidence(tmp_path, monkeypatch):
    from fbv3.tools import context_guidance as api
    monkeypatch.setattr(api,"preflight_mutator",lambda *args:{"unchanged":True})
    manifest = {'binary':'reopen-context'}
    store = ContextStore(tmp_path,digest(canonical(manifest).encode()))
    store.initialize(manifest)
    (tmp_path/'src').mkdir()
    (tmp_path/'src/a.c').write_text('/* source */\n'*8)
    sha = store.add_seed(b'input',measurement())
    session = SimpleNamespace(CTX={'context_identity':store.identity,'session_id':'first'},
                              _ws_root=lambda:tmp_path,_to_container=str)
    args = dict(target='a.c:4',condition='a difficult condition',description='source analysis',
                seed_sha256=sha,call_path=['a.c:1'],citations=['a.c:4'],kind='key_condition')
    context = api.submit_context(session,**args)['context_id']
    child = api.submit_context(session,**{**args,'target':'a.c:2','condition':'its prerequisite',
                                         'parent_context_id':context})['context_id']
    code = '# retained source\n'*400 + 'def mutate(seed): return seed\n'
    trace = [{'function':'parse','variable':'input','source':'argument','citation':'a.c:1',
              'unused':'not part of the trace contract'} for _ in range(9)]
    mutator = api.submit_mutator(session,context,code,trace)['mutator_id']
    session.CTX['session_id'] = 'next'
    status = api.guidance_status(session)
    assert {row['id'] for row in status['recent_contexts']} == {context,child}
    saved = api.guidance_status(session,context_id=context)
    assert saved['context']['origin']['session_id'] == 'first'
    assert saved['seed']['sha256'] == sha and Path(saved['seed']['input_path']).read_bytes() == b'input'
    assert saved['prerequisites'][0]['id'] == child and saved['prerequisites_complete']
    assert saved['mutators'][0]['id'] == mutator and saved['mutators_complete']
    detail = api.guidance_status(session,mutator_id=mutator)['mutator']
    assert not detail['code_complete'] and len(detail['code']) == 6000
    assert detail['code_sha256'] == digest(code.encode())
    assert not detail['dataflow_trace_complete'] and len(detail['dataflow_trace']) == 8
    assert Path(detail['code_path']).read_text() == code
    definition = json.loads(Path(detail['definition_path']).read_text())
    assert definition['id'] == mutator and definition['context_id'] == context
    assert definition['body']['code'] == code and len(definition['body']['dataflow_trace']) == 9
    assert all('unused' not in step for step in definition['body']['dataflow_trace'])
    with pytest.raises(ValueError,match='select one'):
        api.guidance_status(session,context_id=context,mutator_id=mutator)
    with store.connect() as db:
        db.execute('UPDATE contexts SET body=? WHERE id=?',(canonical({'condition':'changed'}),context))
    with pytest.raises(ValueError,match='definition was modified'):
        api.guidance_status(session,context_id=context)


def test_mutator_status_limits_definitions_before_loading_them(tmp_path, monkeypatch):
    from fbv3.directed import context as module
    from fbv3.tools import context_guidance as api
    manifest = {"binary":"bounded-mutator-status"}
    store = ContextStore(tmp_path, digest(canonical(manifest).encode()))
    store.initialize(manifest)
    first = store.add_context({"condition":"first"})
    second = store.add_context({"condition":"second"})
    keys = [store.add_mutator(first, {"code":f"def mutate(seed): return seed + bytes([{n}])"})
            for n in range(24)]
    other = store.add_mutator(second, {"code":"def mutate(seed): return seed"})
    checked = []
    original = module.checked_definition
    def observe(text, key, kind, *args):
        if kind == "context mutator":checked.append(key)
        return original(text, key, kind, *args)
    monkeypatch.setattr(module, "checked_definition", observe)
    session = SimpleNamespace(CTX={"context_identity":store.identity}, _ws_root=lambda:tmp_path)
    status = api.guidance_status(session)
    assert [row["id"] for row in status["mutators"]] == keys[:20]
    assert not status["mutators_complete"] and checked == keys[:21]
    checked.clear()
    assert [row["id"] for row in store.mutators(context_id=second, limit=2)] == [other]
    assert checked == [other]


def test_feature_novelty_uses_all_saved_measurements_and_migrates_old_state(tmp_path):
    manifest = {"binary": "history"}
    store = ContextStore(tmp_path, digest(canonical(manifest).encode()))
    store.initialize(manifest)
    first, count = store.add_seed_with_delta(b"first", measurement(0))
    assert count == len(measurement(0)["evidence"]["features"])
    _, count = store.add_seed_with_delta(b"second", measurement(1))
    assert count == 1
    assert store.add_seed_with_delta(b"first", measurement(1)) == (first, 0)
    # A pre-feature-index state still contains independently measured seed
    # exports. Upgrade that existing ledger instead of forgetting old coverage.
    with store.connect() as db:
        db.execute("DROP TABLE features")
        db.execute("DELETE FROM metadata WHERE key='feature_index_v1'")
    store.initialize(manifest)
    assert store.summary()["features"] == len(set(measurement(0)["evidence"]["features"]) |
                                                set(measurement(1)["evidence"]["features"]))
    assert store.add_seed_with_delta(b"third", measurement(0))[1] == 0


def test_publish_upgrades_the_original_ledger_without_changing_its_source(tmp_path):
    import sqlite3
    from fbv3.directed.context import file_digest
    manifest = {"binary":"original-ledger"}
    store = ContextStore(tmp_path, digest(canonical(manifest).encode()))
    store.initialize(manifest)
    seed = store.add_seed(b"first", measurement())
    context = store.add_context({"condition":"source condition", "seed_sha256":seed})
    mutator = store.add_mutator(context, {"code":"def mutate(seed): return seed"})
    store.record_attempt(mutator, seed, {"unchanged":True})
    with store.connect() as db:
        for table in ("attempt_errors", "features", "metadata"):
            db.execute("DROP TABLE " + table)
    original = file_digest(store.path)
    assert [row["id"] for row in store.mutators()] == [mutator]
    assert [row["id"] for row in store.mutator_candidates()] == [mutator]
    assert file_digest(store.path) == original
    output = tmp_path / "published"
    result = store.publish(output)
    assert file_digest(store.path) == original
    assert result["attempts"] == 1 and result["infrastructure_errors"] == 0
    assert result["included_inputs"] == result["included_exports"] == 1
    assert result["features"] == len(measurement()["evidence"]["features"])
    with sqlite3.connect(output / "evidence.sqlite3") as db:
        assert db.execute("SELECT COUNT(*) FROM attempt_errors").fetchone()[0] == 0
        assert db.execute("SELECT COUNT(*) FROM features").fetchone()[0] == result["features"]
    assert (output / "inputs" / seed).read_bytes() == b"first"


def test_restored_coverage_is_recomputed_from_the_original_llvm_export(tmp_path,monkeypatch):
    from fbv3.directed import context as module
    manifest = {"binary":"verified-history"}
    store = ContextStore(tmp_path, digest(canonical(manifest).encode()))
    store.initialize(manifest)
    first = store.add_seed(b"first", measurement(0))
    second=store.add_seed(b"second", measurement(1))
    with store.connect() as db:
        db.execute("INSERT INTO features VALUES (?)", ('["invented"]',))
    restored = ContextStore(tmp_path / "valid", store.identity)
    checked=[]
    original=module.verify_coverage_export
    def verify(path,evidence,sha,**kwargs):
        checked.append(sha)
        return original(path,evidence,sha,**kwargs)
    monkeypatch.setattr(module,'verify_coverage_export',verify)
    assert restored.restore_from(tmp_path)
    restored.initialize(manifest)
    expected = set(measurement(0)["evidence"]["features"]) | set(measurement(1)["evidence"]["features"])
    assert restored.summary()["features"] == len(expected)
    assert restored.summary()['feature_summary_version']==2
    assert sorted(checked)==sorted([first,second])
    assert restored.add_seed_with_delta(b'third',measurement(0))[1]==0
    assert sorted(checked)==sorted([first,second])
    assert len(list((restored.root / "exports").iterdir())) == 3
    published = tmp_path / "published-report"
    store.publish(published, [first])
    previous_summary = (published / "summary.json").read_bytes()
    changed = {**store.seed(first)["evidence"], "lines":{"a.c":[[1,9000]]}}
    with store.connect() as db:
        db.execute("UPDATE seeds SET evidence=? WHERE hash=?", (canonical(changed), first))
    with pytest.raises(ValueError, match="does not match its LLVM export"):
        ContextStore(tmp_path / "rejected-summary", store.identity).restore_from(tmp_path)
    with pytest.raises(ValueError, match="does not match its LLVM export"):
        store.publish(tmp_path / "rejected-report", [first])
    assert not (tmp_path / "rejected-report").exists()
    with pytest.raises(ValueError, match="does not match its LLVM export"):
        store.publish(published, [first])
    assert (published / "summary.json").read_bytes() == previous_summary


@pytest.mark.parametrize("operation", ["restore", "publish"])
@pytest.mark.parametrize("damaged", ["inputs", "exports"])
def test_saved_context_validates_the_copied_bytes(tmp_path, monkeypatch, operation, damaged):
    from fbv3.directed import context as module
    manifest = {"binary":"copied-evidence"}
    store = ContextStore(tmp_path, digest(canonical(manifest).encode()))
    store.initialize(manifest)
    sha = store.add_seed(b"first", measurement())
    original = module.copy_regular
    def changing_copy(source, destination, **kwargs):
        original(source, destination, **kwargs)
        if source.parent.name == damaged:
            destination.write_bytes(b"modified" if damaged == "inputs" else gzip.compress(b"{}"))
    monkeypatch.setattr(module, "copy_regular", changing_copy)
    destination = tmp_path / operation
    with pytest.raises(ValueError, match="was modified"):
        if operation == "restore":
            ContextStore(destination, store.identity).restore_from(tmp_path)
        else:
            store.publish(destination, [sha])
    assert not (ContextStore(destination, store.identity).root if operation == "restore" else destination).exists()


@pytest.mark.parametrize("table", ["contexts", "mutators"])
def test_saved_context_rejects_modified_content_addressed_definitions(tmp_path, table):
    manifest = {"binary":"definition-integrity"}
    store = ContextStore(tmp_path, digest(canonical(manifest).encode()))
    store.initialize(manifest)
    sha = store.add_seed(b"first", measurement())
    context = store.add_context({"condition":"source condition", "seed_sha256":sha})
    store.add_mutator(context, {"code":"def mutate(seed): return seed"})
    with store.connect() as db:
        db.execute("UPDATE " + table + " SET body=?", (canonical({"code":"changed"}),))
    with pytest.raises(ValueError, match="was modified"):
        ContextStore(tmp_path / "restored", store.identity).restore_from(tmp_path)
    with pytest.raises(ValueError, match="was modified"):
        store.publish(tmp_path / "published")
    assert not (tmp_path / "published").exists()


@pytest.mark.parametrize('table',['contexts','mutators','exploration_attempts'])
def test_live_context_lists_reject_modified_definitions_before_ranking(tmp_path,table):
    manifest={'binary':'live-definition-integrity'}
    store=ContextStore(tmp_path,digest(canonical(manifest).encode()))
    store.initialize(manifest)
    sha=store.add_seed(b'input',measurement())
    context=store.add_context({'location':{'file':'a.c','line':2},'seed_sha256':sha,'kind':'sink'})
    mutator=store.add_mutator(context,{'code':'def mutate(seed): return seed'})
    attempt=store.add_exploration_attempt({'target':{'file':'a.c','line':4},'seed_sha256':sha,
        'call_path':[{'file':'a.c','line':1}],'observation':'The target is still uncovered.'})
    with store.connect() as db:
        db.execute('UPDATE '+table+' SET body=?',(canonical({'changed':True}),))
    readers={'contexts':[store.contexts,lambda:store.context(context)],
        'mutators':[store.mutators,lambda:store.mutator(mutator)],
        'exploration_attempts':[store.exploration_frontier,store.recent_exploration_attempts,
                                lambda:store.exploration_attempt(attempt)]}
    for read in readers[table]:
        with pytest.raises(ValueError,match='was modified'):
            read()


def test_exhausted_mutators_do_not_consume_the_runtime_batch(tmp_path, monkeypatch):
    import random
    from fbv3.directed.guidance import RuntimeGuidance
    manifest = {"binary": "rotation"}
    store = ContextStore(tmp_path, digest(canonical(manifest).encode()))
    store.initialize(manifest)
    hashes = [store.add_seed(data, measurement()) for data in (b"old-one", b"old-two", b"current")]
    context = store.add_context({"kind":"path", "location":{"file":"a.c","line":2}})
    exhausted = store.add_mutator(context, {"code":"first"})
    eligible = store.add_mutator(context, {"code":"second"})
    store.record_attempt(exhausted, hashes[2], {"unchanged":True})
    for sha in hashes[:2]:
        store.record_attempt(eligible, sha, {"unchanged":True})
    selected = store.seed(hashes[2])
    monkeypatch.setattr(store, "seeds", lambda **kwargs: [selected])
    monkeypatch.setattr(store, "mutators", lambda **kwargs: pytest.fail("dispatch loaded every script"))
    worker = RuntimeGuidance.__new__(RuntimeGuidance)
    worker.store, worker._random = store, random.Random(0)
    worker.run = SimpleNamespace(cfg=SimpleNamespace(context_mutator_batch=1))
    worker._left = lambda: 100
    worker._sample = worker._publish_schedule = lambda: None
    executed = []
    worker._execute = lambda mutator, context, parent: executed.append(mutator["id"]) or {"unchanged":True}
    worker.tick()
    assert executed == [eligible]
    assert store.attempted(eligible, hashes[2])


def test_mutator_candidate_reloads_checked_definition_before_execution(tmp_path):
    from fbv3.directed.guidance import RuntimeGuidance
    manifest = {"binary":"candidate-integrity"}
    store = ContextStore(tmp_path, digest(canonical(manifest).encode()))
    store.initialize(manifest)
    parent = store.add_seed(b"input", measurement())
    context = store.add_context({"location":{"file":"a.c","line":2}})
    key = store.add_mutator(context, {"code":"def mutate(seed): return seed"})
    candidate = store.mutator_candidates()[0]
    assert candidate["id"] == key and "body" not in candidate
    with store.connect() as db:
        db.execute("UPDATE mutators SET body=? WHERE id=?", (canonical({"code":"changed"}), key))
    worker = RuntimeGuidance.__new__(RuntimeGuidance)
    worker.store = store
    worker.ws = SimpleNamespace(exec=lambda *args,**kwargs:pytest.fail("changed definition executed"))
    with pytest.raises(ValueError, match="was modified"):
        worker._execute(candidate, store.context(context), store.seed(parent))


def test_mutation_starts_from_its_measured_witness_even_outside_recent_seeds(tmp_path):
    import random
    from fbv3.directed.guidance import RuntimeGuidance
    manifest = {"binary":"older-context-witness"}
    store = ContextStore(tmp_path, digest(canonical(manifest).encode()))
    store.initialize(manifest)
    witness = store.add_seed(b"original structured input", measurement())
    recent = store.add_seed(b"new unrelated input", measurement(1))
    context = store.add_context({"kind":"path", "location":{"file":"a.c","line":2}, "seed_sha256":witness})
    mutator = store.add_mutator(context, {"code":"def mutate(seed): return seed"})
    worker = RuntimeGuidance.__new__(RuntimeGuidance)
    worker.store, worker._random = store, random.Random(0)
    row = store.mutators()[0]
    available = [store.seed(recent)]
    assert worker._select(row, store.context(context), available)["hash"] == witness
    store.record_attempt(mutator, witness, {"unchanged":True})
    assert worker._select(row, store.context(context), available)["hash"] == recent


def test_infrastructure_retries_do_not_starve_untried_mutators(tmp_path):
    import random
    from fbv3.directed.guidance import RuntimeGuidance
    manifest = {"binary":"retry-fairness"}
    store = ContextStore(tmp_path, digest(canonical(manifest).encode()))
    store.initialize(manifest)
    witness = store.add_seed(b"witness", measurement())
    store.add_seed(b"another eligible input", measurement(1))
    context = store.add_context({"kind":"path", "location":{"file":"a.c","line":2},
                                 "seed_sha256":witness})
    retrying = store.add_mutator(context, {"code":"first"})
    fresh = store.add_mutator(context, {"code":"second"})
    store.record_attempt(retrying, witness, {"error":"coverage replay timed out",
        "error_kind":"infrastructure", "phase":"coverage_measurement"})
    worker = RuntimeGuidance.__new__(RuntimeGuidance)
    worker.store, worker._random = store, random.Random(0)
    worker.run = SimpleNamespace(cfg=SimpleNamespace(context_mutator_batch=1))
    worker._left = lambda: 100
    worker._sample = worker._publish_schedule = lambda: None
    executed = []
    worker._execute = lambda mutator, context, parent: executed.append(mutator["id"]) or {"unchanged":True}
    worker.tick()
    assert executed == [fresh]
    assert store.attempted(fresh, witness)
    row = store.mutator(retrying)
    assert row["status"] == "pending" and row["trials"] == row["failures"] == 0
    assert store.summary()["infrastructure_errors"] == 1


@pytest.mark.parametrize("column,value", [("trials",2),("gains",0),("failures",1),("status","paused")])
def test_context_publication_rejects_mutator_counters_that_disagree_with_evidence(tmp_path,column,value):
    manifest = {"binary":"checked-statistics"}
    store = ContextStore(tmp_path / "original", digest(canonical(manifest).encode()))
    store.initialize(manifest)
    seed = store.add_seed(b"retained input", measurement())
    context = store.add_context({"kind":"path","location":{"file":"a.c","line":2}})
    mutator = store.add_mutator(context,{"code":"def mutate(seed): return seed"})
    store.record_attempt(mutator,seed,{"new_features":1})
    store.record_attempt(mutator,seed,{"error":"later duplicate", "error_kind":"infrastructure"})
    assert store.publish(tmp_path / "good")["gains"] == 1
    with store.connect() as db:
        db.execute("UPDATE mutators SET " + column + "=? WHERE id=?",(value,mutator))
    with pytest.raises(ValueError,match="statistics do not match"):
        store.publish(tmp_path / "bad")
    assert not (tmp_path / "bad").exists()
    restored = ContextStore(tmp_path / "restored",store.identity)
    with pytest.raises(ValueError,match="statistics do not match"):
        restored.restore_from(tmp_path / "original")
    assert not restored.root.exists()


def test_repair_candidates_retain_code_failures_and_exclude_retryable_infrastructure(tmp_path):
    manifest = {"binary":"repair-queue"}
    store = ContextStore(tmp_path,digest(canonical(manifest).encode()))
    store.initialize(manifest)
    seeds = [store.add_seed(str(i).encode(),measurement()) for i in range(3)]
    context = store.add_context({"location":{"file":"a.c","line":2},"seed_sha256":seeds[0]})
    broken = store.add_mutator(context,{"code":"def mutate(seed): return seed[0]+b'x'"})
    retrying = store.add_mutator(context,{"code":"def mutate(seed): return seed+b'x'"})
    for seed in seeds:
        store.record_attempt(broken,seed,{"error":"TypeError: bad input", "error_kind":"mutator"})
        store.record_attempt(retrying,seed,{"error":"coverage timeout", "error_kind":"infrastructure"})
    candidates = store.repair_candidates()
    assert len(candidates) == 1 and candidates[0]["mutator_id"] == broken
    assert candidates[0]["context_id"] == context and candidates[0]["failures"] == 3
    assert {r["parent_sha256"] for r in candidates[0]["recent_errors"]} == set(seeds)
    assert store.repair_candidates(excluded={broken}) == []
    with store.connect() as db:
        db.execute("UPDATE mutators SET body='{}' WHERE id=?",(broken,))
    with pytest.raises(ValueError,match="mutator"):
        store.repair_candidates()


@pytest.mark.parametrize("damage", ["none", "missing", "wrong_mutator", "changed_log", "changed_result"])
def test_complete_runtime_repair_requires_its_checked_execution_witness(tmp_path, damage):
    from fbv3.fuzz.target_witness import retain_mutation
    manifest = {"binary":"repair-witness", "source":"a"*64,
        "sanitizer_sha256":"1"*64, "sanitizer_runtime_sha256":"2"*64}
    store = ContextStore(tmp_path,digest(canonical(manifest).encode()))
    store.initialize(manifest)
    seeds = [store.add_seed(str(i).encode(),measurement()) for i in range(3)]
    context = store.add_context({"location":{"file":"a.c","line":2},"seed_sha256":seeds[0]})
    broken = store.add_mutator(context,{"code":"def mutate(seed): return seed[0]+b'x'"})
    for seed in seeds:store.record_attempt(broken,seed,{"error":"TypeError", "error_kind":"mutator"})
    replacement = store.add_mutator(context,{"code":"def mutate(seed): return seed+b'x'", "replaces_mutator_id":broken})
    child = store.stage_input(b"changed input")
    runtime = {"binary_sha256":"1"*64, "runtime_sha256":"2"*64}
    witness = retain_mutation(store.root/'execution-witnesses',input_path=store.input_path(child),
        manifest=manifest,runtime=runtime,output="clean target exit",exit_code=0,crash_class="",crashed=False,
        mutator_id=broken if damage=="wrong_mutator" else replacement)
    result = {"child_sha256":child, "sanitizer_runtime":runtime, "exit_code":0, "crash_class":""}
    if damage != "missing":result["execution_witness"] = witness
    if damage == "changed_result":result.update(exit_code=1,crashed=True)
    if damage == "changed_log":
        record=store.execution_witness(witness,child)
        (store.root/'execution-witnesses/logs'/(record['output_log_sha256']+'.log')).write_text('modified')
    store.record_attempt(replacement,seeds[0],result)
    if damage == "none":assert store.repair_candidates() == []
    elif damage == "missing":assert [row['mutator_id'] for row in store.repair_candidates()] == [broken]
    else:
        with pytest.raises(ValueError,match="witness|log was modified"):
            store.repair_candidates()


def test_replacement_requires_execution_and_survives_restore(tmp_path):
    manifest = {"binary":"repair-provenance", "sanitizer_sha256":"1"*64}
    store = ContextStore(tmp_path / "original",digest(canonical(manifest).encode()))
    store.initialize(manifest)
    seeds = [store.add_seed(str(i).encode(),measurement()) for i in range(5)]
    context = store.add_context({"location":{"file":"a.c","line":2},"seed_sha256":seeds[0]})
    original_code = "def mutate(seed): return seed[0]+b'x'"
    broken = store.add_mutator(context,{"code":original_code})
    for seed in seeds[:3]:
        store.record_attempt(broken,seed,{"error":"TypeError", "error_kind":"mutator"})
    other_context = store.add_context({"location":{"file":"a.c","line":3}})
    with pytest.raises(ValueError,match="same context"):
        store.add_mutator(other_context,{"code":"def mutate(seed): return seed", "replaces_mutator_id":broken})
    with pytest.raises(ValueError,match="change"):
        store.add_mutator(context,{"code":original_code, "replaces_mutator_id":broken})
    replacement = store.add_mutator(context,{"code":"def mutate(seed): return seed+b'x'", "replaces_mutator_id":broken})
    assert [r["mutator_id"] for r in store.repair_candidates()] == [broken]
    store.record_attempt(replacement,seeds[0],{"error":"timeout", "error_kind":"infrastructure"})
    assert [r["mutator_id"] for r in store.repair_candidates()] == [broken]
    store.record_attempt(replacement,seeds[0],{"unchanged":True,"child_sha256":seeds[0]})
    assert [r["mutator_id"] for r in store.repair_candidates()] == [broken]
    child = store.stage_input(b"executed replacement output")
    store.record_attempt(replacement,seeds[1],{"new_features":0,"child_sha256":child,"exit_code":0,
                                             "sanitizer_runtime":{"binary_sha256":"1"*64}})
    assert store.repair_candidates() == []
    for seed in seeds[2:]:
        store.record_attempt(replacement,seed,{"error":"later TypeError", "error_kind":"mutator"})
    assert [r["mutator_id"] for r in store.repair_candidates()] == [replacement]
    published = tmp_path / "report"
    store.publish(published)
    restored = ContextStore(tmp_path / "restored",store.identity)
    restored.restore_from(tmp_path / "original")
    assert [r["mutator_id"] for r in restored.repair_candidates()] == [replacement]
    assert restored.mutator(replacement)["body"]["replaces_mutator_id"] == broken


def test_publication_rejects_forged_replacement_provenance(tmp_path):
    manifest = {"binary":"forged-replacement"}
    store = ContextStore(tmp_path,digest(canonical(manifest).encode()))
    store.initialize(manifest)
    context = store.add_context({"location":{"file":"a.c","line":2}})
    body = canonical({"code":"def mutate(seed): return seed", "replaces_mutator_id":"0"*64})
    key = digest((context + "\0" + body).encode())
    with store.connect() as db:
        db.execute("INSERT INTO mutators(id,context_id,body,status,created) VALUES (?,?,?,?,?)",
                   (key,context,body,"pending",0))
    with pytest.raises(ValueError,match="replacement has invalid provenance"):
        store.publish(tmp_path / "report")
    assert not (tmp_path / "report").exists()


def test_context_store_binds_evidence_and_deduplicates_attempts(tmp_path):
    manifest = {"binary": "one", "source": "revision"}
    store = ContextStore(tmp_path, digest(canonical(manifest).encode()))
    store.initialize(manifest)
    seed = store.add_seed(b"input", measurement())
    store.add_seed(b"input", measurement(1))
    assert store.seed(seed)["evidence"] == measurement()["evidence"]
    assert gzip.decompress((store.root / "exports" / (seed + ".json.gz")).read_bytes()) == measurement()["export"]
    assert not store.seeds({"file": "a.c", "line": 4})
    context = store.add_context({"condition": "branch is false"})
    mutator = store.add_mutator(context, {"code": "def mutate(seed): return seed"})
    child = store.stage_input(b"next")
    result = {"new_features": 1, "child_sha256": child}
    store.record_attempt(mutator, seed, result)
    store.record_attempt(mutator, seed, result)
    assert store.summary()["attempts"] == 1
    assert store.attempted_parents(mutator) == {seed}
    assert store.mutators()[0]["status"] == "active"
    assert ContextStore(tmp_path, store.identity).seed(seed)
    with pytest.raises(ValueError, match="manifest"):
        store.initialize({"binary": "changed"})
    with pytest.raises(ValueError, match="SHA-256"):
        store.input_path("../../escape")
    with pytest.raises(ValueError, match="digest mismatch"):
        store.add_seed(b"bad", {"export": b"wrong", "evidence": measurement()["evidence"]})
    resumed = ContextStore(tmp_path / "continued", store.identity)
    assert resumed.restore_from(tmp_path)
    resumed.initialize(manifest)
    assert resumed.summary()["attempts"] == 1
    assert resumed.seed(seed)["evidence"] == store.seed(seed)["evidence"]
    assert resumed.input_path(child).read_bytes() == b"next"
    published = resumed.publish(tmp_path / "results/context")
    assert published["included_inputs"] == 2 and published["included_exports"] == 1
    assert (tmp_path / "results/context/inputs" / child).read_bytes() == b"next"
    extra = resumed.stage_input(b"witnessed engine selection")
    assert resumed.publish(tmp_path / "results/context", [extra])["included_inputs"] == 3
    assert (tmp_path / "results/context/inputs" / extra).read_bytes() == b"witnessed engine selection"
    assert not list((tmp_path / "results").glob(".context-previous-*"))
    (store.root / "exports" / (seed + ".json.gz")).write_bytes(gzip.compress(b"changed"))
    with pytest.raises(ValueError, match="coverage was modified"):
        ContextStore(tmp_path / "rejected", store.identity).restore_from(tmp_path)


@pytest.mark.parametrize("changed", ["", "unrecorded", "library", "recorded_parent", "source"])
def test_legacy_context_migration_requires_the_complete_retained_runtime(tmp_path, changed):
    from fbv3.fuzz.runtime_identity import record
    old, new = tmp_path / "old", tmp_path / "new"
    for kind in ("address", "coverage"):
        runtime = old / "out" / kind
        runtime.mkdir(parents=True)
        (runtime / "fuzz").write_bytes(kind.encode())
        (runtime / "libparser.so").write_bytes(b"original shared code")
    before = record(old, "fuzz")
    if changed == "unrecorded":
        (old / "state/runtime.json").unlink()
    legacy = {"format":"fbv3-context-v1", "binary":"fuzz", "source":"same source",
        "source_commit":"same commit", "sanitizer":"address", "harness_sha256":"same harness",
        "sanitizer_sha256":before["builds"]["address"]["binary_sha256"],
        "coverage_sha256":before["builds"]["coverage"]["binary_sha256"]}
    previous = ContextStore(old, digest(canonical(legacy).encode()))
    previous.initialize(legacy)
    seed = previous.add_seed(b"measured input", measurement())
    database_before = previous.path.read_bytes()
    if changed == "recorded_parent":
        (old / "out/address/libparser.so").write_bytes(b"changed retained shared code")
    shutil.copytree(old / "out", new / "out")
    if changed == "library":
        (new / "out/coverage/libparser.so").write_bytes(b"changed shared code")
    current = record(new, "fuzz")
    manifest = {**legacy, "format":"fbv3-context-v2",
        "sanitizer_runtime_sha256":current["builds"]["address"]["runtime_sha256"],
        "coverage_runtime_sha256":current["builds"]["coverage"]["runtime_sha256"]}
    if changed == "source":
        manifest["source"] = "different source"
    restored = ContextStore(new, digest(canonical(manifest).encode()))
    if changed == "source":
        with pytest.raises(ValueError, match="unsupported context identity migration"):
            restored.restore_from(old, previous_identity=previous.identity, manifest=manifest)
    else:
        assert restored.restore_from(old, previous_identity=previous.identity, manifest=manifest) == (changed in ("", "unrecorded"))
    assert previous.path.read_bytes() == database_before
    if changed in ("", "unrecorded"):
        restored.initialize(manifest)
        assert restored.seed(seed)["evidence"] == previous.seed(seed)["evidence"]
        provenance = json.loads((restored.root / "restored_from.json").read_text())
        assert provenance["identity"] == previous.identity and provenance["restored_identity"] == restored.identity
        assert json.loads((restored.root / "manifest.json").read_text()) == manifest
        restored.publish(tmp_path / "published", [seed])
        assert json.loads((tmp_path / "published/restored_from.json").read_text()) == provenance
    else:
        assert not restored.root.exists()


def test_interrupted_context_restore_keeps_the_original_and_publishes_nothing(tmp_path, monkeypatch):
    import threading
    from fbv3.budget import BudgetExpired
    from fbv3.directed import context as module
    manifest = {"binary":"bounded restore"}
    original = ContextStore(tmp_path / "old", digest(canonical(manifest).encode()))
    original.initialize(manifest)
    original.add_seed(b"first", measurement(0))
    original.add_seed(b"second", measurement(1))
    unchanged = original.path.read_bytes()
    stopped = threading.Event()
    verify = module.verify_coverage_export
    def interrupt(*args, **kwargs):
        result = verify(*args, **kwargs)
        stopped.set()
        return result
    restored = ContextStore(tmp_path / "new", original.identity)
    with monkeypatch.context() as scoped:
        scoped.setattr(module, "verify_coverage_export", interrupt)
        with pytest.raises(BudgetExpired):
            restored.restore_from(tmp_path / "old", stopped=stopped)
    assert not restored.root.exists() and not list(restored.root.parent.glob(".restore-*"))
    assert original.path.read_bytes() == unchanged
    assert restored.restore_from(tmp_path / "old")
    assert restored.summary()["seeds"] == 2


def test_empty_context_worker_samples_without_loading_full_seed_evidence(tmp_path, monkeypatch):
    from fbv3.directed.guidance import RuntimeGuidance
    manifest = {"binary": "no-context-yet"}
    store = ContextStore(tmp_path, digest(canonical(manifest).encode()))
    store.initialize(manifest)
    (store.root / "seeds.tsv").write_text("stale schedule\n")
    (store.root / "energy.tsv").write_text("stale energy\n")
    def expensive(**kwargs):
        raise AssertionError("full seed evidence was loaded without a consumer")
    monkeypatch.setattr(store, "seeds", expensive)
    sampled = []
    worker = RuntimeGuidance.__new__(RuntimeGuidance)
    worker.store, worker.afl_available = store, True
    worker._left = lambda: 100
    worker._sample = lambda: sampled.append(True)
    worker.tick()
    assert sampled == [True]
    assert (store.root / "seeds.tsv").read_text() == ""
    assert (store.root / "energy.tsv").read_text() == ""


def test_native_schedule_retains_old_witnesses_without_duplicate_location_bias(tmp_path, monkeypatch):
    from fbv3.directed.guidance import RuntimeGuidance, weighted_locations
    from fbv3.build.afl_context import selection_hash
    manifest = {"binary":"old-scheduling-witness"}
    store = ContextStore(tmp_path, digest(canonical(manifest).encode()))
    store.initialize(manifest)
    old = store.add_seed(b'witness', measurement())
    recent = store.add_seed(b'recent', measurement())
    context = {'location':{'file':'a.c','line':2}, 'kind':'sink', 'seed_sha256':old,
               'call_path':[{'file':'a.c','line':1}, {'file':'/src/a.c','line':2},
                            {'file':'a.c','line':1}]}
    store.add_context(context)
    store.add_context({**context, 'kind':'key_condition', 'description':'same location, another session'})
    assert weighted_locations(store.contexts()) == [({'file':'a.c','line':1},1),
                                                   ({'file':'a.c','line':2},8)]
    # Keep the actual evidence rows, but reproduce the bounded query's omission.
    monkeypatch.setattr(store, 'seeds', lambda **kwargs: [store.seed(recent)])
    worker = RuntimeGuidance.__new__(RuntimeGuidance)
    worker.store, worker.afl_available = store, True
    worker._publish_schedule()
    expected = sorted(((10,old),(10,recent)), reverse=True)
    assert (store.root/'seeds.tsv').read_text() == ''.join(f'{weight} {sha}\n' for weight,sha in expected)
    assert (store.root/'energy.tsv').read_text() == ''.join(
        f'{weight} {selection_hash(store.input_path(sha).read_bytes()):x} {store.seed(sha)["size"]}\n'
        for weight,sha in expected)
    saved = {name:(store.root/name).read_bytes() for name in ('seeds.tsv','energy.tsv')}
    store.input_path(old).write_bytes(b'changed witness')
    with pytest.raises(ValueError,match='scheduling input no longer matches'):
        worker._publish_schedule()
    assert {name:(store.root/name).read_bytes() for name in saved} == saved


def test_infrastructure_retries_preserve_children_without_pausing_good_mutators(tmp_path):
    from fbv3.tools import context_guidance as api
    manifest = {"binary": "retries"}
    store = ContextStore(tmp_path, digest(canonical(manifest).encode()))
    store.initialize(manifest)
    parent = store.add_seed(b"parent", measurement())
    child = store.stage_input(b"independently-executed-child")
    context = store.add_context({"condition": "condition"})
    mutator = store.add_mutator(context, {"code": "def mutate(seed): return seed"})
    failure = {"error": "coverage lock timed out", "error_kind": "infrastructure",
               "phase": "coverage_measurement", "child_sha256": child, "exit_code": 0}
    store.record_attempt(mutator, parent, failure)
    assert parent in store.attempted_parents(mutator)
    with store.connect() as db:
        db.execute("UPDATE attempt_errors SET created=0")
    assert parent not in store.attempted_parents(mutator)
    for _ in range(2):
        store.record_attempt(mutator, parent, failure)
    with store.connect() as db:
        db.execute("UPDATE attempt_errors SET created=0")
    assert parent in store.attempted_parents(mutator)
    status = api.guidance_status(SimpleNamespace(CTX={"context_identity": store.identity}, _ws_root=lambda: tmp_path))
    assert status["infrastructure_errors"] == 3 and status["retry_exhausted"] == 1
    assert status["mutators"][0]["trials"] == status["mutators"][0]["failures"] == 0
    assert status["recent_attempts"][0]["result"] == failure
    resumed = ContextStore(tmp_path / "resume", store.identity)
    assert resumed.restore_from(tmp_path)
    resumed.initialize(manifest)
    assert resumed.input_path(child).read_bytes() == b"independently-executed-child"
    assert resumed.publish(tmp_path / "published")["included_inputs"] == 2
    assert (tmp_path / "published/inputs" / child).is_file()
    for number in range(3):
        seed = store.add_seed(str(number).encode(), measurement())
        store.record_attempt(mutator, seed, {"error": "ValueError: broken code", "error_kind": "mutator"})
    assert store.mutators(include_paused=True)[0]["status"] == "paused"


def test_failed_seed_measurement_is_retried_and_changed_files_get_a_new_budget(tmp_path):
    from fbv3.directed.guidance import RuntimeGuidance
    corpus = tmp_path / "fuzz/global/corpus"
    corpus.mkdir(parents=True)
    seed = corpus / "input"
    seed.write_bytes(b"before")
    worker = RuntimeGuidance.__new__(RuntimeGuidance)
    worker.ws = SimpleNamespace(path=lambda relative: tmp_path / relative)
    worker.run = SimpleNamespace(lg=SimpleNamespace(name="sample"), cfg=SimpleNamespace(context_seed_batch=2))
    worker._seen, worker._measurement_retries, worker._measurement_errors = {}, {}, 0
    worker._left = lambda: 100
    attempts = []
    def measure(data):
        attempts.append(data)
        if len(attempts) <= 3:
            raise ValueError("coverage lock unavailable")
    worker.measure = measure
    for number in range(3):
        worker._sample()
        stamp, count, _ = worker._measurement_retries["input"]
        assert count == number + 1 and "input" not in worker._seen
        worker._measurement_retries["input"] = (stamp, count, 0)
    worker._sample()
    assert len(attempts) == 3
    seed.write_bytes(b"changed input")
    worker._sample()
    assert attempts[-1] == b"changed input" and "input" in worker._seen
    assert worker._measurement_retries == {} and worker._measurement_errors == 3


@pytest.mark.parametrize("replacement", ["symlink", "fifo", "oversized"])
def test_context_sampling_bounds_a_file_replaced_after_enumeration(tmp_path, replacement):
    from fbv3.directed.context import MAX_INPUT
    from fbv3.directed.guidance import RuntimeGuidance
    if replacement == "fifo" and not hasattr(os, "mkfifo"):
        pytest.skip("named pipes are unavailable")
    corpus = tmp_path / "fuzz/global/corpus"
    corpus.mkdir(parents=True)
    seed = corpus / "input"
    seed.write_bytes(b"original")
    outside = tmp_path / "other-input"
    outside.write_bytes(b"must not be measured")
    worker = RuntimeGuidance.__new__(RuntimeGuidance)
    worker.ws = SimpleNamespace(path=lambda relative: tmp_path / relative)
    worker.run = SimpleNamespace(lg=SimpleNamespace(name="sample"), cfg=SimpleNamespace(context_seed_batch=2))
    worker._seen, worker._measurement_retries, worker._measurement_errors = {}, {}, 0
    measured = []
    worker.measure = measured.append
    def replace_before_open():
        worker._left = lambda: 100
        seed.unlink()
        if replacement == "symlink":
            seed.symlink_to(outside)
        elif replacement == "fifo":
            os.mkfifo(seed)
        else:
            with seed.open("wb") as stream:
                stream.truncate(MAX_INPUT + 1)
        return 100
    worker._left = replace_before_open
    worker._sample()
    assert measured == [] and worker._measurement_errors == 1
    assert "input" not in worker._seen
    seed.unlink()
    seed.write_bytes(b"replacement input")
    worker._sample()
    assert measured == [b"replacement input"] and not worker._measurement_retries


def test_live_corpus_sampling_does_not_starve_older_unmeasured_inputs(tmp_path):
    from fbv3.directed.guidance import RuntimeGuidance
    corpus = tmp_path / "fuzz/global/corpus"
    corpus.mkdir(parents=True)
    def add(number):
        path = corpus / str(number)
        path.write_bytes(str(number).encode())
        os.utime(path, ns=(number * 10**9, number * 10**9))
    for number in range(1, 5):
        add(number)
    worker = RuntimeGuidance.__new__(RuntimeGuidance)
    worker.ws = SimpleNamespace(path=lambda relative: tmp_path / relative)
    worker.run = SimpleNamespace(lg=SimpleNamespace(name="sample"), cfg=SimpleNamespace(context_seed_batch=2))
    worker._seen, worker._measurement_retries, worker._measurement_errors = {}, {}, 0
    worker._left = lambda: 100
    measured = []
    worker.measure = measured.append
    worker._sample()
    assert measured == [b"4", b"1"]
    add(5)
    worker._sample()
    assert measured == [b"4", b"1", b"5", b"2"]
    worker._sample()
    assert measured[-1] == b"3" and len(measured) == 5


def test_context_sampling_resumes_a_slow_directory_scan_without_restarting(tmp_path, monkeypatch):
    from fbv3.directed import guidance
    corpus = tmp_path / "fuzz/global/corpus"
    corpus.mkdir(parents=True)
    for number in range(96):
        (corpus / str(number)).write_bytes(str(number).encode())
    actual_scandir, visits, scans = os.scandir, [], []
    class TrackedScan:
        def __init__(self, path):
            self.iterator, self.closed = actual_scandir(path), False
            scans.append(self)
        def __next__(self):
            entry = next(self.iterator)
            visits.append(entry.name)
            return entry
        def close(self):
            self.closed = True
            self.iterator.close()
    monkeypatch.setattr(guidance.os,"scandir",TrackedScan)
    worker = guidance.RuntimeGuidance.__new__(guidance.RuntimeGuidance)
    worker.ws = SimpleNamespace(path=lambda relative:tmp_path / relative)
    worker.run = SimpleNamespace(lg=SimpleNamespace(name="sample"),cfg=SimpleNamespace(context_seed_batch=96))
    worker._seen, worker._measurement_retries, worker._measurement_errors = {}, {}, 0
    measured = []
    worker.measure = measured.append
    worker._left = lambda:0 if len(visits)>=32 else 100
    worker._sample()
    assert len(visits)==32 and not measured and len(scans)==1 and not scans[0].closed
    worker._left = lambda:100
    worker._sample()
    assert len(scans)==1 and scans[0].closed and worker._sample_scan is None
    assert len(visits)==len(set(visits))==96
    assert set(measured)=={str(number).encode() for number in range(96)}
    assert not worker._sample_candidates and worker._measurement_errors==0


def test_context_sampling_bounds_pending_inputs_and_eventually_visits_the_tail(tmp_path, monkeypatch):
    from fbv3.directed import guidance
    corpus = tmp_path / "fuzz/global/corpus"
    corpus.mkdir(parents=True)
    for number in range(15):
        (corpus / str(number)).write_bytes(str(number).encode())
    monkeypatch.setattr(guidance, "MAX_SAMPLE_CANDIDATES", 4)
    worker = guidance.RuntimeGuidance.__new__(guidance.RuntimeGuidance)
    worker.ws = SimpleNamespace(path=lambda relative:tmp_path / relative)
    worker.run = SimpleNamespace(lg=SimpleNamespace(name="sample"),cfg=SimpleNamespace(context_seed_batch=2))
    worker._seen, worker._measurement_retries, worker._measurement_errors = {}, {}, 0
    worker._left = lambda:100
    measured = []
    worker.measure = measured.append
    for _ in range(8):
        worker._sample()
        assert len(worker._sample_candidates) <= 4
    assert len(measured) == len(set(measured)) == 15
    assert set(measured) == {str(number).encode() for number in range(15)}
    assert worker._sample_scan is None and not worker._sample_candidates


def test_stopping_context_worker_closes_a_partial_directory_scan(tmp_path):
    import threading
    from fbv3.directed.guidance import RuntimeGuidance
    corpus = tmp_path / "fuzz/global/corpus"
    corpus.mkdir(parents=True)
    for number in range(40):
        (corpus / str(number)).write_bytes(b"input")
    worker = RuntimeGuidance.__new__(RuntimeGuidance)
    worker.ws = SimpleNamespace(path=lambda relative:tmp_path / relative)
    worker.run = SimpleNamespace(lg=SimpleNamespace(name="sample"),cfg=SimpleNamespace(context_seed_batch=2))
    worker._seen, worker._measurement_retries, worker._measurement_errors = {}, {}, 0
    worker._left = lambda:0
    worker._sample()
    scan = worker._sample_scan
    assert scan is not None
    worker.stop, worker.thread = threading.Event(), None
    worker.stop_work()
    assert worker.stop.is_set() and worker._sample_scan is None
    assert next(scan,None) is None


@pytest.mark.parametrize("share,pause", [(0.1,90), (0.25,30), (1.0,15)])
def test_context_worker_obeys_the_configured_wall_time_share(monkeypatch, share, pause):
    from fbv3.directed.guidance import RuntimeGuidance
    clock, waits = [0.0], []
    monkeypatch.setattr("fbv3.directed.guidance.time.monotonic", lambda:clock[0])
    worker = RuntimeGuidance.__new__(RuntimeGuidance)
    worker.run = SimpleNamespace(cfg=SimpleNamespace(context_slice_s=45, context_interval_s=15, context_wall_share=share),
                                 _left=lambda:1000)
    worker.stop = SimpleNamespace(is_set=lambda:False, wait=lambda delay:waits.append(delay) or True)
    worker._started, worker._seconds, worker._error = 0, 0, ""
    worker.tick = lambda:clock.__setitem__(0,clock[0]+10)
    worker._work()
    assert waits == [pause] and worker._seconds == 10


def test_coverage_failure_keeps_the_executed_mutation_identity(tmp_path):
    from fbv3.directed.guidance import RuntimeGuidance
    manifest = {"binary": "test"}
    store = ContextStore(tmp_path, digest(canonical(manifest).encode()))
    store.initialize(manifest)
    parent = store.add_seed(b"original", measurement())
    context_id = store.add_context({"location":{"file":"a.c","line":2}})
    mutator_id = store.add_mutator(context_id, {"code":"def mutate(seed): return seed + b'!'"})
    binary = tmp_path / "out/address/test"
    binary.parent.mkdir(parents=True)
    binary.write_bytes(b"unchanged sanitizer identity")
    (tmp_path / "coverage").mkdir()
    def execute(argv, **kwargs):
        if argv[0] == "python3":
            Path(argv[-1]).write_bytes(Path(argv[-2]).read_bytes() + b"!")
            return subprocess.CompletedProcess(argv, 0, json.dumps({'ok':True,'size':Path(argv[-1]).stat().st_size}).encode(), b'')
        return subprocess.CompletedProcess(argv, 0, b'', b'')
    worker = RuntimeGuidance.__new__(RuntimeGuidance)
    worker.store = store
    worker.ws = SimpleNamespace(path=lambda value: tmp_path / value, to_container=str,
        to_host=lambda value: tmp_path / value.removeprefix("/ws/"), exec=execute)
    worker.run = SimpleNamespace(lg=SimpleNamespace(binary="test"), cfg=SimpleNamespace(per_input_timeout_s=5))
    worker.afl_target = False
    worker.manifest = {"sanitizer_sha256":digest(binary.read_bytes())}
    worker._left = lambda: 100
    def unavailable(data):
        raise ValueError("LLVM export lock unavailable")
    worker.measure = unavailable
    result = worker._execute(store.mutators()[0], store.context(context_id), store.seed(parent))
    assert result["error_kind"] == "infrastructure" and result["phase"] == "coverage_measurement"
    assert result["exit_code"] == 0 and result["child_sha256"] == digest(b"original!")
    assert result["context_id"] == context_id and store.input_path(result["child_sha256"]).is_file()
    store.record_attempt(mutator_id, parent, result)
    assert store.summary()["infrastructure_errors"] == 1 and store.summary()["attempts"] == 0


@pytest.mark.parametrize("changed", ["before", "during"])
def test_mutation_replay_rejects_changed_shared_code_before_crash_promotion(tmp_path, changed):
    from fbv3.directed.guidance import RuntimeGuidance
    from fbv3.fuzz.runtime_identity import record
    runtime = tmp_path / "out/address"
    runtime.mkdir(parents=True)
    (runtime / "fuzz").write_bytes(b"original executable")
    library = runtime / "libparser.so"
    library.write_bytes(b"original shared code")
    saved = record(tmp_path,"fuzz")["builds"]["address"]
    manifest = {"sanitizer_sha256":saved["binary_sha256"],"sanitizer_runtime_sha256":saved["runtime_sha256"]}
    store = ContextStore(tmp_path,digest(canonical(manifest).encode()))
    store.initialize(manifest)
    parent = store.add_seed(b"input",measurement())
    context = store.add_context({"location":{"file":"a.c","line":2}})
    store.add_mutator(context,{"code":"def mutate(seed): return seed + b'!'"})
    (tmp_path / "coverage").mkdir()
    replayed = []
    def execute(argv, **kwargs):
        if argv[0] == "python3":
            Path(argv[-1]).write_bytes(b"input!")
            return subprocess.CompletedProcess(argv,0,json.dumps({'ok':True,'size':Path(argv[-1]).stat().st_size}).encode(),b'')
        replayed.append(True)
        library.write_bytes(b"changed shared code")
        return subprocess.CompletedProcess(argv,1,b'',b'ERROR: AddressSanitizer: heap-buffer-overflow')
    worker = RuntimeGuidance.__new__(RuntimeGuidance)
    worker.ws = SimpleNamespace(path=lambda value:tmp_path/value,to_container=str,
        to_host=lambda value:tmp_path/value.removeprefix("/ws/"),exec=execute)
    worker.store,worker.manifest,worker.afl_target = store,manifest,False
    worker._left = lambda:100
    worker.run = SimpleNamespace(lg=SimpleNamespace(binary="fuzz"),cfg=SimpleNamespace(per_input_timeout_s=5),
        _monitor=SimpleNamespace(handle=lambda *args,**kwargs:pytest.fail("changed runtime promoted a crash")))
    if changed == "before":
        library.write_bytes(b"changed shared code")
    result = worker._execute(store.mutators()[0],store.context(context),store.seed(parent))
    assert result["error_kind"] == "infrastructure" and result["phase"] == "sanitizer_replay"
    assert result["error"] == "sanitizer runtime changed" and "crashed" not in result
    assert bool(replayed) == (changed == "during")
    assert store.input_path(result["child_sha256"]).read_bytes() == b"input!"


def test_mutator_execution_rejects_a_changed_cached_script_before_running_it(tmp_path):
    from fbv3.directed.guidance import RuntimeGuidance
    manifest = {'binary':'mutator-script-identity'}
    store = ContextStore(tmp_path,digest(canonical(manifest).encode()))
    store.initialize(manifest)
    parent = store.add_seed(b'input',measurement())
    context = store.add_context({'location':{'file':'a.c','line':2}})
    code = "def mutate(seed): return seed + b'!'\n"
    key = store.add_mutator(context,{'code':code})
    script = store.mutator_script(key)
    assert script.read_text() == code and store.mutator_script(key) == script
    worker = RuntimeGuidance.__new__(RuntimeGuidance)
    worker.store = store
    worker.ws = SimpleNamespace(exec=lambda *args,**kw:pytest.fail('changed code executed'))
    script.write_text("def mutate(seed): return b'changed'\n")
    with pytest.raises(ValueError,match='differs from its recorded code'):
        worker._execute(store.mutators()[0],store.context(context),store.seed(parent))
    script.unlink()
    script.symlink_to(tmp_path/'outside.py')
    with pytest.raises(ValueError,match='symbolic link'):
        store.mutator_script(key)
    script.unlink()
    assert store.mutator_script(key).read_text() == code
    with store.connect() as db:
        db.execute('UPDATE mutators SET body=? WHERE id=?',(canonical({'code':'changed'}),key))
    with pytest.raises(ValueError,match='mutator was modified'):
        store.mutator(key)


@pytest.mark.parametrize("changed", ["parent_before", "parent_during", "script_during", "child_during"])
def test_mutation_replay_binds_parent_script_and_executed_child(tmp_path, changed):
    from fbv3.directed.guidance import RuntimeGuidance
    binary=tmp_path/"out/address/fuzz"
    binary.parent.mkdir(parents=True)
    binary.write_bytes(b"unchanged executable")
    manifest={"sanitizer_sha256":digest(binary.read_bytes())}
    store=ContextStore(tmp_path,digest(canonical(manifest).encode()))
    store.initialize(manifest)
    parent=store.add_seed(b"input",measurement())
    context=store.add_context({"location":{"file":"a.c","line":2}})
    key=store.add_mutator(context,{"code":"def mutate(seed): return seed + b'!'"})
    (tmp_path/"coverage").mkdir()
    calls=[]
    def execute(argv, **kwargs):
        calls.append(argv)
        if argv[0]=="python3":
            Path(argv[-1]).write_bytes(b"input!")
            if changed=="parent_during":Path(argv[-2]).write_bytes(b"other input")
            if changed=="script_during":Path(argv[-3]).write_text("def mutate(seed): return b'other'")
            return subprocess.CompletedProcess(argv,0,json.dumps({'ok':True,'size':Path(argv[-1]).stat().st_size}).encode(),b'')
        store.input_path(digest(b"input!")).write_bytes(b"different executed input")
        return subprocess.CompletedProcess(argv,1,b'',b'ERROR: AddressSanitizer: heap-buffer-overflow')
    worker=RuntimeGuidance.__new__(RuntimeGuidance)
    worker.ws=SimpleNamespace(path=lambda value:tmp_path/value,to_container=str,
        to_host=lambda value:tmp_path/value.removeprefix("/ws/"),exec=execute)
    worker.store,worker.manifest,worker.afl_target=store,manifest,False
    worker._left=lambda:100
    worker.run=SimpleNamespace(lg=SimpleNamespace(binary="fuzz"),cfg=SimpleNamespace(per_input_timeout_s=5),
        _monitor=SimpleNamespace(handle=lambda *args,**kwargs:pytest.fail("changed input promoted a crash")))
    if changed=="parent_before":store.input_path(parent).write_bytes(b"other input")
    result=worker._execute(store.mutators()[0],store.context(context),store.seed(parent))
    assert result["error_kind"]=="infrastructure" and "crashed" not in result
    assert result["phase"]==("sanitizer_replay" if changed=="child_during" else "mutator_runner")
    assert len(calls)==(0 if changed=="parent_before" else 2 if changed=="child_during" else 1)
    store.record_attempt(key,parent,result)
    assert store.summary()["infrastructure_errors"]==1 and store.summary()["attempts"]==0


@pytest.mark.parametrize("code,stderr,phase", [
    (124, b"[timeout]", "sanitizer_replay"),
    (127, b"command not found", "sanitizer_replay"),
    (1, b"error while loading shared libraries", "sanitizer_replay"),
    (1, b"ERROR: AddressSanitizer: heap-buffer-overflow", "independent_replay"),
])
def test_interrupted_or_unconfirmed_runtime_replay_remains_retryable(tmp_path, code, stderr, phase):
    from fbv3.directed.guidance import RuntimeGuidance
    manifest = {"binary":"retry-replay"}
    store = ContextStore(tmp_path, digest(canonical(manifest).encode()))
    store.initialize(manifest)
    parent = store.add_seed(b"original", measurement())
    context_id = store.add_context({"location":{"file":"a.c","line":2}})
    mutator_id = store.add_mutator(context_id, {"code":"def mutate(seed): return seed + b'!'"})
    binary = tmp_path / "out/address/test"
    binary.parent.mkdir(parents=True)
    binary.write_bytes(b"unchanged sanitizer identity")
    (tmp_path / "coverage").mkdir()
    def execute(argv, **kwargs):
        if argv[0] == "python3":
            Path(argv[-1]).write_bytes(Path(argv[-2]).read_bytes() + b"!")
            return subprocess.CompletedProcess(argv, 0, json.dumps({'ok':True,'size':Path(argv[-1]).stat().st_size}).encode(), b'')
        return subprocess.CompletedProcess(argv, code, b'', stderr)
    worker = RuntimeGuidance.__new__(RuntimeGuidance)
    worker.store = store
    worker.ws = SimpleNamespace(path=lambda value:tmp_path / value, to_container=str,
        to_host=lambda value:tmp_path / value.removeprefix("/ws/"), exec=execute)
    worker.run = SimpleNamespace(lg=SimpleNamespace(binary="test"),
        cfg=SimpleNamespace(per_input_timeout_s=5), _monitor=SimpleNamespace(handle=lambda *a, **kw:None))
    worker.afl_target = False
    worker.manifest = {"sanitizer_sha256":digest(binary.read_bytes())}
    worker._left = lambda:100
    result = worker._execute(store.mutators()[0], store.context(context_id), store.seed(parent))
    assert result["error_kind"] == "infrastructure" and result["phase"] == phase
    assert result["child_sha256"] == digest(b"original!")
    store.record_attempt(mutator_id, parent, result)
    assert store.summary()["infrastructure_errors"] == 1 and store.summary()["attempts"] == 0


@pytest.mark.parametrize("lane", ["worker", "preflight"])
@pytest.mark.parametrize("changed", ["symlink", "fifo", "oversized", "size_mismatch"])
def test_mutator_output_is_bounded_and_matches_the_real_runner(tmp_path, lane, changed):
    from fbv3.directed.context import MAX_INPUT
    from fbv3.directed.guidance import RuntimeGuidance
    from fbv3.tools import context_guidance as api
    if changed == "fifo" and not hasattr(os,"mkfifo"):
        pytest.skip("named pipes are unavailable")
    manifest={"binary":"bounded-mutator-output"}
    store=ContextStore(tmp_path,digest(canonical(manifest).encode()))
    store.initialize(manifest)
    parent=store.add_seed(b"input",measurement())
    context=store.add_context({"location":{"file":"a.c","line":2},"seed_sha256":parent})
    code="def mutate(seed): return seed + b'!'"
    store.add_mutator(context,{"code":code})
    (tmp_path/"coverage").mkdir()
    outside=tmp_path/"outside-input"
    outside.write_bytes(b"must not be consumed")
    calls=[]
    def execute(argv, **kwargs):
        assert argv[0]=="python3", "invalid output reached the sanitizer"
        proc=subprocess.run([sys.executable,"-S","-P",mutator_runner.__file__,*argv[4:]],
            capture_output=True,timeout=10,env={**os.environ,**kwargs.get("env",{})})
        assert json.loads(proc.stdout)["size"]==6
        output=Path(argv[-1]);output.unlink()
        if changed=="symlink":output.symlink_to(outside)
        elif changed=="fifo":os.mkfifo(output)
        elif changed=="oversized":
            with output.open("wb") as stream:stream.truncate(MAX_INPUT+1)
        else:output.write_bytes(b"short")
        calls.append(argv)
        return proc
    if lane=="worker":
        worker=RuntimeGuidance.__new__(RuntimeGuidance)
        worker.store,worker.manifest=store,manifest
        worker.ws=SimpleNamespace(path=lambda value:tmp_path/value,to_container=str,exec=execute)
        worker._left=lambda:100
        result=worker._execute(store.mutators()[0],store.context(context),store.seed(parent))
        assert result["error_kind"]=="mutator" and "child_sha256" not in result
    else:
        def dexec(argv,**kwargs):
            proc=execute(argv,**kwargs)
            return {"exit_code":proc.returncode,"stdout":proc.stdout.decode(),"stderr":proc.stderr.decode()}
        server=SimpleNamespace(_ws_root=lambda:tmp_path,_to_container=str,_dexec=dexec)
        with pytest.raises(ValueError):api.preflight_mutator(server,store,context,code)
    assert len(calls)==1 and outside.read_bytes()==b"must not be consumed"
    assert not list((tmp_path/"coverage").iterdir()) and store.summary()["attempts"]==0


def test_mutator_runner_transforms_bytes_and_rejects_host_access(tmp_path):
    source, seed, result = (tmp_path / name for name in ("mutate.py", "seed", "result"))
    seed.write_bytes(b"abcd")
    source.write_text("import struct\ndef mutate(seed: bytes) -> bytes:\n return struct.pack('<I', len(seed)) + seed\n")
    command = [sys.executable, mutator_runner.__file__, str(source), str(seed), str(result)]
    proc = subprocess.run(command, capture_output=True, text=True, check=True)
    assert json.loads(proc.stdout)["ok"]
    assert result.read_bytes() == b"\x04\0\0\0abcd"
    for code in ("import os\ndef mutate(seed): return seed", "def mutate(seed): return seed.__class__",
                 "from struct import *\ndef mutate(seed): return seed"):
        with pytest.raises(ValueError):
            mutator_runner.validate_code(code)


@pytest.mark.parametrize("program", [
    'from hashlib import __builtins__ as exposed\ndef mutate(seed): return exposed["open"]({probe},"rb").read()',
    'def mutate(seed):\n    def inspect():\n        yield stream.gi_frame.f_back.f_back.f_builtins\n'
    '    stream=inspect()\n    for exposed in stream:\n        return exposed["open"]({probe},"rb").read()',
    'def mutate(seed): return "{{0.__globals__[__builtins__][__import__].__globals__[sys].version}}".format(mutate).encode()',
])
def test_mutator_process_rejects_private_imports_and_interpreter_frames(tmp_path, program):
    source, seed, probe, output = (tmp_path / name for name in ("mutate.py", "seed", "probe", "result"))
    seed.write_bytes(b"input")
    probe.write_bytes(b"outside the supplied seed")
    source.write_text(program.format(probe=repr(str(probe))))
    proc = subprocess.run([sys.executable, "-S", "-P", mutator_runner.__file__, str(source), str(seed), str(output)],
                          capture_output=True, text=True, check=True, timeout=10)
    assert json.loads(proc.stdout)["ok"] is False
    assert not output.exists()


def test_mutator_execution_repeats_set_iteration_deterministically(tmp_path):
    source, seed = tmp_path / "mutator.py", tmp_path / "input"
    seed.write_bytes(b"input")
    source.write_text("def mutate(seed): return b','.join(set([seed,b'alpha',b'beta',b'gamma',b'delta']))\n")
    # -I would ignore PYTHONHASHSEED. -S/-P exclude site initialization and
    # unsafe import paths while allowing the explicit deterministic seed.
    environment = {**os.environ, "PYTHONHASHSEED":"0", "PYTHONPATH":"", "PYTHONHOME":""}
    outputs = set()
    for number in range(6):
        output = tmp_path / ("result-" + str(number))
        result = subprocess.run([sys.executable, "-S", "-P", mutator_runner.__file__, str(source), str(seed), str(output)],
                                env=environment, capture_output=True, text=True, check=True)
        report = json.loads(result.stdout)
        assert report["ok"] and report["hash_randomization"] == 0 and report["python"]
        outputs.add(output.read_bytes())
    assert len(outputs) == 1


def test_mutator_submission_executes_the_measured_witness_before_accepting_code(tmp_path):
    from fbv3.tools import context_guidance as api
    manifest={"binary":"real-script-preflight"}
    store=ContextStore(tmp_path,digest(canonical(manifest).encode()))
    store.initialize(manifest)
    (tmp_path/'src').mkdir()
    (tmp_path/'src/a.c').write_text('/* input contract */\n'*3)
    (tmp_path/'coverage').mkdir()
    sha=store.add_seed(b'\x00\x01\x02[1.5]',measurement())
    context=store.add_context({'kind':'key_condition','location':{'file':'a.c','line':2},'seed_sha256':sha})
    commands=[]
    def execute(argv,*,timeout,env,workdir):
        assert workdir == '/ws'
        commands.append((argv,env))
        proc=subprocess.run([sys.executable,'-S','-P',mutator_runner.__file__,*argv[4:]],
            capture_output=True,text=True,timeout=timeout,env={**os.environ,**env})
        return {'exit_code':proc.returncode,'stdout':proc.stdout,'stderr':proc.stderr}
    session=SimpleNamespace(CTX={'context_identity':store.identity},_ws_root=lambda:tmp_path,
        _to_container=str,_dexec=execute)
    trace=[{'function':'parse','variable':'seed','source':'control byte','citation':'a.c:2'}]
    broken='def mutate(seed: bytes) -> bytes:\n    hdr=seed[:3]\n    hdr[0] |= 1\n    return bytes(hdr)+seed[3:]\n'
    with pytest.raises(ValueError,match="bytes.*does not support item assignment"):
        api.submit_mutator(session,context,broken,trace)
    assert not store.mutators() and not list((tmp_path/'coverage').iterdir())
    fixed=broken.replace('hdr=seed[:3]','hdr=bytearray(seed[:3])')
    result=api.submit_mutator(session,context,fixed,trace)
    assert result['preflight']['input_sha256']==sha
    assert result['preflight']['output_sha256']==digest(b'\x01\x01\x02[1.5]')
    assert result['preflight']['runner']['hash_randomization']==0
    assert not result['preflight']['unchanged'] and store.summary()['attempts']==0
    assert store.mutator(result['mutator_id'])['body']['code']==fixed
    assert len(commands)==2 and all(env['PYTHONHASHSEED']=='0' for _,env in commands)
    assert not list((tmp_path/'coverage').iterdir())


def test_context_submission_requires_measured_seed_and_real_source(tmp_path, monkeypatch):
    from fbv3.tools import context_guidance as api
    monkeypatch.setattr(api,"preflight_mutator",lambda *args:{"unchanged":True})
    source = tmp_path / "src"
    source.mkdir()
    (source / "a.c").write_text("int parse(void) {\n return 0;\n}\n")
    manifest = {"binary": "test"}
    store = ContextStore(tmp_path, digest(canonical(manifest).encode()))
    store.initialize(manifest)
    sha = store.add_seed(b"input", measurement())
    server = SimpleNamespace(CTX={"context_identity": store.identity, "session_id": "s"}, _ws_root=lambda: tmp_path)
    with pytest.raises(ValueError, match="first measure"):
        api.submit_context(server, "a.c:2", "value == 0", "check", "0" * 64, [], ["a.c:2"], "key_condition")
    result = api.submit_context(server, "a.c:2", "value == 0", "check", sha, ["a.c:1"], ["a.c:2"], "key_condition")
    assert result["target_line_reached"] and result["condition_status"] == "unproven"
    child = api.submit_context(server, "a.c:1", "input exists", "prerequisite", sha, [],
                               ["a.c:1"], "path", result["context_id"])
    assert store.context(child["context_id"])["parent_context_id"] == result["context_id"]
    with pytest.raises(ValueError, match="unknown context"):
        api.submit_context(server, "a.c:1", "input exists", "prerequisite", sha, [],
                           ["a.c:1"], "path", "missing")
    with pytest.raises(ValueError, match="trace"):
        api.submit_mutator(server, result["context_id"], "def mutate(seed): return seed", [])
    accepted = api.submit_mutator(server, result["context_id"], "def mutate(seed): return seed", [
        {"function": "parse", "variable": "value", "source": "input byte 0", "citation": "a.c:2"}])
    assert accepted["status"] == "pending"
    trace = [{"function":"parse", "variable":"value", "source":"input byte 0", "citation":"a.c:2"}]
    with pytest.raises(ValueError,match="change"):
        api.submit_mutator(server,result["context_id"],"def mutate(seed): return seed",trace,accepted["mutator_id"])
    with pytest.raises(ValueError,match="same context"):
        api.submit_mutator(server,child["context_id"],"def mutate(seed): return seed+b'x'",trace,accepted["mutator_id"])
    corrected = api.submit_mutator(server,result["context_id"],"def mutate(seed): return seed+b'x'",
                                   trace,accepted["mutator_id"])
    assert store.mutator(corrected["mutator_id"])["body"]["replaces_mutator_id"] == accepted["mutator_id"]
    (tmp_path / "harness").mkdir()
    (tmp_path / "harness/driver.c").write_text("int entry(const char *data) { return parse(data + 4); }\n")
    traced = api.submit_mutator(server, result["context_id"], "def mutate(seed): return seed", [
        {"function":"entry", "variable":"data", "source":"bytes after header", "citation":"/ws/harness/driver.c:1"}])
    assert any(row["id"] == traced["mutator_id"] and
        row["body"]["dataflow_trace"][0]["citation"] == "/ws/harness/driver.c:1" for row in store.mutators())
    with pytest.raises(ValueError, match="leaves the source snapshot"):
        api.submit_mutator(server, result["context_id"], "def mutate(seed): return seed", [
            {"function":"entry", "variable":"data", "source":"bad path", "citation":"/ws/harness/../src/a.c:1"}])
    assert store.summary()["gains"] == 0


@pytest.mark.skipif(sys.platform != "linux" or not shutil.which("clang"), reason="needs Linux clang/libFuzzer")
def test_native_mutator_really_selects_a_weighted_seed(tmp_path):
    from fbv3.build.context_engine import instrument, available
    code = "#include <stddef.h>\n#include <stdint.h>\nint LLVMFuzzerTestOneInput(const uint8_t *p,size_t n) { volatile unsigned x=0; for(size_t i=0;i<n;i++) x+=p[i]; return 0; }\n"
    source, binary = tmp_path / "target.c", tmp_path / "target"
    source.write_text(instrument(code, enabled=True, engine="libfuzzer"))
    compiled = subprocess.run(["clang", "-O1", "-fsanitize=fuzzer,address", str(source), "-o", str(binary)], capture_output=True, text=True)
    if compiled.returncode and "cannot find" in compiled.stderr and "clang_rt" in compiled.stderr:
        pytest.skip("clang has no installed libFuzzer runtime")
    assert compiled.returncode == 0, compiled.stderr
    assert available(binary)
    inputs, corpus = tmp_path / "inputs", tmp_path / "corpus"
    inputs.mkdir(); corpus.mkdir()
    data = b"structured-input"; sha = digest(data)
    (inputs / sha).write_bytes(data); (corpus / "seed").write_bytes(data)
    (tmp_path / "seeds.tsv").write_text(f"9 {sha}\n")
    result = subprocess.run([str(binary), "-runs=1000", str(corpus)], capture_output=True, text=True, timeout=30,
        env={**os.environ, "FBV3_CONTEXT_DIR": str(tmp_path), "FBV3_CONTEXT_EVENT": str(tmp_path / "selected"),
             "ASAN_OPTIONS": "detect_leaks=0"})
    assert result.returncode == 0, result.stderr
    assert "FBV3_CONTEXT_NATIVE active" in result.stderr
    assert sha in (tmp_path / "selected").read_text().splitlines()
    assert instrument(code, enabled=False, engine="libfuzzer") == code
    assert instrument(code, enabled=True, engine="afl") == code
    custom = code + "\nsize_t LLVMFuzzerCustomMutator(uint8_t *p,size_t n,size_t m,unsigned s) { return n; }"
    assert instrument(custom, enabled=True, engine="libfuzzer") == custom


def test_afl_mutator_keeps_default_exploration_and_bounds_outputs(tmp_path, monkeypatch):
    from fbv3.tools.container import fbv3_afl_context as afl
    data = b"valid-structure"; sha = digest(data)
    (tmp_path / "inputs").mkdir()
    (tmp_path / "inputs" / sha).write_bytes(data)
    (tmp_path / "seeds.tsv").write_text(f"9 {sha}\n")
    monkeypatch.setenv("FBV3_CONTEXT_DIR", str(tmp_path))
    monkeypatch.setenv("FBV3_CONTEXT_EVENT", str(tmp_path / "selected"))
    monkeypatch.setattr(afl, "_checked", 0)
    monkeypatch.setattr(afl, "_announced", False)
    afl.init(3)
    assert afl.fuzz_count(data) == 9
    assert afl.fuzz_count(b"other") == 1
    values = [bytes(afl.fuzz(b"other", b"", 32)) for _ in range(100)]
    assert any(len(v) == len(data) for v in values)
    assert any(len(v) == len(b"other") for v in values)
    assert len(afl.fuzz(data, b"", 2)) <= 2
    assert sha in (tmp_path / "selected").read_text().splitlines()


def test_call_graph_preserves_file_identity_and_cites_calls(tmp_path):
    from fbv3.tools import context_guidance as api
    from fbv3.fuzz.coverage import FunctionRow, write_index
    index = tmp_path / "index.json"
    write_index([FunctionRow("parse", "/src/a.c", 1, 3, 1),
                 FunctionRow("parse", "/src/b.c", 8, 9, 0),
                 FunctionRow("consume", "/src/a.c", 5, 6, 1)], index)
    (tmp_path / "a.c").write_text("int parse() {\n consume();\n}\n\nint consume() {\n}\n")
    (tmp_path / "b.c").write_text("\n" * 7 + "int parse() {\n}\n")
    server = SimpleNamespace(CTX={"function_index": str(index)},
        _to_host=lambda file: tmp_path / Path(file).name)
    assert not api.query_call_graph(server, "parse")["ok"]
    value = api.query_call_graph(server, "parse", "a.c")
    assert value["ok"] and value["source"] == "source_call_candidates"
    assert [(n["name"],n["line"],n["end_line"]) for n in value["nodes"]] == [("parse",1,3),("consume",5,6)]
    assert any(edge["callsite"] == "/src/a.c:2" and edge["callee"][0] == "consume" for edge in value["edges"])
    assert not api.query_call_graph(server, "parse", "a.c", depth=0)["edges"]
    reverse = api.query_call_graph(server, "consume", "a.c", direction="callers")
    assert reverse["edges"] == [{"caller": ["parse", "/src/a.c", 1],
                                  "callee": ["consume", "/src/a.c", 5], "callsite": "/src/a.c:2"}]
    assert reverse["scanned_functions"] == 3 and not reverse["truncated"]
    with pytest.raises(ValueError, match="direction"):
        api.query_call_graph(server, "consume", direction="invalid")


@pytest.mark.skipif(sys.platform != "linux" or not shutil.which("cc"), reason="needs Linux C compiler")
def test_native_afl_energy_and_mutation_limits(tmp_path, monkeypatch):
    import ctypes
    from fbv3.build.afl_context import SOURCE, selection_hash
    source, library = tmp_path / "mutator.c", tmp_path / "mutator.so"
    source.write_text(SOURCE)
    subprocess.run(["cc", "-shared", "-fPIC", "-O2", "-Wall", "-Wextra", "-Werror", str(source), "-o", str(library)],
                   capture_output=True, text=True, check=True)
    data = b"selected real corpus bytes"; sha = digest(data)
    (tmp_path / "inputs").mkdir()
    (tmp_path / "inputs" / sha).write_bytes(data)
    (tmp_path / "seeds.tsv").write_text(f"9 {sha}\n")
    (tmp_path / "energy.tsv").write_text(f"9 {selection_hash(data):x} {len(data)}\n")
    monkeypatch.setenv("FBV3_CONTEXT_DIR", str(tmp_path))
    monkeypatch.setenv("FBV3_CONTEXT_EVENT", str(tmp_path / "selected"))
    lib = ctypes.CDLL(str(library))
    lib.afl_custom_init.argtypes = [ctypes.c_void_p, ctypes.c_uint]
    lib.afl_custom_init.restype = ctypes.c_void_p
    lib.afl_custom_fuzz_count.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t]
    lib.afl_custom_fuzz_count.restype = ctypes.c_uint
    lib.afl_custom_fuzz.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_void_p), ctypes.c_char_p, ctypes.c_size_t, ctypes.c_size_t]
    lib.afl_custom_fuzz.restype = ctypes.c_size_t
    lib.afl_custom_deinit.argtypes = [ctypes.c_void_p]
    state = lib.afl_custom_init(None, 3)
    assert state
    try:
        assert lib.afl_custom_fuzz_count(state, data, len(data)) == 9
        assert lib.afl_custom_fuzz_count(state, b"other", 5) == 1
        out = ctypes.c_void_p()
        lengths = [lib.afl_custom_fuzz(state, b"x", 1, ctypes.byref(out), None, 0, 64) for _ in range(100)]
        assert len(data) in lengths and 1 in lengths
        assert lib.afl_custom_fuzz(state, data, len(data), ctypes.byref(out), None, 0, 2) <= 2
        assert sha in (tmp_path / "selected").read_text().splitlines()
    finally:
        lib.afl_custom_deinit(state)
