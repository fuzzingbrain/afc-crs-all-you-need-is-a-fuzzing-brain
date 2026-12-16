import json
from pathlib import Path

import pytest

from fbv3.config import ConfigError
from fbv3.jvm.evidence import bundle_manifest, coverage_xml, fault, validate_recipe


def recipe():
    return dict(build_sh="javac ...", target_class="fuzz.ParserFuzzer", harness_path="fuzz/ParserFuzzer.java",
        harness_code="class ParserFuzzer {}", class_path=["library.jar", "harness"],
        project_classes=["library.jar"], instrumentation_includes=["org.example.**"])


@pytest.mark.parametrize("path", ["../escape", "/absolute", "ok/../../escape", "C:\\file", "bad\nname"])
def test_recipe_rejects_escaping_bundle_paths(path):
    value = recipe()
    value["class_path"] = [path]
    with pytest.raises(ConfigError):
        validate_recipe(value)


def test_runtime_manifest_rejects_symlink(tmp_path):
    (tmp_path / "target").write_bytes(b"class")
    (tmp_path / "alias").symlink_to("target")
    with pytest.raises(ConfigError, match="symlink"):
        bundle_manifest(tmp_path)


def test_jvm_probe_reads_only_bounded_regular_files(tmp_path):
    from fbv3.jvm.evidence import MAX_INPUT, read_input
    value = tmp_path / "input"
    value.write_bytes(b"json")
    assert read_input(value) == b"json"
    (tmp_path / "alias").symlink_to(value)
    with pytest.raises(ValueError, match="symbolic link"):
        read_input(tmp_path / "alias")
    with value.open("wb") as stream:
        stream.truncate(MAX_INPUT + 1)
    with pytest.raises(ValueError, match="4 MiB"):
        read_input(value)


def test_jvm_probe_response_keeps_full_witness_and_prioritizes_requested_method():
    from fbv3.jvm.probe import response
    methods = [f"project.Other.method{i}()V" for i in range(100)] + ["project.Parser.parse([B)V"]
    value = {"fault": {"kind": "exception"}, "witness": "/ws/fuzz/probes/abc/witness.json",
        "coverage": {"counters": {"METHOD": {"covered": 101, "total": 200}},
            "covered_methods": methods, "lines": {"Parser.java": [{"line": 9}]}, "xml_sha256": "a" * 64}}
    before = json.dumps(value, sort_keys=True)
    result = response(value, "project.Parser.parse")
    assert json.dumps(value, sort_keys=True) == before
    assert result["fault"] == value["fault"]
    summary = result["coverage"]
    assert summary["counters"] == value["coverage"]["counters"]
    assert summary["covered_methods"][0] == methods[-1]
    assert len(summary["covered_methods"]) == 40 and summary["covered_method_count"] == 101
    assert summary["covered_methods_truncated"] and "lines" not in summary
    assert summary["coverage_json"] == "/ws/fuzz/probes/abc/coverage.json"
    assert summary["requested_method"]["observed_covered"]
    assert not response(value, "project.Parser.missing")["coverage"]["requested_method"]["observed_covered"]


def test_sparse_jvm_input_coverage_preserves_all_covered_features_and_legacy_format():
    from fbv3.jvm.evidence import INPUT_COVERAGE_FORMAT, input_coverage
    from fbv3.jvm.guidance import features
    def line(number, instructions=0, branches=0):
        return {"line": number, "instructions_covered": instructions, "instructions_missed": 2,
                "branches_covered": branches, "branches_missed": 2}
    measured = {"counters": {"LINE": {"covered": 1, "total": 4}}, "xml_sha256": "a" * 64,
        "methods": [{"name": "p.C.run()V", "covered": True}, {"name": "p.C.idle()V", "covered": False}],
        "lines": {"C.java": [line(1), line(2, 1, 1), line(3, branches=1)], "Idle.java": [line(1)]},
        "bytecode_branches": {"covered_ids": ["b" * 64]}, "classfile_selection": {"sha256": "c" * 64}}
    before = json.dumps(measured, sort_keys=True)
    sparse = input_coverage(measured)
    legacy = input_coverage(measured, measurement_format="")
    assert sparse["format"] == INPUT_COVERAGE_FORMAT and "format" not in legacy
    assert sparse["lines"] == {"C.java": measured["lines"]["C.java"][1:]}
    assert features(sparse) == features(legacy)
    assert sparse["counters"] == legacy["counters"] and sparse["classfile_selection"] == legacy["classfile_selection"]
    assert json.dumps(measured, sort_keys=True) == before
    with pytest.raises(ValueError, match="unsupported"):
        input_coverage(measured, measurement_format="unknown")


def test_sparse_xml_decoding_keeps_exact_totals_and_validates_uncovered_rows(tmp_path):
    from fbv3.jvm.evidence import coverage_xml, input_coverage
    source = tmp_path / "source"
    (source / "p").mkdir(parents=True)
    (source / "p/C.java").write_text("package p; class C {}\n")
    xml = tmp_path / "coverage.xml"
    text = '''<report><package name="p"><class name="p/C" sourcefilename="C.java">
      <method name="run" desc="()V" line="2"><counter type="METHOD" covered="1" missed="0"/></method>
      <counter type="METHOD" covered="1" missed="0"/></class><sourcefile name="C.java">
      <line nr="1" ci="0" mi="3" cb="0" mb="2"/>
      <line nr="2" ci="2" mi="1" cb="1" mb="1"/>
      <line nr="3" ci="0" mi="2" cb="1" mb="1"/>
      </sourcefile></package></report>'''
    xml.write_text(text)
    complete = coverage_xml(xml, source)
    sparse = coverage_xml(xml, source, covered_lines_only=True)
    assert input_coverage(complete) == input_coverage(sparse)
    assert sparse['counters']['LINE'] == {'covered': 1, 'total': 3}
    assert [line['line'] for line in sparse['lines']['p/C.java']] == [2, 3]
    xml.write_text(text.replace('mi="3"', 'mi="bad"'))
    with pytest.raises(ValueError):
        coverage_xml(xml, source, covered_lines_only=True)


def test_jvm_seed_coverage_defaults_to_bounded_target_evidence(tmp_path, monkeypatch):
    from types import SimpleNamespace
    from fbv3.jvm import guidance
    source = tmp_path / "src/project/Parser.java"
    source.parent.mkdir(parents=True)
    source.write_text("// source\n" * 200)
    coverage = {"counters": {}, "xml_sha256": "a" * 64, "covered_methods": [f"p.C.m{i}()V" for i in range(100)],
        "lines": {"Parser.java": [{"line": n, "instructions_covered": 1} for n in range(1, 201)]}}
    item = {"sha256": "b" * 64, "size": 2, "witness": "/ws/context/evidence/abc/witness.json", "coverage": coverage}
    ledger = SimpleNamespace(identity="runtime", records=lambda *args, **kwargs: [item], input=lambda _: Path("input"))
    monkeypatch.setattr(guidance, "Ledger", lambda _: SimpleNamespace(require=lambda: ledger))
    server = SimpleNamespace(CTX={"ws_root": str(tmp_path), "jvm": {"project": "project"}}, _to_container=str)
    result = guidance.read_seed_cov(server, target="project/Parser.java:100")
    seed = result["seeds"][0]
    assert seed["target_line_reached"] and len(seed["evidence"]["covered_methods"]) == 40
    assert [line["line"] for line in seed["evidence"]["lines"]["Parser.java"]] == list(range(95, 106))
    assert guidance.read_seed_cov(server, include_features=True)["seeds"][0]["evidence"] == coverage
    assert len(coverage["lines"]["Parser.java"]) == 200


def test_jvm_context_rejects_an_already_taken_exact_edge(tmp_path, monkeypatch):
    from types import SimpleNamespace
    from fbv3.jvm import guidance
    source = tmp_path / "src/project/Parser.java"
    source.parent.mkdir(parents=True)
    source.write_text("// source\n")
    goal, stored, observed = {"kind": "jvm_bytecode", "edge_id": "a" * 64}, [], {"taken": True}
    ledger = SimpleNamespace(get=lambda *_: {"coverage": {"lines": {}}},
        branch_observation=lambda *_: {**observed, "goal": goal},
        put=lambda _, body: stored.append(body) or "context")
    monkeypatch.setattr(guidance, "Ledger", lambda _: SimpleNamespace(require=lambda: ledger))
    server = SimpleNamespace(CTX={"ws_root": str(tmp_path), "jvm": {"project": "project"}}, _ws_root=lambda: tmp_path)
    args = (server, "project/Parser.java:1", "condition", "description", "b" * 64, [], ["project/Parser.java:1"], "key_condition")
    with pytest.raises(ValueError, match="already taken"):
        guidance.submit_context(*args, branch_goal=goal)
    assert stored == []
    observed["taken"] = False
    assert guidance.submit_context(*args, branch_goal=goal)["context_id"] == "context"


def test_jvm_recipe_names_the_generated_entry_class():
    value = recipe()
    value["target_class"] = "org.example.Parser"
    with pytest.raises(ConfigError, match="generated Jazzer harness"):
        validate_recipe(value)
    value["target_class"] = "fuzz.ParserFuzzer$Nested"
    assert validate_recipe(value)["target_class"].endswith("$Nested")


def test_jvm_recipe_cannot_omit_the_separate_harness_classpath():
    value = recipe()
    value["class_path"] = value["project_classes"].copy()
    with pytest.raises(ConfigError, match="separately compiled harness"):
        validate_recipe(value)
    value["class_path_dirs"] = ["deps"]
    assert validate_recipe(value)["class_path_dirs"] == ["deps"]


def test_jvm_retains_resource_inputs_without_promoting_them(tmp_path):
    from fbv3.jvm.runner import Campaign
    campaign = Campaign.__new__(Campaign)
    campaign.root = tmp_path
    campaign.active_campaign = tmp_path / "shared/fuzz/jvm/1"
    crashes = campaign.active_campaign / "crashes"
    crashes.mkdir(parents=True)
    for name in ("crash-a", "timeout-b", "oom-c"):
        (crashes / name).write_bytes(name.encode())
    campaign.retain_inputs()
    saved = json.loads((tmp_path / "results/jvm/inputs.json").read_text())
    assert {item["kind"] for item in saved} == {"crash", "timeout", "oom"}
    assert all((tmp_path / "results/jvm" / item["path"]).read_bytes() == item["name"].encode() for item in saved)
    assert all("reportable" not in item for item in saved)


def test_jvm_raw_summary_counts_distinct_inputs(tmp_path):
    from fbv3 import report
    from fbv3.jvm.evidence import save
    from fbv3.store import Store
    store = Store(tmp_path)
    try:
        store.start_run("java", {"language": "jvm"})
        save(tmp_path / "results/jvm/inputs.json", [
            {"name": "crash-original", "sha256": "a" * 64, "state": "replayed"},
            {"name": "crash-probe", "sha256": "a" * 64, "state": "replayed"},
            {"name": "timeout-slow", "sha256": "b" * 64, "state": "pending"}])
        assert report.summarize(store)["raw_crashes"] == {"total": 2, "pending": 1}
    finally:
        store.close()


def test_jvm_low_score_is_closed_without_spending_a_verifier_session(tmp_path):
    from fbv3.config import Task
    from fbv3.jvm.runner import Campaign
    from fbv3.store import Store
    campaign = Campaign.__new__(Campaign)
    campaign.task = Task.from_dict({"name": "test", "project": "test", "language": "jvm", "stages": []})
    campaign.store = Store(tmp_path)
    try:
        campaign.store.start_run("test", campaign.task.to_dict())
        vid = campaign.store.create_vh("jvm", function_name="org.example.Parser.read", finder_score=.25)
        campaign.verify_hypothesis(vid, {"finder_score": .25}, {}, 0)
        assert campaign.store.vhs("jvm")[0]["status"] == "rejected"
        assert not campaign.store.sessions()
    finally:
        campaign.store.close()


@pytest.mark.parametrize("failure,left,stopped,expected", [
    ("timeout", .5, False, "budget_exhausted"),
    ("timeout", 50, False, "incomplete"),
    ("max_turns", 50, False, "incomplete"),
    ("skipped", 25, False, "budget_exhausted"),
    ("error", 0, False, "incomplete"),
    ("timeout", 0, True, "incomplete"),
    ("short-window", 0, False, "budget_exhausted"),
])
def test_jvm_exploration_retains_partial_hypotheses_at_real_deadline(tmp_path, monkeypatch, failure, left, stopped, expected):
    from threading import Event
    from types import SimpleNamespace
    from fbv3.config import Task
    from fbv3.jvm import runner
    from fbv3.jvm.evidence import save
    from fbv3.runtime.session import SessionResult

    now = [1000.0]
    monkeypatch.setattr(runner.time, "monotonic", lambda: now[0])
    task = Task.from_dict({"name": "test", "project": "test", "language": "jvm", "stages": []})
    subject = runner.Campaign(task, tmp_path, "installed-image", 2000)
    subject.source.mkdir()
    save(tmp_path / "lg/jvm/jvm-runtime.json", {"files": {}})
    build = tmp_path / "build"
    (build / "harness").mkdir(parents=True)
    campaign = tmp_path / "campaign"
    (campaign / "corpus").mkdir(parents=True)
    calls, stop = [], Event()
    deadline = 1035 if failure == "short-window" else 1100
    def run(role, **kwargs):
        calls.append((role, kwargs["min_runtime"]))
        directory = tmp_path / "sessions" / role
        out = directory / "out"
        out.mkdir(parents=True)
        status = "completed"
        if role == "finder":
            (out / "vhs.jsonl").write_text(json.dumps({"function_name": "wrong-name",
                "description": "retained accepted hypothesis", "finder_score": .75}) + "\n")
            now[0] = deadline - left
            if stopped:
                stop.set()
            status = failure
        return SessionResult(role, role, "local", status, error="controlled session result", session_dir=str(directory))
    subject.pool = SimpleNamespace(run=run, stopped=stop)
    before = {"methods": [{"name": "org.example.Parser.read([B)V", "file": "Parser.java", "line": 3, "covered": True}]}
    try:
        subject.explore(recipe(), build, campaign, before, deadline)
        saved = json.loads((tmp_path / "results/jvm-analysis.json").read_text())
        assert saved["status"] == expected
        assert not saved["assessments"]
        hypotheses = subject.store.vhs("jvm")
        if failure == "short-window":
            assert calls == [("seed", 0)] and not hypotheses
        else:
            assert calls == [("seed", 0), ("finder", runner.MIN_FINDER_SECONDS)]
            assert len(hypotheses) == 1 and hypotheses[0]["status"] == "pending_verify"
            assert hypotheses[0]["function_name"] == before["methods"][0]["name"]
            assert saved["hypotheses"] == [hypotheses[0]["id"]]
    finally:
        subject.store.close()


@pytest.mark.parametrize("left,expected", [(600, 90), (40, 40)])
@pytest.mark.parametrize("fuzzer_running", [False, True])
def test_jvm_context_model_uses_session_ceiling_not_worker_share(tmp_path, monkeypatch, left, expected, fuzzer_running):
    from concurrent.futures import Future
    from threading import Event
    from types import SimpleNamespace
    from fbv3.config import Task
    from fbv3.jvm import runner, worker
    from fbv3.jvm.evidence import save
    from fbv3.provenance import source_fingerprint
    from fbv3.runtime.session import SessionResult

    now = 1000.0
    monkeypatch.setattr(runner.time, "monotonic", lambda: now)
    task = Task.from_dict({"name": "test", "project": "test", "language": "jvm", "stages": [],
        "directed": {"context_guidance": True, "duration_seconds": 600,
                     "context_wall_share": .01, "breaker_slice_s": 90}})
    subject = runner.Campaign(task, tmp_path, "installed-image", 2000)
    monkeypatch.setattr(subject, "index_calls", lambda *args: {})
    subject.source.mkdir()
    save(tmp_path / "lg/jvm/jvm-runtime.json", {
        "files": {}, "source_sha256": source_fingerprint(subject.source)})
    build = tmp_path / "build"
    (build / "harness").mkdir(parents=True)
    campaign = subject.ws.path("fuzz/jvm/1")
    (campaign / "corpus").mkdir(parents=True)
    calls, workers, waits = [], [], []
    fuzzing = Future()
    if not fuzzer_running:
        fuzzing.set_result(None)
    class Stop(Event):
        def wait(self, timeout=None):
            assert not self.is_set() and not fuzzing.done()
            assert json.loads((tmp_path / "results/jvm-analysis.json").read_text())["status"] in ("running", "completed")
            waits.append(timeout)
            fuzzing.set_result(None)
            return False
    class MeasurementWorker:
        def __init__(self, ledger, workspace, cfg, deadline, stopped):
            workers.append((cfg.context_wall_share, deadline))
            self.ledger = ledger
        def start(self):
            pass
        def finish(self):
            assert fuzzing.done()
            return self.ledger.summary()
    monkeypatch.setattr(worker, "RuntimeGuidance", MeasurementWorker)
    def run(role, **kwargs):
        calls.append((role, kwargs["deadline"]))
        directory = tmp_path / "sessions" / role
        (directory / "out").mkdir(parents=True)
        return SessionResult(role, role, "local", "completed", session_dir=str(directory))
    subject.pool = SimpleNamespace(run=run, stopped=Stop())
    try:
        subject.explore(recipe(), build, campaign, {"methods": [], "lines": {}}, now + left, fuzzing=fuzzing)
        assert workers == [(.01, now + left)]
        assert waits == ([min(180, left)] if fuzzer_running else [])
        assert next(deadline for role, deadline in calls if role == "breaker") == now + expected
        assert json.loads((tmp_path / "results/jvm-analysis.json").read_text())["status"] == "completed"
    finally:
        subject.store.close()


def test_jvm_turn_limit_keeps_an_accepted_assessment_usable(tmp_path):
    from threading import Event
    from types import SimpleNamespace
    from fbv3.config import Task
    from fbv3.jvm.runner import Campaign
    from fbv3.runtime.session import SessionResult
    subject = Campaign(Task.from_dict({"name": "test", "project": "test", "language": "jvm", "stages": []}),
                       tmp_path, "installed-image", None)
    directory = tmp_path / "sessions/finder"
    (directory / "out").mkdir(parents=True)
    (directory / "out/finder_assessment.json").write_text("{}")
    result = SessionResult("finder", "finder", "local", "max_turns", session_dir=str(directory))
    subject.pool = SimpleNamespace(run=lambda *args, **kwargs: result, stopped=Event())
    try:
        assert subject.session("finder", "inspect source", (), "test") == directory / "out"
    finally:
        subject.store.close()


def test_jvm_analysis_prioritizes_selected_and_reached_methods():
    from fbv3.jvm.runner import rank_methods
    rows = [{"name": name, "covered": covered, "file": name.split(".")[1] + ".java", "line": 1}
            for name, covered in (("p.Other.unreached()V", False), ("p.Parser.helper()V", False),
                                  ("p.Parser.read([B)V", True), ("p.Parser.selected()V", False))]
    ordered = rank_methods(rows, ["p.Parser.selected"])
    assert [r["name"] for r in ordered] == ["p.Parser.selected()V", "p.Parser.read([B)V",
        "p.Parser.helper()V", "p.Other.unreached()V"]


def test_jvm_priority_honors_exact_overloads_and_compiled_source_ranges():
    from fbv3.jvm.runner import rank_frontier, rank_methods
    methods = [{"name": name, "file": file, "line": line, "covered": True}
        for name, file, line in (("p.A.read()V", "A.java", 1), ("p.Z.read(I)V", "Z.java", 10),
                                 ("p.Z.read([B)V", "Z.java", 40))]
    target = "p.Z.read([B)V"
    assert rank_methods(methods, [target])[0]["name"] == target
    def line(number):
        return {"line": number, "instructions_missed": 1, "instructions_covered": 1,
                "branches_missed": 1, "branches_covered": 0}
    measured = {"methods": methods, "lines": {"A.java": [line(1)], "Z.java": [line(10), line(41)]}}
    graph = {"methods": {target: {"name": target, "file": "project/Z.java", "line": 40, "end_line": 45},
        "p.Z.read(I)V": {"name": "p.Z.read(I)V", "file": "project/Z.java", "line": 10, "end_line": 20}}}
    assert [(row["file"], row["line"]) for row in rank_frontier(measured, "project", [target], graph)] == [
        ("project/Z.java", 41), ("project/Z.java", 10), ("project/A.java", 1)]
    assert [row["line"] for row in rank_frontier(measured, "project", ["p.Z.read"], graph)] == [10, 41, 1]
    assert rank_frontier(measured, "project", [target])[0]["file"] == "project/Z.java"
    # A compiled callee's blocker is more useful than another method that
    # merely shares the selected source file.
    helper = "p.Helper.decode(I)I"
    graph["methods"][helper] = {"name": helper, "file": "project/Helper.java", "line": 20, "end_line": 25}
    graph["edges"] = [{"caller": target, "callee": helper, "source": "bytecode"}]
    measured["lines"]["Helper.java"] = [line(22)]
    assert [row["line"] for row in rank_frontier(measured, "project", [target], graph)] == [41, 22, 10, 1]


def test_jvm_mutation_selection_uses_new_reachable_parents_and_repairs():
    from fbv3.jvm.worker import mutation_pair
    class Ledger:
        rows = {
            "seeds": [{"sha256": "unreached", "coverage": {"lines": {}}},
                {"sha256": "reached", "coverage": {"lines": {"Parser.java": [
                    {"line": 7, "instructions_covered": 1}]}}}],
            "contexts": [{"id": "context", "seed_sha256": "unreached",
                "location": {"file": "Parser.java", "line": 7}}],
            "mutators": [{"id": "original", "context_id": "context"},
                {"id": "repair", "context_id": "context", "replaces_mutator_id": "original"}],
            "trials": [{"mutator_id": "repair", "parent_sha256": "unreached", "status": "measured"}]}
        def records(self, kind, *, limit=0):
            return list(self.rows[kind])
        def get(self, kind, identifier):
            return next(x for x in self.rows[kind] if x["id"] == identifier)
    ledger = Ledger()
    assert mutation_pair(ledger) == (ledger.rows["mutators"][1], "reached")
    ledger.rows["trials"].append({"mutator_id": "repair", "parent_sha256": "reached", "status": "measured"})
    assert mutation_pair(ledger) is None


def test_jvm_mutation_selection_stops_unproductive_chains_and_preserves_failed_replacements():
    from fbv3.jvm.worker import mutation_pair
    from fbv3.jvm.mutation_policy import states
    def seed(name, *, covered=False):
        return {"sha256": name, "coverage": {"lines": {"Parser.java": [{"line": 7, "instructions_covered": 1}]},
                "bytecode_branches": {"covered_ids": ["edge"] if covered else []}}}
    class Ledger:
        rows = {"seeds": [seed("original"), seed("independent"), seed("gain"), seed("stagnant"), seed("already", covered=True)],
            "contexts": [{"id": "context", "seed_sha256": "original", "location": {"file": "Parser.java", "line": 7},
                          "branch_goal": {"kind": "jvm_bytecode", "edge_id": "edge"}}],
            "mutators": [{"id": "script", "context_id": "context"}],
            "trials": [{"mutator_id": "script", "parent_sha256": "original", "output_sha256": "gain", "status": "measured", "new_features": 4},
                       {"mutator_id": "script", "parent_sha256": "gain", "output_sha256": "stagnant", "status": "measured", "new_features": 0}]}
        def records(self, kind, *, limit=0): return list(self.rows[kind])
        def get(self, kind, identifier): return next(row for row in self.rows[kind] if row["id"] == identifier)
    ledger = Ledger()
    assert mutation_pair(ledger) == (ledger.rows["mutators"][0], "independent")
    repair = {"id": "repair", "context_id": "context", "replaces_mutator_id": "script"}
    ledger.rows["mutators"].append(repair)
    ledger.rows["trials"].extend({"mutator_id": "repair", "parent_sha256": str(i), "status": "failed"} for i in range(3))
    assert mutation_pair(ledger) == (ledger.rows["mutators"][0], "independent")
    ledger.rows["trials"].extend({"mutator_id": "script", "parent_sha256": str(i), "status": "measured", "new_features": 0}
                                for i in range(15))
    assert states(ledger.rows["mutators"], ledger.rows["trials"])["script"]["consecutive_unproductive"] == 16
    assert mutation_pair(ledger) is None
    assert "sixteen" in states(ledger.rows["mutators"], ledger.rows["trials"])["script"]["reason"]


def test_jvm_unproven_mutators_get_a_bounded_measured_trial_window():
    from fbv3.jvm.mutation_policy import states
    mutators = [{"id": "script"}]
    trials = [{"mutator_id": "script", "status": "measured", "new_features": 0} for _ in range(5)]
    trials.extend({"mutator_id": "script", "status": "failed", "failure_stage": "measurement"}
                  for _ in range(3))
    state = states(mutators, trials)["script"]
    assert state["status"] == "pending" and state["consecutive_unproductive"] == 5
    trials.append({"mutator_id": "script", "status": "measured", "new_features": 0})
    assert states(mutators, trials)["script"]["status"] == "paused"
    trials[-1]["target_branch"] = {"transition": True}
    state = states(mutators, trials)["script"]
    assert state["status"] == "active" and state["consecutive_unproductive"] == 0
    trials.extend({"mutator_id": "script", "status": "measured", "new_features": 0} for _ in range(15))
    assert states(mutators, trials)["script"]["status"] == "active"
    trials.append({"mutator_id": "script", "status": "measured", "new_features": 0})
    assert states(mutators, trials)["script"]["status"] == "paused"


def test_jvm_context_worker_obeys_wall_share_and_deadline(monkeypatch):
    from types import SimpleNamespace
    from fbv3.jvm import worker
    now = [0.0]
    pauses, ticks = [], []
    monkeypatch.setattr(worker.time, "monotonic", lambda: now[0])
    class Stop:
        def is_set(self):
            return False
        def wait(self, seconds):
            pauses.append(seconds)
            now[0] += seconds
            return False
    cfg = SimpleNamespace(context_slice_s=45, context_interval_s=15, context_wall_share=.1)
    subject = worker.RuntimeGuidance(None, None, cfg, 100, Stop())
    subject.stop = Stop()
    def tick():
        ticks.append(now[0])
        assert subject.left() <= 45
        now[0] += 6
    subject.tick = tick
    subject.work()
    assert ticks == [0, 60]
    assert pauses == [54, 34]
    assert subject.seconds == 12 and subject.left() == 0


def test_jvm_context_worker_tolerates_corpus_removal_during_inventory(tmp_path, monkeypatch):
    from threading import Event
    from types import SimpleNamespace
    from fbv3.jvm import worker
    import time
    class DisappearingEntry:
        def stat(self, **kwargs):
            raise FileNotFoundError("Jazzer replaced this corpus file")
    class Scan:
        def __init__(self):
            self.entries = iter([DisappearingEntry()])
        def __next__(self):
            return next(self.entries)
        def close(self):
            pass
    ledger = SimpleNamespace(ctx={"jvm": {"campaign": str(tmp_path)}}, seed_hashes=lambda: set())
    subject = worker.RuntimeGuidance(ledger, None, SimpleNamespace(context_seed_batch=1), time.monotonic() + 60, Event())
    monkeypatch.setattr(worker.os, "scandir", lambda path: Scan())
    subject.sample()
    assert subject.errors == 0


def test_jvm_fault_uses_deepest_cause_and_ignores_driver():
    output = '''== Java Exception: java.lang.RuntimeException: wrapper
 at fuzz.ParserFuzzer.fuzzerTestOneInput(ParserFuzzer.java:8)
Caused by: java.lang.ArrayIndexOutOfBoundsException: Index 4
 at org.example.Parser.read(Parser.java:42)
 at fuzz.ParserFuzzer.fuzzerTestOneInput(ParserFuzzer.java:8)
 at com.code_intelligence.jazzer.driver.FuzzTargetRunner.runOne(FuzzTargetRunner.java:2)
'''
    actual = fault(output, "fuzz.ParserFuzzer")
    assert actual["class"] == "java.lang.ArrayIndexOutOfBoundsException"
    assert actual["frames"] == [["org.example.Parser.read", "Parser.java", 42]]
    assert fault("ERROR: ClassNotFoundException: test", "fuzz.ParserFuzzer") is None


def test_jacoco_counts_only_unambiguous_project_sources(tmp_path):
    source = tmp_path / "source"
    p = source / "src/main/java/org/example/Parser.java"
    p.parent.mkdir(parents=True)
    p.write_text("package org.example; class Parser {}")
    xml = tmp_path / "report.xml"
    xml.write_text('''<report><package name="org/example"><class name="org/example/Parser" sourcefilename="Parser.java">
      <method name="read" desc="([B)V" line="12"><counter type="METHOD" missed="0" covered="1"/></method>
      <counter type="METHOD" missed="2" covered="1"/><counter type="BRANCH" missed="3" covered="4"/>
      </class><class name="org/example/Fuzzer" sourcefilename="Fuzzer.java"><counter type="METHOD" missed="0" covered="99"/></class>
      </package></report>''')
    value = coverage_xml(xml, source)
    assert value["counters"]["METHOD"] == {"covered": 1, "total": 3}
    assert value["counters"]["BRANCH"] == {"covered": 4, "total": 7}
    assert value["methods"][0]["file"] == "src/main/java/org/example/Parser.java"


def test_cli_resolves_jvm_and_rejects_afl():
    from fbv3.cli import build_parser, task_from_args
    parser = build_parser()
    args = ["scan", "https://github.com/OWASP/json-sanitizer.git", "--language", "jvm", "--backend", "local"]
    value = task_from_args(parser.parse_args(args))
    assert value.language == "jvm" and not value.agents.fallback
    with pytest.raises(ConfigError, match="Jazzer"):
        task_from_args(parser.parse_args(args + ["--set", "engine=afl"]))


def test_plain_java_reproducer_matches_jazzer_fault():
    from fbv3.triage import same_fault
    from fbv3.fuzz.signature import compute_signature, source_frames
    trace = " at org.example.Parser.read(Parser.java:42)\n at org.example.Api.parse(Api.java:8)\n"
    jazzer = "== Java Exception: java.lang.ArrayIndexOutOfBoundsException: 4\n" + trace
    plain = 'Exception in thread "main" java.lang.ArrayIndexOutOfBoundsException: 4\n' + trace + " at App.main(App.java:3)\n"
    signature = compute_signature(jazzer)
    expected = {"crash_class": signature.crash_class, "top_frames": signature.frames}
    assert same_fault(expected, plain, 1)
    assert not same_fault(expected, plain.replace("Parser.java:42", "Parser.java:43"), 1)
    assert not same_fault(expected, plain.replace("ArrayIndexOutOfBoundsException", "IllegalArgumentException"), 1)
    assert source_frames(plain)[0] == ["org.example.Parser.read", "Parser.java", 42]


def test_java_adapter_retains_kotlin_fault_and_mangled_method_identity():
    from fbv3.triage import same_fault
    from fbv3.fuzz.signature import compute_signature, source_frames
    from fbv3.policy import _issue_search_term
    trace = " at okio.ByteString$Companion.decodeHex-A1b2(ByteString.kt:262)\n"
    trace += " at okio.ByteString.decodeHex(ByteString.kt:1)\n"
    output = "== Java Exception: java.lang.IllegalArgumentException: bad hex\n" + trace
    signature = compute_signature(output)
    crash = {"crash_class": signature.crash_class, "top_frames": signature.frames}
    plain = 'Exception in thread "main" java.lang.IllegalArgumentException: bad hex\n' + trace
    assert same_fault(crash, plain, 1)
    assert not same_fault(crash, plain.replace("262", "263"), 1)
    assert source_frames(plain)[0] == ["okio.ByteString$Companion.decodeHex-A1b2", "ByteString.kt", 262]
    assert _issue_search_term(crash) == "ByteString.Companion.decodeHex-A1b2"
    assert _issue_search_term({"top_frames": [["okio.internal.-ByteString.decodeHexDigit", "ByteString.kt", 312]]}) == "-ByteString.decodeHexDigit"
    for prefix in ("app//", "okio@3.9.1/", "loader/okio@3.9.1/"):
        assert fault(plain.replace("at okio.", "at " + prefix + "okio.")) == fault(plain)


def test_jvm_reviews_distinguish_checked_exceptions_from_native_memory_faults():
    from fbv3 import prompts
    security, _ = prompts.security_reviewer(project="parser", binary="fbv3-jvm", evidence={"language": "jvm"})
    production, _ = prompts.production_reviewer(project="parser", binary="fbv3-jvm", evidence={"language": "jvm"})
    assert "bounds-check" in security and "actual native-memory violation" in security
    assert "exception handling, isolation, resource limits" in security
    assert "actual byte decoding" in production and "without invoking Jazzer" in production


def test_jvm_resume_binds_source_and_complete_runtime(tmp_path):
    from fbv3.config import Task
    from fbv3.jvm.continuation import prepare
    from fbv3.jvm.evidence import build_script, save
    from fbv3.provenance import source_fingerprint
    source, group = tmp_path / "source", tmp_path / "lg/jvm"
    source.mkdir()
    (source / "Parser.java").write_text("class Parser {}")
    runtime = group / "out/address"
    runtime.mkdir(parents=True)
    (runtime / "fbv3-jvm").write_text("launcher")
    harness = group / "harness" / recipe()["harness_path"]
    harness.parent.mkdir(parents=True)
    harness.write_text(recipe()["harness_code"])
    (group / "build.sh").write_text(build_script(recipe()))
    save(group / "jvm-build.json", recipe())
    save(group / "jvm-runtime.json", {"recipe": recipe(), "source_sha256": source_fingerprint(source),
         "image": "sha256:123", "files": bundle_manifest(runtime)})
    row = {"id": "parent", "task": json.dumps(Task(name="test", project="test", language="jvm",
           source_dir=str(source), stages=("integrate", "directed")).to_dict())}
    task = prepare(tmp_path, row, output=str(tmp_path.parent / (tmp_path.name + "-next")))
    assert task.jvm.initial_runtime == str(group)
    assert task.jvm.image == "sha256:123"
    restarted = prepare(tmp_path, row, restart=True, output=str(tmp_path.parent / (tmp_path.name + "-restart")))
    assert restarted.parent_run_dir == str(tmp_path) and not restarted.jvm.initial_runtime
    harness.write_text("changed source")
    with pytest.raises(ConfigError, match="changed"):
        prepare(tmp_path, row)
    harness.write_text(recipe()["harness_code"])
    (runtime / "fbv3-jvm").write_text("changed")
    with pytest.raises(ConfigError, match="changed"):
        prepare(tmp_path, row)


def test_java_exception_filters_need_a_public_contract(tmp_path):
    from fbv3.jvm.contracts import inventory, validate_filters
    source = tmp_path / "source"
    public = source / "src/main/java/p/Parser.java"
    public.parent.mkdir(parents=True)
    public.write_text("package p;\npublic class Parser {\n/** @throws ParseException for malformed input. */\n"
                      "public void parse() throws ParseException {}\n}\n")
    test = source / "src/test/java/p/ParserTest.java"
    test.parent.mkdir(parents=True)
    test.write_text("// A historical test expects ArrayIndexOutOfBoundsException.\n")
    catches = inventory("8\tp.ParseException\n")
    value = {"expected_exceptions": [{"exception": "ParseException", "reason": "malformed input",
        "citations": ["/src/project/src/main/java/p/Parser.java:3-4"]}]}
    proof = {("src/main/java/p/Parser.java", "ParseException"):
             [{"start": 3, "end": 3, "kind": "javadoc_throws"}]}
    assert validate_filters(value, catches, source, "project", public_inventory=proof)[0]["line"] == 8
    with pytest.raises(ConfigError, match="public API contract"):
        validate_filters(value, catches, source, "project")
    with pytest.raises(ConfigError, match="without a source-backed"):
        validate_filters({}, catches, source, "project")
    value["expected_exceptions"] = [{"exception": "ArrayIndexOutOfBoundsException", "reason": "test expects it",
        "citations": ["/src/project/src/test/java/p/ParserTest.java:1"]}]
    with pytest.raises(ConfigError, match="public API contract"):
        validate_filters(value, inventory("12\tArrayIndexOutOfBoundsException\n"), source, "project")


def test_jvm_build_mcp_contract_rejects_decorated_citations_before_submission(tmp_path, monkeypatch):
    import asyncio
    from fastmcp import Client, FastMCP
    from jsonschema import ValidationError, validate
    from fbv3.tools import server
    session = tmp_path / "session"
    session.mkdir()
    monkeypatch.setattr(server, "CTX", {"session_dir": str(session)})
    api = FastMCP("jvm-build-schema-test")
    api.tool(server.submit_jvm_build)
    good = {**recipe(), "expected_exceptions": [{"exception": "p.ParseException",
        "reason": "documented malformed-input rejection", "citations": ["project/Parser.java:3-4"]}]}
    async def exercise():
        async with Client(api) as client:
            schema = (await client.list_tools())[0].input_schema
            validate(good, schema)
            bad = {**good, "expected_exceptions": [{**good["expected_exceptions"][0],
                "citations": ["project/Parser.java:3-4 (public API)"]}]}
            with pytest.raises(ValidationError):
                validate(bad, schema)
            assert not (session / "out/jvm-build.json").exists()
            result = await client.call_tool("submit_jvm_build", good)
            assert result.structured_content["ok"]
    asyncio.run(exercise())
    assert json.loads((session / "out/jvm-build.json").read_text())["expected_exceptions"] == good["expected_exceptions"]
    assert json.loads((session / "out/jvm-build.json").read_text())["source_languages"] == ["java", "kotlin"]
    assert json.loads((session / "out/jvm-build.json").read_text())["source_mapping"] == "package-v2"
    row = json.loads((session / "mcp_calls.jsonl").read_text().splitlines()[-1])
    assert row["args"]["expected_exceptions"] == good["expected_exceptions"]


def test_jvm_container_uses_valid_writable_mount_mode(tmp_path, monkeypatch):
    from types import SimpleNamespace
    from fbv3.jvm.runner import Campaign
    from fbv3.sandbox import docker
    campaign = object.__new__(Campaign)
    campaign.task = SimpleNamespace(directed=SimpleNamespace(fuzzer_memory_mb=1024, fuzzer_cpus=1))
    campaign.run_id, campaign.image = "test", "installed-image"
    campaign.pool = SimpleNamespace(stopped=None)
    campaign.timeout = lambda value: value
    commands = []
    monkeypatch.setattr(docker, "run_container", lambda cmd, **kw: commands.append(cmd))
    campaign.container(["true"], [(tmp_path, "/work", "")], timeout=10)
    assert any("target=/work" in item and "readonly" not in item for item in commands[0])


@pytest.mark.parametrize("role,tool,artifact", [
    ("integrator", "submit_jvm_build", "jvm-build.json"),
    ("integrator", "submit_jvm_build_file", "jvm-build.json"),
    ("reviewer", "submit_jvm_review", "jvm-review.json"),
    ("finder", "submit_jvm_assessment", "finder_assessment.json"),
    ("poc", "submit_report", "report.md"),
])
def test_local_jvm_sessions_finish_only_on_accepted_artifacts(tmp_path, role, tool, artifact):
    from fbv3.runtime.local_worker import accepted_submission
    (tmp_path / "out").mkdir()
    assert not accepted_submission(role, tool, '{"ok":true}', tmp_path, language="jvm")
    (tmp_path / "out" / artifact).write_text("{}")
    assert accepted_submission(role, tool, '{"ok":true}', tmp_path, language="jvm")
    assert not accepted_submission(role, tool, '{"ok":false}', tmp_path, language="jvm")
    assert not accepted_submission(role, tool, '{"ok":true}', tmp_path, language="c")


def test_jacoco_guidance_never_invents_branch_sides():
    from fbv3.jvm.guidance import features
    value = features({"covered_methods": ["Parser.read([B)V"], "lines": {"Parser.java": [
        {"line": 9, "instructions_covered": 2, "branches_covered": 1}]}})
    decoded = [json.loads(item) for item in value]
    assert ["branch-count", "Parser.java", 9, 1] in decoded
    assert not any(item[0] in ("branch", "true", "false") for item in decoded)


def test_small_jvm_heap_leaves_space_for_instrumentation():
    from fbv3.jvm.evidence import vm_options
    assert "-Xmx128m" in vm_options(512, 1)
    assert r"-XX\:+UseSerialGC" in vm_options(512, 1)
    assert r"-XX\:ActiveProcessorCount=2" in vm_options(2048, 1.5)


def test_java_analysis_can_distinguish_public_overloads(tmp_path):
    from fbv3.program_analysis import validate
    (tmp_path / "Parser.java").write_text("package org.example;\npublic class Parser {\n"
        " public static void parse(String value) {}\n public static void parse(String value, int limit) {}\n}\n")
    def candidate(symbol, line):
        return {"function": symbol, "description": "Parse text", "input": "caller text",
            "call_path": "public parse method", "prerequisites": "valid String", "selection_reason": "public input API",
            "citations": [f"Parser.java:{line}"], "public_contract": {"description": "Public parser overload",
                "citations": [f"Parser.java:{line}"]}}
    value = {"overview": "Java parser", "build_notes": "javac -g Parser.java",
        "components": [{"name": "parser", "responsibility": "parse text", "citations": ["Parser.java:2"]}],
        "input_surfaces": [{"name": "parse", "input": "text", "trust_boundary": "caller text", "citations": ["Parser.java:3"]}],
        "candidates": [candidate("org.example.Parser.parse(java.lang.String)", 3),
                       candidate("org.example.Parser.parse(java.lang.String, int)", 4)]}
    result = validate(value, tmp_path, 2, language="jvm", require_public_contract=True)
    assert len({c["function"] for c in result["candidates"]}) == 2


def test_jvm_exploration_keeps_measuring_and_analyses_methods_the_fuzzer_reaches_later(tmp_path, monkeypatch):
    from concurrent.futures import Future
    from threading import Event
    from types import SimpleNamespace
    from fbv3.config import Task
    from fbv3.jvm import runner
    from fbv3.jvm.evidence import save
    from fbv3.runtime.session import SessionResult

    now = 1000.0
    monkeypatch.setattr(runner.time, "monotonic", lambda: now)
    task = Task.from_dict({"name": "test", "project": "test", "language": "jvm", "stages": []})
    subject = runner.Campaign(task, tmp_path, "installed-image", 5000)
    subject.source.mkdir()
    save(tmp_path / "lg/jvm/jvm-runtime.json", {"files": {}})
    build = tmp_path / "build"
    (build / "harness").mkdir(parents=True)
    campaign = tmp_path / "campaign"
    (campaign / "corpus").mkdir(parents=True)
    def method(name):
        return {"name": name, "file": "P.java", "line": 3, "covered": True}
    reached = [method("p.P.first()V")]
    measured = []
    monkeypatch.setattr(subject, "coverage", lambda *args: measured.append(len(reached)) or {"methods": list(reached)})
    monkeypatch.setattr(runner, "processing_metrics", lambda *args: {})
    fuzzing = Future()
    waits = []
    class Stop(Event):
        def wait(self, timeout=None):
            waits.append(timeout)
            if len(waits) == 1:
                reached.append(method("p.P.second()V"))  # the fuzzer opens new ground
            if len(waits) == 3:
                fuzzing.set_result(None)
            return False
    analysed = []
    def run(role, **kwargs):
        directory = tmp_path / "sessions" / (role + str(len(analysed)))
        out = directory / "out"
        out.mkdir(parents=True)
        if role == "finder":
            analysed.append(kwargs["ctx"]["function"]["name"])
            save(out / "finder_assessment.json", {"status": "complete", "evidence": "reviewed",
                "citations": ["test/P.java:3"], "remaining": ""})
        return SessionResult(role, role, "local", "completed", session_dir=str(directory))
    subject.pool = SimpleNamespace(run=run, stopped=Stop())
    try:
        subject.explore(recipe(), build, campaign, {"methods": list(reached)}, now + 3000, fuzzing=fuzzing)
        assert analysed == ["p.P.first()V", "p.P.second()V"]
        assert measured == [2, 2]
        assert waits[:3] == [180, 180, 180]
        saved = json.loads((tmp_path / "results/jvm-analysis.json").read_text())
        assert saved["queued"] == 2 and saved["status"] == "completed"
    finally:
        subject.store.close()
