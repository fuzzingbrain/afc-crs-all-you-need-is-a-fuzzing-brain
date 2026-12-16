import json
import threading
from types import SimpleNamespace

import pytest

from fbv3 import program_analysis as analysis
from fbv3.config import Task, Target
from fbv3.sandbox.workspace import Workspace
from fbv3.store import Store
from fbv3.tools import server


def submission():
    return {"overview": "A small public library with a byte-counting API.",
        "components": [{"name": "parser", "responsibility": "consume bytes", "citations": ["api.h:1"]}],
        "input_surfaces": [{"name": "library API", "input": "byte buffer and length", "trust_boundary": "caller-provided input", "citations": ["api.h:1"]}],
        "build_notes": "Compile api.c with sanitizer flags.", "existing_fuzzers": [],
        "candidates": [{"function": "parse_bytes", "description": "Exercise the byte parser.", "input": "bytes",
            "call_path": "parse_bytes reads the buffer", "prerequisites": "valid buffer and length",
            "selection_reason": "public API with direct input access", "citations": ["/src/api.h:1"],
            "public_contract": {"description": "The public header exposes the byte parser to callers.",
                                "citations": ["/src/api.h:1"]}}]}


def source(root):
    root.mkdir(parents=True, exist_ok=True)
    (root / "api.h").write_text("int parse_bytes(const char *data, unsigned size);\n")
    (root / "api.c").write_text("int parse_bytes(const char *data, unsigned size) { return size; }\n")
    return root


def test_analysis_requires_real_source_evidence_and_respects_candidate_limit(tmp_path):
    src = source(tmp_path / "src")
    data = analysis.validate(submission(), src, 2)
    assert data["candidates"][0]["citations"] == ["api.h:1"]
    assert analysis.targets({"analysis": data}, 1)[0].function == "parse_bytes"
    for citation in ("../outside.c:1", "api.h:90", "api.h:1-300"):
        bad = submission()
        bad["candidates"][0]["citations"] = [citation]
        with pytest.raises(ValueError):
            analysis.validate(bad, src, 2)
    bad = submission()
    bad["candidates"][0]["function"] = "invented_api"
    with pytest.raises(ValueError, match="cite a declaration"):
        analysis.validate(bad, src, 2)
    bad["candidates"][0]["function"] = "parse_bytes (api.c)"
    with pytest.raises(ValueError, match="exact source symbol"):
        analysis.validate(bad, src, 2)
    bad = submission()
    bad["candidates"] *= 2
    with pytest.raises(ValueError, match="between 1 and 1"):
        analysis.validate(bad, src, 1)


def test_inventory_counts_whole_tree_but_bounds_model_input(tmp_path):
    src = source(tmp_path / "src")
    (src / "module").mkdir()
    (src / "module/README.md").write_text("API documentation")
    (src / ".git").mkdir()
    (src / ".git/secret").write_text("not part of source")
    result = analysis.inventory(src, 1)
    assert result["total_files"] == 3 and result["directory_counts"] == {".": 2, "module": 1}
    assert len(result["listed_files"]) == 1 and result["list_truncated"]


def test_internal_helper_cannot_borrow_the_public_wrappers_contract(tmp_path):
    src = source(tmp_path / "src")
    (src / "api.h").write_text("/* Supported byte-buffer API. */\n"
        "int parse_bytes(const char *data, unsigned size);\n" + "\n" * 12 +
        "/* Implementation detail: requires a validated buffer. */\n"
        "int unchecked_parse(const char *data, unsigned size);\n")
    value = submission()
    candidate = value["candidates"][0]
    candidate.update(function="unchecked_parse", citations=["api.h:16"])
    with pytest.raises(ValueError, match="public_contract must cite"):
        analysis.validate(value, src, 2, require_public_contract=True)
    del candidate["public_contract"]
    with pytest.raises(ValueError, match="public_contract needs"):
        analysis.validate(value, src, 2, require_public_contract=True)
    # Historical analysis remains inspectable; a fresh tool submission must
    # supply the stronger evidence before a new automatic selection is saved.
    assert analysis.validate(value, src, 2)["candidates"][0]["function"] == "unchecked_parse"
    candidate.update(function="parse_bytes", citations=["api.h:2"],
                     public_contract={"description": "The documented byte-buffer API validates the input.",
                                      "citations": ["api.h:1-2"]})
    result = analysis.validate(value, src, 2, require_public_contract=True)
    assert "Public API contract:" in analysis.targets({"analysis": result}, 1)[0].description


def test_ordered_call_path_from_a_real_analysis_shape_is_retained(tmp_path):
    src = source(tmp_path / "src")
    value = submission()
    value["candidates"][0]["call_path"] = ["create parser", "parse_bytes", "release parser"]
    result = analysis.validate(value, src, 2, require_public_contract=True)
    assert result["candidates"][0]["call_path"] == "create parser -> parse_bytes -> release parser"
    assert "Call path: create parser -> parse_bytes -> release parser" in analysis.targets({"analysis": result}, 1)[0].description
    value["candidates"][0]["call_path"] = ["parse_bytes", {"unverified": "nested object"}]
    with pytest.raises(ValueError, match="call_path is required"):
        analysis.validate(value, src, 2, require_public_contract=True)


def test_an_explicitly_private_helper_is_kept_as_evidence_not_selected(tmp_path):
    import copy
    src = source(tmp_path / "src")
    (src / "api.h").write_text("int parse_bytes(const char *data, unsigned size);\n"
                              "static int parse_internal(const char *data) { return 0; }\n")
    value = submission()
    helper = copy.deepcopy(value["candidates"][0])
    helper.update(function="parse_internal", citations=["api.h:2"],
                  public_contract={"description": "Not a public contract: static internal helper.", "citations": ["api.h:2"]},
                  selection_reason="Included for completeness, but it must not be a fuzz entry.")
    value["candidates"].insert(0, helper)
    valid = analysis.validate(value, src, 2, require_public_contract=True)
    assert [c["function"] for c in valid["candidates"]] == ["parse_bytes"]
    assert valid["candidates"][0]["rank"] == 1
    assert valid["excluded_candidates"][0]["function"] == "parse_internal"
    assert analysis.validate(valid, src, 2, require_public_contract=True) == valid
    assert analysis.targets({"analysis": valid}, 1)[0].function == "parse_bytes"


def test_source_cited_api_constraints_follow_the_selected_entry(tmp_path):
    src = source(tmp_path / "src")
    (src / "api.h").write_text("int parse_bytes(const char *data, unsigned size);\n/* Modes A and B cannot be combined. */\n")
    value = submission()
    value["candidates"][0]["api_constraints"] = [{"constraint": "Choose mode A or mode B, never both.",
                                                 "citations": ["/src/api.h:2"]}]
    valid = analysis.validate(value, src, 2)
    target = analysis.targets({"analysis": valid}, 1)[0]
    assert "API constraint: Choose mode A or mode B, never both. (api.h:2)" in target.description
    value["candidates"][0]["api_constraints"][0]["citations"] = ["missing.h:2"]
    with pytest.raises(ValueError, match="citation"):
        analysis.validate(value, src, 2)
    value["candidates"][0]["api_constraints"] = [{"constraint": "", "citations": ["api.h:2"]}]
    with pytest.raises(ValueError, match="constraint is required"):
        analysis.validate(value, src, 2)


def test_reused_api_research_requires_exact_source_and_valid_citations(tmp_path):
    from fbv3.provenance import source_fingerprint
    src = source(tmp_path / "src")
    value = submission()
    value["candidates"][0]["api_constraints"] = [{"constraint": "The input buffer must cover its advertised length.",
                                                   "citations": ["api.h:1"]}]
    path = tmp_path / "run/results/program/analysis.json"
    path.parent.mkdir(parents=True)
    saved = {"status": "completed", "analysis": value,
             "source_version": {"source_content_sha256": source_fingerprint(src)}}
    path.write_text(json.dumps(saved))
    research = analysis.research_for_target(tmp_path / "run", src, "parse_bytes")
    assert "advertised length" in research and "api.h:1" in research
    assert not analysis.research_for_target(tmp_path / "run", src, "other_function")
    (src / "api.c").write_text("int changed(void) { return 1; }\n")
    assert not analysis.research_for_target(tmp_path / "run", src, "parse_bytes")
    saved["source_version"]["source_content_sha256"] = source_fingerprint(src)
    value["candidates"][0]["api_constraints"][0]["citations"] = ["missing.h:1"]
    path.write_text(json.dumps(saved))
    assert not analysis.research_for_target(tmp_path / "run", src, "parse_bytes")


def test_cpp_operator_candidate_accepts_the_declarations_source_spacing(tmp_path):
    src = source(tmp_path / "src")
    (src / "api.h").write_text("struct Stream { Stream& operator <<(unsigned value); };\n")
    data = submission()
    data["candidates"][0]["function"] = "Stream::operator<<"
    result = analysis.validate(data, src, 2)
    assert result["candidates"][0]["function"] == "Stream::operator<<"


def test_inventory_represents_later_modules_before_filling_the_limit(tmp_path):
    src = source(tmp_path / "src")
    for directory in ("aaa_vendor", "parser", "public"):
        (src / directory).mkdir()
    for number in range(20):
        (src / "aaa_vendor" / f"part{number}.c").write_text("/* vendor */\n")
    (src / "parser/read.c").write_text("int parse(void);\n")
    (src / "public/api.h").write_text("int public_api(void);\n")
    (src / "notes.txt").write_text("non-source text")
    result = analysis.inventory(src, 4)
    assert result["total_files"] == 25 and result["relevant_files"] == 24
    assert {name.split('/')[0] for name in result["listed_files"] if '/' in name} == {"aaa_vendor", "parser", "public"}
    assert len(result["listed_files"]) == 4 and result["list_truncated"]
    complete = analysis.inventory(src, 100)
    assert not complete["list_truncated"] and "notes.txt" not in complete["listed_files"]


def test_target_selection_preserves_user_priority_and_small_profile_limit(tmp_path):
    src = source(tmp_path / "src")
    result = {"analysis": analysis.validate(submission(), src, 2)}
    task = Task.from_dict({"name": "p", "project": "p", "source_dir": str(src), "stages": ["analysis"],
                          "resource_profile": "small"})
    chosen = analysis.select(task, result, tmp_path / "run")
    assert len(chosen) == 1 and "API prerequisites:" in chosen[0].description
    task.targets = [Target("explicit_api", description="User's selected API")]
    assert analysis.select(task, result, tmp_path / "run")[0].function == "explicit_api"
    saved = json.loads((tmp_path / "run/results/program/selection.json").read_text())
    assert saved["source"] == "user_requested" and saved["max_targets"] == 1


def test_language_detection_uses_the_selected_entry_before_source_fallback(tmp_path):
    src = source(tmp_path / "src")
    (src / "tests").mkdir()
    (src / "tests/example.cpp").write_text("// optional C++ test\n")
    assert analysis.resolve_language(src)["language"] == "c"
    (src / "parser.cpp").write_text("// core C++ source\n")
    assert analysis.resolve_language(src)["language"] == "c++"
    data = submission()
    data["language"] = "c++"
    data["candidates"][0]["language"] = "c"
    result = {"analysis": analysis.validate(data, src, 2)}
    selected = analysis.resolve_language(src, result=result, selected=[Target("parse_bytes")])
    assert selected["language"] == "c" and selected["reason"] == "selected_entry_analysis"
    assert analysis.resolve_language(src, result=result)["language"] == "c++"
    data["candidates"][0]["language"] = "rust"
    with pytest.raises(ValueError, match="language must be"):
        analysis.validate(data, src, 2)


def test_mixed_selected_entries_use_a_cpp_capable_harness_toolchain(tmp_path):
    result = {"analysis": {"candidates": [
        {"function": "parse_c", "language": "c", "citations": ["api.h:1"]},
        {"function": "ns::parse", "language": "c++", "citations": ["api.hpp:2"]}]}}
    decision = analysis.resolve_language(tmp_path, result=result, selected=[Target("parse_c"), Target("ns::parse")])
    assert decision == {"language": "c++", "reason": "selected_entry_analysis",
                        "evidence": ["api.h:1", "api.hpp:2"]}


def test_resolved_language_is_persisted_for_builds_and_continuations(tmp_path):
    from fbv3.run import Runner
    src = source(tmp_path / "src")
    task = Task.from_dict({"name": "p", "project": "p", "source_dir": str(src), "language": "auto", "stages": ["analysis"]})
    runner = Runner(task, out_dir=tmp_path / "run")
    try:
        runner.run_id = runner.store.start_run(task.name, task.to_dict())
        runner._resolve_language(src, result={"analysis": {"language": "c++"}})
        assert task.language == "c++" and json.loads(runner.store.run()["task"])["language"] == "c++"
        saved = json.loads((runner.run_dir / "results/program/language.json").read_text())
        assert saved == {"requested": "auto", "language": "c++", "reason": "whole_program_analysis", "evidence": []}
    finally:
        runner.store.close()


def test_analysis_stage_retries_invalid_citations_and_saves_ranked_context(tmp_path):
    root = tmp_path / "run"
    ws = Workspace(root / "shared", run_id="run").layout()
    source(ws.path("src"))
    ws.container = "test"
    task = Task.from_dict({"name": "p", "project": "p", "source_dir": str(ws.path("src")), "stages": ["analysis"],
                          "discovery": {"max_targets": 1}})
    store = Store(root)
    store.start_run("p", task.to_dict())
    class Pool:
        deadline = None
        stopped = threading.Event()
        calls = []
        def run(self, role, **kwargs):
            self.calls.append(kwargs)
            value = submission()
            value["candidates"][0]["api_constraints"] = [{"constraint": "Keep the buffer alive for the call.",
                                                         "citations": ["api.h:1"]}]
            if len(self.calls) == 1:
                value["candidates"][0]["citations"] = ["api.h:99"]
            out = root / f"attempt-{len(self.calls)}"
            out.mkdir()
            (out / "program_analysis.json").write_text(json.dumps(value))
            return SimpleNamespace(session_id=str(len(self.calls)), out_dir=out, status="completed")
    pool = Pool()
    result = analysis.run(task, store, pool, ws, run_id=store.run_id, run_dir=root)
    assert result["status"] == "completed" and len(pool.calls) == 2
    assert pool.calls[0]["deadline"] == pool.calls[1]["deadline"]
    assert "previous submission" in pool.calls[1]["task"]
    assert "parse_bytes" in analysis.context(root)
    assert (root / "results/program/program.md").is_file()
    saved_report = (root / "results/program/program.md").read_text()
    assert "## Components" in saved_report and "Trust boundary: caller-provided input" in saved_report
    assert "## Build notes" in saved_report and "## Ranked entry points" in saved_report
    assert "API constraint: Keep the buffer alive for the call. (api.h:1)" in saved_report
    assert (root / "results/program/inventory.json").is_file()
    store.close()


def test_restart_reuses_validated_analysis_without_an_agent_session(tmp_path):
    from fbv3.provenance import source_fingerprint
    root = tmp_path / "run"
    ws = Workspace(root / "shared", run_id="run").layout()
    src = source(ws.path("src"))
    prior = tmp_path / "old-analysis.json"
    digest = source_fingerprint(src)
    prior.write_text(json.dumps({"status": "completed", "analysis": submission(),
        "source_version": {"source_content_sha256": digest}}))
    task = Task.from_dict({"name": "p", "project": "p", "source_dir": str(src), "stages": ["analysis"],
                          "analysis": {"initial_analysis": str(prior)}})
    class Pool:
        deadline = None
        stopped = threading.Event()
        def run(self, *args, **kwargs):
            pytest.fail("reusing the exact completed analysis must not start an agent")
    store = Store(root)
    store.start_run("p", task.to_dict())
    result = analysis.run(task, store, Pool(), ws, run_id=store.run_id, run_dir=root)
    assert result["status"] == "completed" and not result["sessions"]
    assert result["reused_from"] == str(prior)
    assert result["source_version"]["source_content_sha256"] == digest
    assert "parse_bytes" in (root / "results/program/program.md").read_text()
    assert (root / "results/program/inventory.json").is_file()
    store.close()


@pytest.mark.parametrize("change", ["source", "digest", "citation", "contract", "status", "target", "disabled"])
def test_restart_analysis_does_not_reuse_changed_or_unverified_context(tmp_path, change):
    from fbv3.provenance import source_fingerprint
    src = source(tmp_path / "src")
    digest = source_fingerprint(src)
    prior = tmp_path / "old-analysis.json"
    value = {"status": "completed", "analysis": submission(),
             "source_version": {"source_content_sha256": digest}}
    task = Task.from_dict({"name": "p", "project": "p", "source_dir": str(src), "stages": ["analysis"],
                          "analysis": {"initial_analysis": str(prior)}})
    if change == "source":
        (src / "api.c").write_text("int changed(void) { return 1; }\n")
    elif change == "digest":
        value["source_version"]["source_content_sha256"] = "0" * 64
    elif change == "citation":
        value["analysis"]["candidates"][0]["citations"] = ["missing.h:1"]
    elif change == "contract":
        del value["analysis"]["candidates"][0]["public_contract"]
    elif change == "status":
        value["status"] = "incomplete"
    elif change == "target":
        task.targets = [Target("another_entry")]
    else:
        task.analysis.reuse_completed_analysis = False
    prior.write_text(json.dumps(value))
    assert not analysis._initial_analysis(task, src, digest)


def test_analysis_tool_rejects_bad_evidence_before_saving(tmp_path, monkeypatch):
    ws = tmp_path / "ws"
    source(ws / "src")
    session = ws / "sessions/a"
    (session / "out").mkdir(parents=True)
    monkeypatch.setattr(server, "CTX", {"ws_root": str(ws), "session_dir": str(session), "session_id": "a"})
    bad = submission()
    bad["input_surfaces"] = []
    assert not server.submit_program_analysis(bad)["ok"]
    assert not (session / "out/program_analysis.json").exists()
    assert server.submit_program_analysis(submission())["ok"]
    assert json.loads((session / "out/program_analysis.json").read_text())["candidates"][0]["function"] == "parse_bytes"


def test_analysis_mcp_schema_names_required_fields_and_keeps_structured_audit(tmp_path, monkeypatch):
    import asyncio
    from fastmcp import Client, FastMCP
    from jsonschema import ValidationError, validate
    ws = tmp_path / "ws"
    source(ws / "src")
    session = ws / "sessions/a"
    (session / "out").mkdir(parents=True)
    monkeypatch.setattr(server, "CTX", {"ws_root": str(ws), "session_dir": str(session), "session_id": "a"})
    api = FastMCP("analysis-schema-test")
    api.tool(server.submit_program_analysis)
    async def exercise():
        async with Client(api) as client:
            schema = (await client.list_tools())[0].input_schema
            good = {"analysis": submission()}
            validate(good, schema)
            bad = submission()
            bad["ranked_candidates"] = bad.pop("candidates")
            with pytest.raises(ValidationError):
                validate({"analysis": bad}, schema)
            bad = submission()
            bad["candidates"][0]["citations"] = ["api.h:1 (public API)"]
            with pytest.raises(ValidationError):
                validate({"analysis": bad}, schema)
            bad = submission()
            bad["excluded_candidates"] = [{"function": "internal", "reason": "not public"}]
            with pytest.raises(ValidationError):
                validate({"analysis": bad}, schema)
            result = await client.call_tool("submit_program_analysis", good)
            assert result.structured_content["ok"]
    asyncio.run(exercise())
    row = json.loads((session / "mcp_calls.jsonl").read_text().splitlines()[-1])
    assert row["args"]["analysis"]["candidates"][0]["function"] == "parse_bytes"


def _many_functions(root, names):
    root.mkdir(parents=True, exist_ok=True)
    (root / "api.h").write_text("".join(f"int {name}(const char *data, unsigned size);\n" for name in names))
    return root


def _candidate(name, entries=()):
    value = submission()["candidates"][0]
    value.update(function=name, call_path=f"{name} reads the buffer", entries=list(entries),
                 public_contract={"description": f"The public header exposes {name} to callers.",
                                  "citations": ["/src/api.h:%d" % (NAMES.index(name) + 1)]},
                 citations=["/src/api.h:%d" % (NAMES.index(name) + 1)])
    return value


NAMES = ["parse_bytes", "decode_frame", "read_header", "scan_table"]


def _picker_run(tmp_path, monkeypatch, max_targets, script):
    """Run the analysis stage with a pool that drives the real submit tools, one script step per session."""
    root = tmp_path / "run"
    ws = Workspace(root / "shared", run_id="run").layout()
    _many_functions(ws.path("src"), NAMES)
    ws.container = "test"
    task = Task.from_dict({"name": "p", "project": "p", "source_dir": str(ws.path("src")), "stages": ["analysis"],
                          "discovery": {"max_targets": max_targets}})
    store = Store(root)
    store.start_run("p", task.to_dict())
    class Pool:
        deadline = None
        stopped = threading.Event()
        def __init__(self):
            self.calls = []
        def run(self, role, **kwargs):
            number = len(self.calls)
            self.calls.append(kwargs)
            session = tmp_path / f"session-{number}"
            (session / "out").mkdir(parents=True)
            monkeypatch.setattr(server, "CTX", {"ws_root": str(ws.root), "session_dir": str(session), "language": "c"})
            script[number](server)
            return SimpleNamespace(session_id=str(number + 1), out_dir=session / "out", status="completed")
    pool = Pool()
    result = analysis.run(task, store, pool, ws, run_id=store.run_id, run_dir=root)
    return result, pool, ws, store


def test_each_further_entry_point_is_picked_in_its_own_session(tmp_path, monkeypatch):
    first = submission()
    first["candidates"] = [_candidate("parse_bytes")]
    def analyse(srv):
        assert srv.submit_program_analysis(first)["ok"]
    def pick(name):
        return lambda srv: srv.submit_program_candidate(_candidate(name))["ok"] or pytest.fail("rejected")
    result, pool, ws, store = _picker_run(tmp_path, monkeypatch, 3, [analyse, pick("decode_frame"), pick("read_header")])
    assert [item["function"] for item in result["analysis"]["candidates"]] == ["parse_bytes", "decode_frame", "read_header"]
    assert [item["rank"] for item in result["analysis"]["candidates"]] == [1, 2, 3]
    assert len(pool.calls) == 3 and len(result["sessions"]) == 3
    assert pool.calls[1]["tools"] == ("exec", "submit_program_candidate")
    # the next round is told what is already chosen, and the saved base carries the whole-program analysis
    assert "- parse_bytes" in pool.calls[1]["task"] and "- decode_frame" in pool.calls[2]["task"]
    base = json.loads(ws.path("state/program-analysis-base.json").read_text())
    assert base["overview"] and set(base["taken"]) == {"parse_bytes", "decode_frame"}
    saved = json.loads((tmp_path / "run/results/program/analysis.json").read_text())
    assert len(saved["analysis"]["candidates"]) == 3
    store.close()


def test_the_picker_stops_when_a_session_reports_nothing_left(tmp_path, monkeypatch):
    first = submission()
    first["candidates"] = [_candidate("parse_bytes")]
    reason = "Every remaining exported function is an internal helper reached only through parse_bytes."
    result, pool, ws, store = _picker_run(tmp_path, monkeypatch, 4, [
        lambda srv: srv.submit_program_analysis(first),
        lambda srv: srv.submit_program_candidate(None, reason)])
    assert len(result["analysis"]["candidates"]) == 1 and len(pool.calls) == 2
    assert result["status"] == "completed"
    store.close()


def test_the_picker_gives_up_after_two_rounds_without_a_new_entry_point(tmp_path, monkeypatch):
    first = submission()
    first["candidates"] = [_candidate("parse_bytes")]
    result, pool, ws, store = _picker_run(tmp_path, monkeypatch, 4, [
        lambda srv: srv.submit_program_analysis(first), lambda srv: None, lambda srv: None, lambda srv: None])
    assert len(pool.calls) == 3 and len(result["analysis"]["candidates"]) == 1
    assert result["status"] == "completed"
    store.close()


def test_the_candidate_tool_rejects_overlap_duplicates_and_weak_exhaustion(tmp_path, monkeypatch):
    ws = tmp_path / "ws"
    _many_functions(ws / "src", NAMES)
    session = ws / "sessions/a"
    (session / "out").mkdir(parents=True)
    monkeypatch.setattr(server, "CTX", {"ws_root": str(ws), "session_dir": str(session), "language": "c"})
    base = {key: value for key, value in submission().items() if key != "candidates"}
    (ws / "state").mkdir()
    (ws / "state/program-analysis-base.json").write_text(json.dumps({
        **base, "taken": {"parse_bytes": ["parse_bytes", "shared_entry"]}}))
    assert not server.submit_program_candidate(_candidate("parse_bytes"))["ok"]
    overlapping = server.submit_program_candidate(_candidate("decode_frame", entries=["shared_entry"]))
    assert not overlapping["ok"] and "overlaps with parse_bytes" in overlapping["error"]
    assert not server.submit_program_candidate(None, "none left")["ok"]
    assert not (session / "out/program_candidate.json").exists()
    assert server.submit_program_candidate(_candidate("decode_frame"))["ok"]
    assert json.loads((session / "out/program_candidate.json").read_text())["candidate"]["function"] == "decode_frame"


def test_picking_entry_points_never_uses_more_than_a_tenth_of_the_remaining_budget(tmp_path, monkeypatch):
    first = submission()
    first["candidates"] = [_candidate("parse_bytes")]
    seen = []
    def analyse(srv):
        assert srv.submit_program_analysis(first)["ok"]
    def pick(srv):
        srv.submit_program_candidate(_candidate("decode_frame"))
    root = tmp_path / "run"
    ws = Workspace(root / "shared", run_id="run").layout()
    _many_functions(ws.path("src"), NAMES)
    ws.container = "test"
    task = Task.from_dict({"name": "p", "project": "p", "source_dir": str(ws.path("src")), "stages": ["analysis"],
                          "discovery": {"max_targets": 3}, "analysis": {"timeout_s": 5000}})
    store = Store(root)
    store.start_run("p", task.to_dict())
    now = [1000.0]
    monkeypatch.setattr(analysis.time, "monotonic", lambda: now[0])
    class Pool:
        deadline = 1000.0 + 10000
        stopped = threading.Event()
        def __init__(self):
            self.n = 0
        def run(self, role, **kwargs):
            seen.append(kwargs["deadline"])
            session = tmp_path / f"s{self.n}"
            (session / "out").mkdir(parents=True)
            monkeypatch.setattr(server, "CTX", {"ws_root": str(ws.root), "session_dir": str(session), "language": "c"})
            (analyse if self.n == 0 else pick)(server)
            self.n += 1
            return SimpleNamespace(session_id=str(self.n), out_dir=session / "out", status="completed")
    analysis.run(task, store, Pool(), ws, run_id=store.run_id, run_dir=root)
    assert seen[0] <= 1000.0 + 5000 and seen[1] == 1000.0 + 1000  # a tenth of the 10000 s left
    store.close()


def test_the_candidate_tool_works_through_a_real_mcp_client(tmp_path, monkeypatch):
    """The agent only sees the MCP schema; null means 'none left' and must be accepted by it."""
    import asyncio
    from fastmcp import Client, FastMCP
    from jsonschema import ValidationError, validate
    ws = tmp_path / "ws"
    _many_functions(ws / "src", NAMES)
    session = ws / "sessions/a"
    (session / "out").mkdir(parents=True)
    (ws / "state").mkdir()
    base = {key: value for key, value in submission().items() if key != "candidates"}
    (ws / "state/program-analysis-base.json").write_text(json.dumps({**base, "taken": {"parse_bytes": ["parse_bytes"]}}))
    monkeypatch.setattr(server, "CTX", {"ws_root": str(ws), "session_dir": str(session), "session_id": "a", "language": "c"})
    api = FastMCP("candidate-test")
    api.tool(server.submit_program_candidate)
    async def exercise():
        async with Client(api) as client:
            schema = (await client.list_tools())[0].input_schema
            validate({"candidate": _candidate("decode_frame")}, schema)
            validate({"candidate": None, "reason": "x" * 50}, schema)
            broken = _candidate("decode_frame")
            del broken["selection_reason"]
            with pytest.raises(ValidationError):
                validate({"candidate": broken}, schema)
            weak = await client.call_tool("submit_program_candidate", {"candidate": None, "reason": "none"})
            assert not weak.structured_content["ok"]
            done = await client.call_tool("submit_program_candidate", {"candidate": _candidate("decode_frame")})
            assert done.structured_content["ok"] and done.structured_content["candidate"] == "decode_frame"
    asyncio.run(exercise())
    assert json.loads((session / "out/program_candidate.json").read_text())["candidate"]["function"] == "decode_frame"
