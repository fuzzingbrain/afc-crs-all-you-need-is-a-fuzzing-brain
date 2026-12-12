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
    task = Task.from_dict({"name": "p", "project": "p", "source_dir": str(ws.path("src")), "stages": ["analysis"]})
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
