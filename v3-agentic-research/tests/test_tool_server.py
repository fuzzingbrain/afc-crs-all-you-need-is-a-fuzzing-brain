"""The tool server: what each tool writes down, and what it refuses.

Docker is stubbed, so these run anywhere. The container's own side (gen_runner)
is exercised by replacing ``_dexec`` with a local runner.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from fbv3.tools import server

GEN_RUNNER = Path(server.__file__).resolve().parent / "container" / "gen_runner.py"
ASAN_REPORT = """\
==7==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x60300000eff8
WRITE of size 4 at 0x60300000eff8 thread T0
    #0 0x4f1a2b in wpng_byte /src/libpng/contrib/wpng.c:712:9
    #1 0x4f2000 in write_png /src/libpng/contrib/wpng.c:830:3
    #2 0x4f3000 in LLVMFuzzerTestOneInput /src/harness.c:21:5
SUMMARY: AddressSanitizer: heap-buffer-overflow /src/libpng/contrib/wpng.c:712:9 in wpng_byte
"""


@pytest.fixture()
def ctx(tmp_path, monkeypatch):
    """A session whose container commands run on the host instead."""
    ws = tmp_path / "ws"
    session = ws / "sessions" / "finder-abc"
    for d in ("src", "out/address", "fuzz/global/corpus", "functions", "logs"):
        (ws / d).mkdir(parents=True, exist_ok=True)
    (session / "work").mkdir(parents=True, exist_ok=True)
    (session / "out").mkdir(parents=True, exist_ok=True)
    (ws / "out/address/fuzz").write_bytes(b"test runtime")
    server.CTX.clear()
    server.CTX.update({
        "session_dir": str(session), "session_id": "abc123def456", "role": "finder",
        "ws_root": str(ws), "container": "fake", "run_id": "r1",
        "target_bin": "/ws/out/address/fuzz", "coverage_bin": "/ws/out/coverage/fuzz",
        "union_corpus": "/ws/fuzz/global/corpus", "seed_corpus": str(ws / "fuzz/global/corpus"),
        "pocs_dir": str(ws / "pocs"),
        "function_index": str(ws / "functions" / "index.json"), "harness_names": ["fuzz", "harness"],
        "vh_id": "vh1", "tools": [],
    })

    state = {"run_output": "", "run_code": 0, "commands": []}

    def fake_dexec(argv, *, timeout, env=None, workdir=""):
        state["commands"].append(argv)
        if argv[:2] == ["python3", "/opt/fbv3/gen_runner.py"]:
            local = [sys.executable, str(GEN_RUNNER), *[_host(ws, a) for a in argv[2:]]]
            p = subprocess.run(local, capture_output=True, text=True, timeout=120)
            return {"exit_code": p.returncode, "timed_out": False, "stdout": p.stdout,
                    "stderr": p.stderr, "duration_s": 0.1}
        return {"exit_code": state["run_code"], "timed_out": False, "stdout": "",
                "stderr": state["run_output"], "duration_s": 0.1}

    monkeypatch.setattr(server, "_dexec", fake_dexec)
    return {"ws": ws, "session": session, "state": state}


def _host(ws: Path, path: str) -> str:
    return str(ws / path[4:]) if path.startswith("/ws/") else path


def out(ctx, name: str):
    path = ctx["session"] / "out" / name
    if name.endswith(".jsonl"):
        return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
    return json.loads(path.read_text())


# -- the call log -----------------------------------------------------------------------------


def test_context_tool_schemas_explain_checked_locations_and_measured_inputs():
    import asyncio
    from fastmcp import Client, FastMCP
    from jsonschema import ValidationError, validate
    api = FastMCP('context-schema-test')
    for function in (server.read_seed_cov, server.submit_context, server.submit_mutator, server.report_attempt):
        api.tool(function)
    async def schemas():
        async with Client(api) as client:
            return {tool.name:tool.input_schema for tool in await client.list_tools()}
    values = asyncio.run(schemas())
    for name in ('submit_context','report_attempt'):
        properties = values[name]['properties']
        assert properties['target']['examples'] == ['src/parser.c:42']
        assert 'file:line' in properties['call_path']['items']['description']
        assert 'read_seed_cov' in properties['seed_sha256']['description']
        assert '/ws/harness/' in properties['citations']['examples'][0][1]
    assert set(values['submit_context']['properties']['kind']['enum']) == {'sink','path','key_condition'}
    trace = values['submit_mutator']['properties']['dataflow_trace']['examples'][0]
    assert set(trace[0]) == {'function','variable','source','citation'}
    validate({'context_id':'a'*64,'code':'def mutate(seed): return seed','dataflow_trace':trace},
             values['submit_mutator'])
    context = {'target':'src/parser.c:42','condition':'length exceeds capacity','description':'source guard',
               'seed_sha256':'b'*64,'call_path':['src/parser.c:40'],'citations':['src/parser.c:40-48']}
    validate(context, values['submit_context'])
    branch = {'function':'parser.c:parse','start':[42,4],'end':[42,19],'side':'false',
              'file_id':1,'expanded_file_id':0}
    validate({**context,'branch_goal':branch},values['submit_context'])
    jvm_branch = {'kind':'jvm_bytecode','edge_id':'c'*64}
    validate({**context,'branch_goal':jvm_branch},values['submit_context'])
    for invalid in ({**branch,'start':[42]}, {**branch,'side':'either'}, {**branch,'file_id':-1},
                    {**branch,'true_count':0}, {**jvm_branch,'edge_id':'short'},
                    {**jvm_branch,'kind':'llvm_branch'}, {**jvm_branch,'side':'true'}):
        with pytest.raises(ValidationError):
            validate({**context,'branch_goal':invalid},values['submit_context'])


def test_mcp_review_schemas_expose_every_required_evidence_check():
    import asyncio
    from fastmcp import Client, FastMCP
    from jsonschema import ValidationError, validate
    api = FastMCP("review-schema-test")
    for function in (server.submit_path_audit, server.submit_production_review, server.submit_security_impact,
                     server.submit_triage, server.submit_assessment):
        api.tool(function)
    async def schemas():
        async with Client(api) as client:
            return {tool.name: tool.input_schema for tool in await client.list_tools()}
    schemas = asyncio.run(schemas())
    assert set(schemas["submit_assessment"]["properties"]["status"]["enum"]) == {"complete", "incomplete"}
    assert set(schemas["submit_triage"]["properties"]["severity"]["enum"]) == {
        "", "critical", "high", "medium", "low", "info"}
    assert set(schemas["submit_triage"]["properties"]["verdict"]["enum"]) == {
        "library_bug", "harness_issue", "needs_review"}
    check = {"verdict": "pass", "evidence": "Inspected the public entry and its caller.",
             "citations": ["/src/parser.c:7"]}
    value = {"principles": {name: check for name in ("P1", "P2", "P3", "P4")},
             "call_path": "public entry -> parser", "entry_point": "parse_document"}
    validate(value, schemas["submit_path_audit"])
    del value["principles"]["P4"]
    with pytest.raises(ValidationError):
        validate(value, schemas["submit_path_audit"])
    for tool, names in (("submit_production_review", {"public_entry", "api_contract", "unchanged_target", "authentic_fault"}),
                        ("submit_security_impact", {"attacker_control", "production_path", "security_consequence", "feasibility"})):
        schema = schemas[tool]
        checks = schema["properties"]["checks"]
        if "$ref" in checks:
            checks = schema["$defs"][checks["$ref"].split("/")[-1]]
        assert set(checks["required"]) == names
        assert checks["additionalProperties"] is False


def test_container_paths_cannot_escape_host_mounts(ctx, tmp_path):
    from fbv3.sandbox.workspace import Workspace
    ws = Path(server.CTX["ws_root"])
    outside = tmp_path / "outside.bin"
    outside.write_bytes(b"outside")
    (ws / "logs/escape").symlink_to(outside)
    converters = (server._to_host, Workspace(ws).to_host)
    for convert in converters:
        assert convert("/ws/logs/../src") == ws / "src"
        assert convert("/src") == ws / "src"
        for value in ("/ws/../outside.bin", "/src/../logs", "/ws/logs/escape", str(outside)):
            with pytest.raises(ValueError):
                convert(value)
    server._keep_crashing_input("/ws/logs/escape", "test")
    assert not list((ctx["session"] / "out/crashing").glob("*.bin"))


def test_every_call_is_logged_with_its_result(ctx):
    server.submit_report("x" * 300)
    calls = [json.loads(line) for line in (ctx["session"] / "mcp_calls.jsonl").read_text().splitlines()]
    assert calls[0]["tool"] == "submit_report" and calls[0]["result"]["ok"]
    assert "duration_s" in calls[0]


def test_interrupted_terminal_submission_preserves_the_last_complete_result(ctx, monkeypatch):
    from fbv3 import files
    target = ctx["session"] / "out/verdict.json"
    original = {"score": 0.25, "evidence": "previous complete verdict"}
    target.write_text(json.dumps(original))
    replace = files.os.replace
    def interrupted(source, destination):
        if Path(destination) == target:
            raise OSError("interrupted verdict publication")
        return replace(source, destination)
    monkeypatch.setattr(files.os, "replace", interrupted)
    result = server.submit_verdict(0.9, "new evidence", "checked source", "next input")
    assert not result["ok"] and "interrupted verdict publication" in result["error"]
    assert json.loads(target.read_text()) == original
    assert not list(target.parent.glob(".fbv3-write-*"))


def test_integration_draft_survives_an_interrupted_build(ctx, monkeypatch):
    from fbv3.build import workspace_build
    server.CTX.update(builds_dir=str(ctx["ws"] / "builds"), source_dir=str(ctx["ws"] / "src"), base_image="builder")
    def interrupted(**kwargs):
        assert out(ctx, "build_attempt.json")["status"] == "building"
        raise subprocess.TimeoutExpired("build", 1)
    monkeypatch.setattr(workspace_build, "build_workspace", interrupted)
    result = server.build_project("make", "fuzz/h.c", "void f() {}", "fuzz")
    assert not result["ok"] and "TimeoutExpired" in result["error"]
    draft = out(ctx, "build_attempt.json")
    assert draft["build_sh"] == "make" and draft["harness_code"] == "void f() {}"
    assert not (ctx["session"] / "out/last_build.json").exists()


def test_integrated_harness_repair_keeps_its_recipe_before_building(ctx, monkeypatch):
    from fbv3.build import workspace_build
    from fbv3.harness.integrate import read_initial_build
    server.CTX.update(builds_dir=str(ctx["ws"] / "builds"), source_dir=str(ctx["ws"] / "src"),
        base_image="builder", build_sh="make corrected target", harness_path="fuzz/h.c",
        expected_binary="fuzz", entry_function="parse_bytes")
    def interrupted(**kwargs):
        assert out(ctx, "build_attempt.json")["harness_code"] == "void repaired(void) {}"
        raise subprocess.TimeoutExpired("build", 1)
    monkeypatch.setattr(workspace_build, "build_workspace", interrupted)
    result = server.build_harness("void repaired(void) {}")
    assert not result["ok"] and "TimeoutExpired" in result["error"]
    draft = read_initial_build(ctx["session"] / "out/build_attempt.json")
    assert draft["build_sh"] == "make corrected target" and draft["harness_path"] == "fuzz/h.c"
    assert draft["entry_function"] == "parse_bytes"


def test_integrator_can_smoke_test_and_replay_its_actual_build(ctx, monkeypatch):
    from fbv3 import prompts
    from fbv3.build import workspace_build
    from fbv3.build.builder import BuildResult
    server.CTX.update(builds_dir=str(ctx["ws"] / "builds"), source_dir=str(ctx["ws"] / "src"),
                      base_image="builder", probe_memory_mb=256, smoke_rss_limit_mb=128)
    def build(**kwargs):
        directory = Path(kwargs["build_dir"]) / "out"
        directory.mkdir(parents=True)
        (directory / "fuzz").write_bytes(b"saved binary")
        return BuildResult(True, "address", str(directory), binary="fuzz", binaries=["fuzz"])
    monkeypatch.setattr(workspace_build, "build_workspace", build)
    built = server.build_project("make", "fuzz/h.c", "void f() {}", "fuzz")
    assert built["ok"] and built["binary_container"].startswith("/ws/builds/")
    ctx["state"]["run_output"] = "#2 INITED cov: 100 ft: 120 exec/s: 5000\n"
    result = server.smoke_test(seconds=5)
    assert result["verdict"] == "ok" and result["rss_limit_mb"] == 128
    assert out(ctx, "last_smoke.json")["build"] == out(ctx, "last_build.json")["n"]
    (ctx["ws"] / "logs/input").write_bytes(b"input")
    assert server.run_harness(input_path="/ws/logs/input")["ok"]
    assert built["binary_container"] in str(ctx["state"]["commands"][-1])
    assert {"smoke_test", "run_harness"} <= set(prompts.ROLE_TOOLS["integrator"])


def test_a_tool_that_raises_answers_the_agent_and_is_logged(ctx):
    server.CTX.pop("pocs_dir")
    res = server.create_poc("def generate(v):\n    return b'A'\n")
    assert res["ok"] is False and "KeyError" in res["error"]
    calls = [json.loads(line) for line in (ctx["session"] / "mcp_calls.jsonl").read_text().splitlines()]
    assert "KeyError" in calls[-1]["error"]


# -- seeds ------------------------------------------------------------------------------------


def test_create_seed_writes_distinct_inputs_into_the_corpus(ctx):
    res = server.create_seed("def generate(n):\n    return bytes([n]) * n\n", num_seeds=3)
    assert res["ok"] and len(res["added"]) == 3
    corpus = sorted(p.name for p in (ctx["ws"] / "fuzz/global/corpus").iterdir())
    assert len(corpus) == 3 and all(n.startswith("finder-abc123de-") for n in corpus)
    assert len(out(ctx, "seeds.jsonl")) == 3


def test_generated_input_paths_cannot_read_or_overwrite_outside_files(ctx, tmp_path, monkeypatch):
    outside = tmp_path / "outside.bin"
    outside.write_bytes(b"outside")
    original = server._dexec
    def linked_input(argv, **kwargs):
        if argv[:2] == ["python3", "/opt/fbv3/gen_runner.py"]:
            work = Path(_host(ctx["ws"], argv[-1]))
            (work / "1.bin").symlink_to(outside)
            return {"stdout": json.dumps({"inputs": [{"path": "1.bin"}]}), "stderr": "", "exit_code": 0}
        return original(argv, **kwargs)
    monkeypatch.setattr(server, "_dexec", linked_input)
    result = server.create_seed("def generate(n): return b'input'", num_seeds=1)
    assert not result["ok"] and "unsafe" in result["error"]
    assert not list((ctx["ws"] / "fuzz/global/corpus").iterdir())
    assert outside.read_bytes() == b"outside"
    monkeypatch.setattr(server, "_dexec", original)
    escaped = ctx["ws"] / "escaped-corpus"
    escaped.symlink_to(tmp_path, target_is_directory=True)
    server.CTX["seed_corpus"] = str(escaped)
    result = server.create_seed("def generate(n): return b'input'", num_seeds=1)
    assert not result["ok"] and "leaves the workspace" in result["error"]
    old_link = ctx["ws"] / "fuzz/global/corpus/old-link"
    old_link.symlink_to(outside)
    with pytest.raises(ValueError):
        server._write_generated(old_link, b"input")
    assert outside.read_bytes() == b"outside"


def test_generator_work_and_poc_destinations_stay_in_the_workspace(ctx, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    generated = ctx["session"] / "work/generated"
    generated.symlink_to(outside, target_is_directory=True)
    result = server.create_seed("def generate(n): return b'input'", num_seeds=1)
    assert not result["ok"] and "leaves the workspace" in result["error"]
    assert not list(outside.iterdir())
    generated.unlink()
    escaped = ctx["ws"] / "escaped-pocs"
    escaped.symlink_to(outside, target_is_directory=True)
    server.CTX["pocs_dir"] = str(escaped)
    result = server.create_poc("def generate(n): return b'input'")
    assert not result["ok"] and "leaves the workspace" in result["error"]
    assert not list(outside.iterdir())


def test_a_generator_that_ignores_its_argument_is_called_out(ctx):
    res = server.create_seed("def generate():\n    return b'same'\n", num_seeds=4)
    assert res["ok"] and "likely identical" in res["warning"]


def test_a_broken_generator_reports_the_traceback(ctx):
    res = server.create_seed("def generate(n):\n    raise ValueError('boom')\n")
    assert not res["ok"] and "boom" in res["error"]
    res = server.create_seed("this is not python")
    assert not res["ok"] and "failed to load" in res["error"]
    res = server.create_seed("def other(): pass")
    assert not res["ok"] and "must define generate" in res["error"]


def test_a_generator_returning_the_wrong_type_is_rejected(ctx):
    res = server.create_seed("def generate(n):\n    return 42\n")
    assert not res["ok"] and "not bytes" in res["error"]


def test_seed_count_is_capped(ctx):
    assert len(server.create_seed("def generate(n):\n    return bytes([n])\n", num_seeds=99)["added"]) == 20


# -- running inputs ---------------------------------------------------------------------------


def test_run_target_reports_a_clean_run(ctx):
    (ctx["session"] / "work" / "in.bin").write_bytes(b"x")
    res = server.run_target(input_path="/ws/sessions/finder-abc/work/in.bin")
    assert res["ok"] and res["crashed"] is False


def test_run_target_retains_exact_input_and_full_negative_evidence(ctx, monkeypatch):
    import hashlib
    source = ctx["session"] / "work/input.bin"
    source.write_bytes(b"original input")
    text = "beginning of actual output\n" + "x" * 7000
    def execute(argv, **kwargs):
        source.write_bytes(b"subsequent edit")
        assert server._to_host(argv[-1]).read_bytes() == b"original input"
        return {"exit_code":0,"timed_out":False,"stdout":text,"stderr":""}
    monkeypatch.setattr(server,"_dexec",execute)
    result = server.run_target(input_path=server._to_container(source))
    assert result["ok"] and result["execution_complete"] and result["identity_unchanged"]
    assert result["input"].startswith("/ws/state/target-runs/inputs/")
    assert result["input_sha256"] == hashlib.sha256(b"original input").hexdigest()
    assert server._to_host(result["output_log"]).read_text() == text
    assert result["output_log_sha256"] == hashlib.sha256(text.encode()).hexdigest()
    record = server._to_host(result["witness"]).read_bytes()
    assert hashlib.sha256(record).hexdigest() == result["witness_sha256"]
    assert json.loads(record)["format"] == "fbv3-target-witness-v1"


def test_run_target_declines_changed_runtime_and_does_not_promote_its_crash(ctx, monkeypatch):
    source = ctx["session"] / "work/input.bin"
    source.write_bytes(b"input")
    dependency = ctx["ws"] / "out/address/libparser.so"
    dependency.write_bytes(b"before")
    def execute(argv, **kwargs):
        dependency.write_bytes(b"after")
        return {"exit_code":1,"timed_out":False,"stdout":"","stderr":ASAN_REPORT}
    monkeypatch.setattr(server,"_dexec",execute)
    result = server.run_target(input_path=server._to_container(source))
    assert not result["ok"] and not result["execution_complete"] and not result["crashed"]
    assert not result["identity_unchanged"] and "runtime changed" in result["incomplete_reason"]
    assert "signature" not in result and not (ctx["session"] / "out/crashing").exists()
    assert server._to_host(result["output_log"]).read_text() == ASAN_REPORT


def test_run_target_keeps_an_incomplete_execution_distinct_from_a_clean_result(ctx):
    ctx["state"].update(run_code=127,run_output="error while loading shared libraries: missing.so")
    result = server.run_target(generator_code="def generate(n): return b'A'")
    assert not result["ok"] and not result["execution_complete"] and not result["crashed"]
    assert result["identity_unchanged"] and result["incomplete_reason"]
    assert server._to_host(result["witness"]).is_file()


def test_run_target_preserves_an_unverified_result_when_its_budget_expires(ctx, monkeypatch):
    from fbv3.budget import BudgetExpired
    from fbv3.fuzz import target_witness
    original = target_witness.bundle_fingerprint
    calls = 0
    def checked(*args, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 2:
            raise BudgetExpired("deadline")
        return original(*args, **kwargs)
    monkeypatch.setattr(target_witness,"bundle_fingerprint",checked)
    ctx["state"].update(run_code=1,run_output=ASAN_REPORT)
    result = server.run_target(generator_code="def generate(n): return b'A'")
    assert not result["ok"] and not result["crashed"] and "budget expired" in result["incomplete_reason"]
    assert server._to_host(result["output_log"]).read_text() == ASAN_REPORT
    assert not (ctx["session"] / "out/crashing").exists()


def test_run_target_signs_a_crash(ctx):
    ctx["state"].update(run_code=1, run_output=ASAN_REPORT)
    res = server.run_target(generator_code="def generate(n):\n    return b'A' * 100\n")
    assert res["crashed"] and res["crash_class"] == "heap-buffer-overflow"
    assert "wpng_byte" in res["where"] and res["signature"]
    assert res["top_frames"][0][0] == "wpng_byte"  # the harness frame is not the top one


def test_run_target_reports_a_crash_that_printed_nothing(ctx):
    # libyaml's recursive composer on 200k '[': exit 139, four lines of banner,
    # no report at all -- the fault lands inside the sanitizer's own interceptor
    # with the stack gone, so no handler gets to write anything. Calling that
    # "did not crash" sent the agents back to look for a bug they had hit.
    banner = "INFO: Seed: 1\n/out/libyaml_fuzzer: Running 1 inputs 1 time(s) each.\nRunning: /input\n"
    ctx["state"].update(run_code=139, run_output=banner)
    res = server.run_target(generator_code="def generate(n):\n    return b'[' * 200000\n")
    assert res["crashed"] and res["crash_class"] == "segv" and res["exit_code"] == 139
    assert "fatal signal" in res["note"] and not res["top_frames"]


def test_run_target_does_not_call_the_memory_cap_a_crash(ctx):
    ctx["state"].update(run_code=137, run_output="INFO: Seed: 1\n")
    res = server.run_target(generator_code="def generate(n):\n    return b'A'\n")
    assert res["crashed"] is False and "note" not in res


def test_run_target_needs_an_input(ctx):
    res = server.run_target()
    assert not res["ok"] and "input_path" in res["error"]
    res = server.run_target(input_path="/ws/nope.bin")
    assert not res["ok"] and "does not exist" in res["error"]


def test_a_path_outside_the_workspace_is_refused(ctx):
    res = server.run_target(input_path="/etc/passwd")
    assert not res["ok"] and "not under /ws" in res["error"]


def test_reach_probe_reports_a_hit_and_the_backtrace(ctx):
    import hashlib
    ctx["state"]["run_output"] = ("Breakpoint 1, wpng_byte (p=0x1) at wpng.c:712\n"
                                 "#0 wpng_byte at wpng.c:712\n#1 write_png at wpng.c:830\n")
    res = server.reach_probe("wpng_byte", generator_code="def generate(n):\n    return b'A'\n")
    assert res["ok"] and res["reached"] and "wpng_byte" in res["hit"]
    assert res["input_sha256"] == hashlib.sha256(b"A").hexdigest()
    assert res["input"].startswith("/ws/state/reach-probes/inputs/")
    witness = server._to_host(res["witness"])
    assert res["witness"].startswith("/ws/state/reach-probes/records/")
    assert res["gdb_log"].startswith("/ws/state/reach-probes/logs/")
    saved = json.loads(witness.read_text())
    assert hashlib.sha256(witness.read_bytes()).hexdigest() == res["witness_sha256"]
    assert saved["identity_unchanged"] and saved["input_sha256"] == res["input_sha256"]
    from fbv3.triage import bundle_fingerprint
    assert saved["runtime_sha256"] == bundle_fingerprint(ctx["ws"] / "out/address")
    assert saved["gdb_log_sha256"] == hashlib.sha256(server._to_host(res["gdb_log"]).read_bytes()).hexdigest()


def test_reach_probe_reuses_exact_bytes_after_the_original_input_changes(ctx, monkeypatch):
    original = ctx["session"] / "work/input.bin"
    original.write_bytes(b"original bytes")
    calls = []
    def execute(argv, **kwargs):
        calls.append(argv)
        assert server._to_host(argv[-1]).read_bytes() == b"original bytes"
        if argv[0] == "gdb":
            original.write_bytes(b"different bytes")
            output = "Breakpoint 1, parse () at parse.c:10\n#0 parse\n"
        else:
            output = ""
        return {"exit_code":0,"timed_out":False,"stdout":output,"stderr":""}
    monkeypatch.setattr(server, "_dexec", execute)
    result = server.reach_probe("parse", input_path=server._to_container(original))
    assert result["ok"] and result["reached"] and len(calls) == 2
    assert all(argv[-1] == result["input"] for argv in calls)
    assert original.read_bytes() == b"different bytes"


def test_reach_probe_declines_a_witness_when_the_executable_changes(ctx, monkeypatch):
    source = ctx["session"] / "work/input.bin"
    source.write_bytes(b"input")
    def execute(argv, **kwargs):
        if argv[0] == "gdb":
            (ctx["ws"] / "out/address/fuzz").write_bytes(b"different executable")
        return {"exit_code":0,"timed_out":False,"stdout":"Breakpoint 1, parse ()\n","stderr":""}
    monkeypatch.setattr(server, "_dexec", execute)
    result = server.reach_probe("parse", input_path=server._to_container(source))
    assert not result["ok"] and not result["reached"] and result["reachability"] == "inconclusive"
    assert not json.loads(server._to_host(result["witness"]).read_text())["identity_unchanged"]


def test_reach_probe_declines_a_witness_when_a_runtime_dependency_changes(ctx, monkeypatch):
    dependency = ctx["ws"] / "out/address/libparser.so"
    dependency.write_bytes(b"original library")
    calls = []
    def execute(argv, **kwargs):
        calls.append(argv)
        dependency.write_bytes(b"changed library")
        return {"exit_code":0,"timed_out":False,"stdout":"Breakpoint 1, parse ()\n","stderr":""}
    monkeypatch.setattr(server, "_dexec", execute)
    source = ctx["session"] / "work/input.bin"
    source.write_bytes(b"input")
    result = server.reach_probe("parse", input_path=server._to_container(source))
    assert not result["ok"] and not result["reached"] and result["reachability"] == "inconclusive"
    assert len(calls) == 1 and "runtime changed" in result["run_skipped"]
    assert not json.loads(server._to_host(result["witness"]).read_text())["identity_unchanged"]


def test_reach_probe_says_when_the_symbol_is_unknown(ctx):
    ctx["state"]["run_output"] = 'Function "nope" not defined.\n'
    res = server.reach_probe("nope", generator_code="def generate(n):\n    return b'A'\n")
    assert not res["reached"] and res["breakpoint_set"] is False
    assert res["reachability"] == "inconclusive"


def test_missing_debugger_uses_fallback_and_retains_complete_probe_log(ctx, monkeypatch):
    original = server._dexec
    def missing(argv, **kwargs):
        if argv[0] == "gdb":
            return {"exit_code": 127, "timed_out": False, "stdout": "",
                    "stderr": "timeout: failed to run command 'gdb': No such file or directory"}
        return original(argv, **kwargs)
    calls = []
    def fallback(argv, *, timeout):
        calls.append((argv, timeout))
        return {"exit_code": 0, "timed_out": False, "stdout": "Breakpoint 1 at 0x1234\nBreakpoint 1.2, parser (x=1)\n#0 parser\n",
                "stderr": ""}
    monkeypatch.setattr(server, "_dexec", missing)
    monkeypatch.setattr(server, "_debugger_fallback", fallback)
    res = server.reach_probe("parser", generator_code="def generate(n):\n    return b'A'\n")
    assert calls and res["debugger"] == "fallback" and res["reachability"] == "reached"
    assert res["breakpoint_set"] and not res["inconclusive"] and "Breakpoint 1.2" in res["hit"]
    saved = server._to_host(res["gdb_log"]).read_text()
    assert "No such file" in saved and "#0 parser" in saved


@pytest.mark.parametrize("output,code,expected", [
    ("gdb: error while loading shared libraries", 127, "inconclusive"),
    ("Breakpoint 1 at 0x1234\nwarning: ptrace: Operation not permitted", 1, "inconclusive"),
    ("Breakpoint 1 at 0x1234\nProgram received signal SIGSTOP, Stopped (signal).", 0, "inconclusive"),
    ("Breakpoint 1 at 0x1234\n[Inferior 1 (process 42) exited normally]\nNo stack.", 1, "not_reached"),
])
def test_probe_distinguishes_failed_debugging_from_a_completed_miss(ctx, monkeypatch, output, code, expected):
    original = server._dexec
    def invoke(argv, **kwargs):
        if argv[0] == "gdb":
            return {"exit_code": code, "timed_out": False, "stdout": output, "stderr": ""}
        return original(argv, **kwargs)
    monkeypatch.setattr(server, "_dexec", invoke)
    res = server.reach_probe("parser", generator_code="def generate(n):\n    return b'A'\n")
    assert res["reachability"] == expected and not res["reached"]
    assert res["inconclusive"] == (expected == "inconclusive")


def test_debugger_fallback_preserves_resource_and_workspace_boundaries(ctx, monkeypatch):
    from fbv3.sandbox import docker, image
    monkeypatch.setenv("FBV3_RESOURCE_PROFILE", "small")
    server.CTX.update(probe_memory_mb=6144, probe_cpus=4, probe_pids=512)
    calls = []
    def invoke(argv, *, timeout):
        calls.append((argv, timeout))
        return subprocess.CompletedProcess(argv, 0, b"probe", b"")
    monkeypatch.setattr(docker, "run_container", invoke)
    result = server._debugger_fallback(["gdb", "--version"], timeout=30)
    argv = calls[0][0]
    assert result["stdout"] == "probe" and calls[0][1] == 30
    assert "--memory=1024m" in argv and "--cpus=1" in argv
    assert "fbv3.run=r1" in argv and "fbv3.session=abc123def456" in argv
    assert argv[argv.index("--network") + 1] == "none" and argv[argv.index("--pull") + 1] == "never"
    assert image.TAG in argv and any("target=/src,readonly" in arg for arg in argv)
    assert all(any("target=/ws/" + name + ",readonly" in arg for arg in argv)
               for name in ("src", "out", "harness", "state", "crashes"))


def test_expired_fallback_preserves_the_original_debugger_evidence(ctx, monkeypatch):
    (ctx["session"] / "work/in.bin").write_bytes(b"x")
    monkeypatch.setattr(server, "_dexec", lambda *a, **k:
        {"exit_code": 127, "timed_out": False, "stdout": "", "stderr": "gdb: not found"})
    def expired(*args, **kwargs):
        raise TimeoutError("session expired")
    monkeypatch.setattr(server, "_debugger_fallback", expired)
    monkeypatch.setattr(server, "_run_input", expired)
    result = server.reach_probe("parse", input_path="/ws/sessions/finder-abc/work/in.bin")
    assert result["reachability"] == "inconclusive" and result["timed_out"] and result["run_skipped"]
    assert "gdb: not found" in server._to_host(result["gdb_log"]).read_text()


# -- directed submissions ----------------------------------------------------------------------


def write_index(ws: Path, rows):
    (ws / "functions" / "index.json").write_text(json.dumps(rows))


def test_submit_functions_checks_names_against_the_index(ctx):
    write_index(ctx["ws"], [{"name": "deflate", "file": "/src/zlib/deflate.c", "start_line": 10,
                             "end_line": 90, "execution_count": 3}])
    res = server.submit_functions([{"name": "deflate", "risk": "high", "reason": "r"},
                                   {"name": "deflat", "reason": "typo"}])
    assert [a["name"] for a in res["accepted"]] == ["deflate"]
    assert res["rejected"][0]["name"] == "deflat"
    assert res["rejected"][0]["close_matches"] == ["deflate"]
    assert out(ctx, "functions.jsonl")[0]["start_line"] == 10


def test_submit_functions_without_an_index_accepts_and_says_so(ctx):
    """A prebuilt target can have no index; the mapper must not be blocked."""
    res = server.submit_functions([{"name": "whatever", "reason": "r"}])
    assert res["accepted"] and not res["rejected"] and "not checked" in res["note"]


def test_submit_vh_records_each_hypothesis(ctx):
    a = server.submit_vh("deflate", "oob write", 0.75, important_controlflow="x", sink_code="memcpy()",
                         sink_line=12)
    b = server.submit_vh("deflate", "uaf", 2.0)
    assert a["vh_local_id"] != b["vh_local_id"]
    rows = out(ctx, "vhs.jsonl")
    assert rows[0]["finder_score"] == 0.75 and rows[0]["sink_line"] == 12
    assert rows[1]["finder_score"] == 1.0  # scores are clamped


def test_finder_completion_requires_real_source_evidence(ctx):
    (ctx["ws"] / "src/parser.c").write_text("int parse(const char *p) { return p[0]; }\n")
    server.CTX["function"] = {"name": "parse", "file": "/src/parser.c", "start_line": 1, "end_line": 1}
    assert not server.submit_assessment("complete", "Checked parse.", ["parser.c:99"])["ok"]
    assert not server.submit_assessment("complete", "Checked parse.", ["parser.c:1"], "Callers remain.")["ok"]
    assert server.submit_assessment("incomplete", "Read the buffer access.", ["parser.c:1"], "Trace the caller's length check.")["ok"]
    assert out(ctx, "finder_assessment.json")["status"] == "incomplete"
    assert server.submit_assessment("complete", "Checked the buffer access and caller length contract.", ["/src/parser.c:1"])["ok"]
    saved = out(ctx, "finder_assessment.json")
    assert saved["function"] == "parse" and saved["citations"] == ["parser.c:1"]


def test_finder_can_cite_preserved_harness_contract_without_replacing_project_evidence(ctx):
    (ctx['ws']/'src/parser.c').write_text('int parse(const char *p) { return p[0]; }\n')
    harness = ctx['ws']/'harness/nested/driver.c'
    harness.parent.mkdir(parents=True)
    harness.write_text('/* the reviewed input adapter */\n')
    server.CTX['function'] = {'name':'parse','file':'/src/parser.c','start_line':1,'end_line':1}
    citations = ['/src/parser.c:1','/ws/harness/nested/driver.c:1']
    assert server.submit_assessment('complete','Checked the adapter contract and library access.',citations)['ok']
    assert out(ctx,'finder_assessment.json')['citations'] == ['parser.c:1','/ws/harness/nested/driver.c:1']
    assert not server.submit_assessment('complete','Only read the adapter.',citations[1:])['ok']
    failure = server.submit_assessment('complete','Read the function.',citations,'None material.')
    assert not failure['ok'] and 'remaining must be ""' in failure['error']


def test_submit_verdict_is_one_record(ctx):
    assert not server.submit_verdict(0.8, "evidence", "notes", "guidance", poc_signature="invented")["ok"]
    server.submit_verdict(0.8, "evidence", "notes", "guidance", poc_signature="a" * 16)
    v = out(ctx, "verdict.json")
    assert v["score"] == 0.8 and v["vh_id"] == "vh1" and v["poc_guidance"] == "guidance"
    assert v["poc_signature"] == "a" * 16


def test_create_poc_runs_three_variants_and_keeps_them(ctx):
    res = server.create_poc("def generate(v):\n    return b'V' * v\n")
    assert res["ok"] and [v["variant"] for v in res["variants"]] == [1, 2, 3]
    assert not res["any_crashed"]
    assert len(list((ctx["ws"] / "pocs").glob("*.bin"))) == 3
    assert {p.read_bytes() for p in (ctx["ws"] / "fuzz/global/corpus").iterdir()} == {b'V', b'VV', b'VVV'}
    assert len(out(ctx, "seeds.jsonl")) == 3
    assert not (ctx["ws"] / "fuzz/poc").exists()
    assert len(out(ctx, "pocs.jsonl")) == 3


def test_create_poc_reports_which_variant_crashed(ctx):
    ctx["state"].update(run_code=1, run_output=ASAN_REPORT)
    res = server.create_poc("def generate(v):\n    return b'V' * v\n")
    assert res["any_crashed"] and all(v["crashed"] for v in res["variants"])
    assert res["variants"][0]["crash_class"] == "heap-buffer-overflow"
    assert not list((ctx["ws"] / "fuzz/global/corpus").iterdir())
    assert len(list((ctx["session"] / "out/crashing").glob("*.bin"))) == 3


def test_submit_poc_records_the_outcome(ctx):
    server.submit_poc("crashed", "it overflows", blob="/ws/pocs/x-v1.bin")
    assert out(ctx, "poc_result.json")["status"] == "crashed"


# -- harness tools -----------------------------------------------------------------------------


def test_submit_review_requires_a_known_verdict(ctx):
    assert not server.submit_review("maybe", [], "f")["ok"]
    server.submit_review("request_fix", [{"principle": "P2", "blocking": True}], "fix the init order")
    assert out(ctx, "review.json")["violations"][0]["principle"] == "P2"


def test_submit_report_rejects_a_stub(ctx):
    assert not server.submit_report("too short")["ok"]
    assert server.submit_report("y" * 250)["ok"]


def test_submit_targets_needs_a_description(ctx):
    res = server.submit_targets([{"function": "png_read_png", "description": "d"},
                                 {"function": "no_desc"}, {"description": "no function"}])
    assert res["accepted"] == ["png_read_png"] and len(res["rejected"]) == 2
    assert out(ctx, "targets.jsonl")[0]["function"] == "png_read_png"


def test_the_harness_tools_need_a_build_first(ctx):
    assert "build_harness first" in server.smoke_test()["error"]
    assert "build_harness first" in server.run_harness(input_path="/ws/x")["error"]
    assert "no successful build" in server.submit_harness()["error"]


def test_exec_caps_its_output(ctx, monkeypatch):
    monkeypatch.setattr(server, "_dexec", lambda argv, **kw: {
        "exit_code": 0, "timed_out": False, "stdout": "A" * 50000, "stderr": "", "duration_s": 0.1})
    res = server.exec("cat big")
    assert len(res["stdout"]) < 25000 and "chars cut" in res["stdout"]


def test_exec_timeout_is_bounded(ctx):
    server.exec("sleep 1", timeout_s=99999)
    assert ctx["state"]["commands"][-1] == ["bash", "-lc", "sleep 1"]


def test_only_the_roles_tools_are_registered():
    """The server exposes exactly what the role may call."""
    registered = []

    class FakeServer:
        def tool(self, fn):
            registered.append(fn.__name__)

        def run(self):
            pass

    import fbv3.prompts as prompts

    for role, tools in prompts.ROLE_TOOLS.items():
        registered.clear()
        fake = FakeServer()
        for name in tools:
            fake.tool(server.TOOLS[name])
        assert registered == list(tools), role


def test_a_probe_that_times_out_does_not_claim_the_target_is_unreached(ctx, monkeypatch):
    """A slow gdb on a big C++ binary must not read as "the input does not get there"."""
    def slow(argv, *, timeout, env=None, workdir=""):
        if argv and argv[0] == "gdb":
            return {"exit_code": 124, "timed_out": True, "stdout": "Reading symbols...",
                    "stderr": "[timeout]", "duration_s": float(timeout)}
        return {"exit_code": 0, "timed_out": False, "stdout": "", "stderr": "", "duration_s": 0.1}

    monkeypatch.setattr(server, "_dexec", slow)
    (ctx["session"] / "work" / "in.bin").write_bytes(b"x")
    res = server.reach_probe("Assimp::FBX::Converter", input_path="/ws/sessions/finder-abc/work/in.bin")
    assert res["reached"] is False and res["timed_out"] is True
    assert "says nothing about whether" in res["note"]


def test_the_probe_and_run_timeouts_come_from_the_session(ctx):
    server.CTX.update({"probe_timeout_s": 300, "run_timeout_s": 90})
    (ctx["session"] / "work" / "in.bin").write_bytes(b"x")
    server.reach_probe("f", input_path="/ws/sessions/finder-abc/work/in.bin")
    assert any(a[0] == "gdb" for a in ctx["state"]["commands"])


def test_an_input_that_crashed_is_kept_for_the_orchestrator(ctx):
    """A crash found while verifying must outlive the session's scratch space."""
    ctx["state"].update(run_code=1, run_output=ASAN_REPORT)
    res = server.run_target(generator_code="def generate(n):\n    return b'AC3Db' * 20\n")
    assert res["crashed"]
    kept = sorted((ctx["session"] / "out" / "crashing").glob("*.bin"))
    assert len(kept) == 1 and kept[0].name.startswith(res["signature"])
    assert kept[0].read_bytes() == b"AC3Db" * 20


def test_a_clean_run_keeps_nothing(ctx):
    (ctx["session"] / "work" / "in.bin").write_bytes(b"x")
    server.run_target(input_path="/ws/sessions/finder-abc/work/in.bin")
    assert not (ctx["session"] / "out" / "crashing").exists()


def test_triage_submissions_require_preserved_reproduction_ids(ctx):
    args = dict(verdict="library_bug", title="Finding", summary="Summary", root_cause="file.c:10",
                harness_review="public API", impact="crash", suggested_fix="validate input",
                production_notes="attempted")
    assert not server.submit_triage(**args)["ok"]
    args["security_assessment"] = {"attacker_controlled": True, "evidence": "file.c:10 reads an untrusted file", "rules": []}
    assert not server.submit_triage(**args, reproduction_id="../other")["ok"]
    assert not server.submit_triage(**{**args, "root_cause": ""})["ok"]
    assert not server.submit_triage(**args, severity="unknown")["ok"]
    assert server.submit_triage(**args)["ok"]
    assert out(ctx, "triage.json")["verdict"] == "library_bug"
    assert not server.submit_triage(**{**args, "security_assessment": {"rationale": "wrong shape"}})["ok"]
    url = "https://github.com/owner/lib/issues/1"
    server.CTX["existing_issue_urls"] = [url]
    assert not server.submit_triage(**args)["ok"]
    assessment = {"url": url, "same_defect": False, "evidence": "Different source operation."}
    assert server.submit_triage(**args, existing_issues=[assessment])["ok"]
    assert not server.submit_triage(**args, existing_issues=[assessment, assessment])["ok"]
    assert not server.submit_triage(**args, existing_issues=[{**assessment, "url": url + "2"}])["ok"]
    server.CTX["feedback_ids"] = ["a" * 32, "b" * 32]
    assert not server.submit_triage(**args, existing_issues=[assessment], feedback_response="All handled.")["ok"]
    responses = [{"feedback_id": fid, "response": "The documented route is covered.", "evidence": "file.c:10; reproduction log"}
                 for fid in server.CTX["feedback_ids"]]
    assert not server.submit_triage(**args, existing_issues=[assessment], feedback_responses=responses[:1])["ok"]
    assert server.submit_triage(**args, existing_issues=[assessment], feedback_responses=responses)["ok"]
    assert len(out(ctx, "triage.json")["feedback_responses"]) == 2


def test_triager_cannot_drop_an_already_matched_production_attempt(ctx):
    args = dict(verdict="library_bug", title="Finding", summary="Summary", root_cause="file.c:10",
                harness_review="public API", impact="crash", suggested_fix="validate input",
                production_notes="attempted", security_assessment={"attacker_controlled": True,
                    "evidence": "file.c:10 reads an untrusted file", "rules": []})
    assert server.submit_triage(**args)["ok"]  # An early checkpoint remains valid.
    root = ctx["session"] / "out/reproductions"
    for rid, matched in (("a" * 32, True), ("b" * 32, False)):
        (root / rid).mkdir(parents=True)
        (root / rid / "result.json").write_text(json.dumps({"matched": matched}))
    rejected = server.submit_triage(**args, production_exhausted=True)
    assert not rejected["ok"] and rejected["matched_reproduction_ids"] == ["a" * 32]
    assert server.submit_triage(**{**args, "verdict": "needs_review"})["ok"]
    assert server.submit_triage(**args, reproduction_id="a" * 32)["ok"]
    assert out(ctx, "triage.json")["reproduction_id"] == "a" * 32


def test_path_audit_requires_all_principles_and_real_source_lines(ctx):
    (ctx["ws"] / "src/parser.c").write_text("int parse(void) {\nreturn 0;\n}\n")
    principles = {key: {"verdict": "pass", "evidence": "checked parser contract",
                        "citations": ["/src/parser.c:1"]} for key in ("P1", "P2", "P3", "P4")}
    assert server.submit_path_audit(principles, "entry -> parse", "parse")["passed"]
    assert set(out(ctx, "path_audit.json")["principles"]) == {"P1", "P2", "P3", "P4"}
    principles["P2"]["citations"] = ["/src/parser.c:1-3"]
    assert server.submit_path_audit(principles, "entry -> parse", "parse")["passed"]
    for location in ("/src/parser.c:3-1", "/src/parser.c:1-4", "/src/parser.c:1-101"):
        principles["P2"]["citations"] = [location]
        assert not server.submit_path_audit(principles, "entry -> parse", "parse")["ok"]
    principles["P2"]["citations"] = ["/src/parser.c:200"]
    assert not server.submit_path_audit(principles, "entry -> parse", "parse")["ok"]
    principles["P2"]["citations"] = ["/src/../../outside:1"]
    assert not server.submit_path_audit(principles, "entry -> parse", "parse")["ok"]
    del principles["P4"]
    assert not server.submit_path_audit(principles, "entry -> parse", "parse")["ok"]


def test_security_review_requires_resolvable_source_and_production_evidence(ctx):
    from report_contract import security_review
    (ctx["ws"] / "src/parser.c").write_text("int parse(void) { return 0; }\n")
    bundle = ctx["ws"] / "state/reproducer"
    bundle.mkdir(parents=True)
    (bundle / "reproduce.sh").write_text("exec /work/parser\n")
    server.CTX["production_bundle"] = str(bundle)
    value = security_review()
    for item in value["checks"].values():
        item["citations"] = ["/src/parser.c:1"]
    assert not server.submit_security_impact(**value)["ok"]
    value["checks"]["production_path"]["citations"].append("/ws/state/reproducer/reproduce.sh:1")
    assert server.submit_security_impact(**value)["passed"]
    value["checks"]["feasibility"]["citations"] = ["/src/parser.c:999"]
    assert not server.submit_security_impact(**value)["ok"]
    value["checks"]["feasibility"]["citations"] = ["/src/../../outside:1"]
    assert not server.submit_security_impact(**value)["ok"]


def test_production_review_cites_original_source_and_saved_bundle(ctx):
    source = ctx["ws"] / "src/parser.c"
    source.write_text("int parse(void) { return 0; }\n")
    bundle = ctx["ws"] / "state/reproducer"
    bundle.mkdir(parents=True)
    (bundle / "reproduce.sh").write_text("exec /work/parser\n")
    server.CTX["production_bundle"] = str(bundle)
    checks = {key: {"verdict": "pass", "evidence": "checked original parser",
                   "citations": ["/src/parser.c:1"]} for key in
              ("public_entry", "api_contract", "unchanged_target", "authentic_fault")}
    assert not server.submit_production_review(checks, "parse")["ok"]
    checks["authentic_fault"]["citations"].append("/ws/state/reproducer/reproduce.sh:1")
    assert server.submit_production_review(checks, "parse")["passed"]
    checks["authentic_fault"]["citations"] = ["/ws/state/reproducer/../../sessions/finder-abc/work/absent:1"]
    assert not server.submit_production_review(checks, "parse")["ok"]


def test_production_reviews_accept_only_the_intact_supplied_evidence_file(ctx):
    import hashlib
    from report_contract import security_review
    (ctx["ws"] / "src/parser.c").write_text("int parse(void) { return 0; }\n")
    bundle = ctx["ws"] / "state/reproducer"
    bundle.mkdir(parents=True)
    (bundle / "reproduce.sh").write_text("exec /work/parser\n")
    evidence = ctx["ws"] / "state/replay.json"
    evidence.write_text('{"matched": true}\n')
    server.CTX.update(production_bundle=str(bundle), review_evidence={
        "workspace_path": "/ws/state/replay.json", "sha256": hashlib.sha256(evidence.read_bytes()).hexdigest()})
    citations = ["/src/parser.c:1", "/ws/state/reproducer/reproduce.sh:1", "/ws/state/replay.json:1"]
    checks = {key: {"verdict": "pass", "evidence": "checked original parser and replay",
                   "citations": citations[:]} for key in
              ("public_entry", "api_contract", "unchanged_target", "authentic_fault")}
    value = security_review()
    for item in value["checks"].values():
        item["citations"] = citations[:]
    assert server.submit_production_review(checks, "parse")["passed"]
    assert server.submit_security_impact(**value)["passed"]
    for items in (checks, value["checks"]):
        for item in items.values():
            item["citations"] = ["/src/parser.c:1", "/ws/state/replay.json:1"]
    assert not server.submit_production_review(checks, "parse")["ok"]
    assert not server.submit_security_impact(**value)["ok"]
    evidence.write_text('{"matched": false}\n')
    assert "changed" in server.submit_production_review(checks, "parse")["error"]
    assert "changed" in server.submit_security_impact(**value)["error"]


def test_jvm_self_contained_observation_retains_empty_input(ctx, monkeypatch):
    from fbv3.jvm import observation
    received = []
    def observe(context, source, path, timeout):
        received.append((source, path.read_bytes(), path))
        return {"ok": True, "input_sha256": server.hashlib.sha256(path.read_bytes()).hexdigest()}
    monkeypatch.setattr(observation, "execute", observe)
    source = "package fbv3.observe; public class Observation {}"
    result = server.jvm_observe(source)
    assert result["ok"] and result["input_defaulted"]
    assert received[0][:2] == (source, b"") and received[0][2].is_relative_to(ctx["session"])
    assert not server.jvm_observe(source, input_path="/ws/missing")["ok"]
    assert len(received) == 1
    result = server.jvm_observe(source, generator_code="def generate(n): return b'actual'")
    assert result["ok"] and not result["input_defaulted"]
    assert received[-1][1] == b"actual"


def test_jvm_observation_rejects_symlink_and_oversized_input(ctx):
    server.CTX["jvm"] = {"build_out": str(ctx["ws"] / "out/address")}
    outside = ctx["ws"].parent / "outside-input"
    outside.write_bytes(b"outside")
    link = ctx["ws"] / "linked-input"
    link.symlink_to(outside)
    source = "package fbv3.observe; public class Observation {}"
    result = server.jvm_observe(source, input_path="/ws/linked-input")
    assert not result["ok"] and "leaves its workspace mount" in result["error"]
    oversized = ctx["ws"] / "oversized-input"
    oversized.write_bytes(b"x" * (4 * 1024 * 1024 + 1))
    result = server.jvm_observe(source, input_path="/ws/oversized-input")
    assert not result["ok"] and "4 MiB" in result["error"]


@pytest.mark.parametrize("field,value", [("evidence", " \n"), ("evidence", 1),
    ("citations", "/src/parser.c:1"), ("citations", []), ("citations", [None])])
def test_review_tools_reject_unusable_evidence_before_saving_it(ctx, field, value):
    (ctx["ws"] / "src/parser.c").write_text("int parse(void) { return 0; }\n")
    bundle = ctx["ws"] / "state/reproducer"
    bundle.mkdir(parents=True)
    (bundle / "reproduce.sh").write_text("exec /work/parser\n")
    server.CTX["production_bundle"] = str(bundle)
    def checked():
        return {"verdict": "pass", "evidence": "checked original parser",
                "citations": ["/src/parser.c:1", "/ws/state/reproducer/reproduce.sh:1"]}
    principles = {key: {**checked(), "citations": ["/src/parser.c:1"]}
                  for key in ("P1", "P2", "P3", "P4")}
    principles["P1"][field] = value
    assert not server.submit_path_audit(principles, "entry -> parse", "parse")["ok"]
    assert not (ctx["session"] / "out/path_audit.json").exists()
    checks = {key: checked() for key in ("public_entry", "api_contract", "unchanged_target", "authentic_fault")}
    checks["public_entry"][field] = value
    assert not server.submit_production_review(checks, "parse")["ok"]
    assert not (ctx["session"] / "out/production_review.json").exists()


def test_production_reproducer_is_snapshotted_before_execution(ctx, monkeypatch):
    from fbv3 import triage

    bundle = ctx["session"] / "work" / "reproducer"
    bundle.mkdir()
    (bundle / "reproduce.sh").write_text("exit 0\n")
    server.CTX.update(repro_image="image", repro_source=str(ctx["ws"] / "src"),
                      repro_input=str(bundle / "input.bin"), repro_expected={})
    (bundle / "input.bin").write_bytes(b"input")
    seen = []

    def execute(**kw):
        seen.append(kw["bundle"])
        assert kw["bundle"] != bundle
        assert kw["timeout_s"] == 5
        result = {"matched": False, "exit_code": 0}
        (kw["out"] / "result.json").write_text(json.dumps(result))
        return result

    monkeypatch.setattr(triage, "run_reproducer", execute)
    monkeypatch.setattr(server.time, "monotonic", lambda: 100.0)
    server.CTX["repro_deadline"] = 105.5
    result = server.verify_reproducer("reproducer")
    assert result["ok"] and len(result["reproduction_id"]) == 32
    (bundle / "reproduce.sh").write_text("changed\n")
    assert (seen[0] / "reproduce.sh").read_text() == "exit 0\n"
    assert not server.verify_reproducer("../../other-session")["ok"]
    server.CTX["repro_deadline"] = 99.0
    result = server.verify_reproducer("reproducer")
    assert not result["ok"] and "budget exhausted" in result["error"]
    assert len(seen) == 1


def test_structured_production_reproducer_preserves_sources_and_exact_input(ctx, monkeypatch):
    import subprocess
    import sys
    from fbv3 import triage
    artifact = ctx["ws"] / "state/original.bin"
    artifact.parent.mkdir(exist_ok=True)
    artifact.write_bytes(bytes(range(256)) + b"\x00exact original input\xff")
    server.CTX.update(repro_image="image", repro_source=str(ctx["ws"] / "src"),
                      repro_input=str(artifact), repro_expected={})
    source = "int main(void) { return 0; }\n"
    seen = []
    def execute(**kw):
        bundle = kw["bundle"]
        seen.append(bundle)
        assert (bundle / "app/main.c").read_text() == source
        assert b"\r" not in (bundle / "build.sh").read_bytes()
        assert b"\r" not in (bundle / "run.sh").read_bytes()
        regenerated = kw["out"] / "regenerated.bin"
        subprocess.run([sys.executable, str(bundle / "generate_poc.py"), str(regenerated)], check=True, timeout=10)
        assert regenerated.read_bytes() == artifact.read_bytes()
        return {"matched": False, "exit_code": 0}
    monkeypatch.setattr(triage, "run_reproducer", execute)
    result = server.verify_reproducer(build_sh='#!/bin/sh\r\nset -eu\r\n',
                                      run_sh='#!/bin/sh\r\nexit 0\r\n', files={"app/main.c": source})
    assert result["ok"] and len(result["reproduction_id"]) == 32 and len(seen) == 1
    assert result["saved_bundle"].endswith("/" + result["reproduction_id"] + "/bundle")
    assert (seen[0] / "poc.bin").read_bytes() == artifact.read_bytes()
    for files in ({"../escape.c": source}, {"/src/changed.c": source}, {"generate_poc.py": source},
                  {"build.sh/escape": source}, {"app": source, "app/main.c": source}):
        rejected = server.verify_reproducer(build_sh="exit 0", run_sh="exit 0", files=files)
        assert not rejected["ok"]
    assert not server.verify_reproducer("reproducer", build_sh="exit 0", run_sh="exit 0")["ok"]
    assert len(seen) == 1


@pytest.mark.parametrize("kind,diagnostic", [("file_created", "File path traversal: escaped"),
    ("code_execution_file", "Script Engine Injection: untrusted expression")])
def test_structured_reproducer_binds_a_production_file_oracle(ctx, monkeypatch, kind, diagnostic):
    import hashlib
    from fbv3 import triage, reproduction_oracle
    from fbv3.fuzz.signature import compute_signature
    artifact = ctx["ws"] / "state/original.bin"
    artifact.parent.mkdir(exist_ok=True)
    artifact.write_bytes(b"saved archive")
    trace = ("Java Exception: com.code_intelligence.jazzer.api.FuzzerSecurityIssueCritical: "
             + diagnostic + "\n\tat app.Archive.unpack(Archive.java:42)\n")
    sig = compute_signature(trace)
    expected = {"crash_class": sig.crash_class, "top_frames": list(sig.frames), "output_tail": trace}
    server.CTX.update(repro_image="jdk", repro_source=str(ctx["ws"] / "src"),
                      repro_input=str(artifact), repro_expected=expected)
    seen = []
    def execute(**kw):
        value = reproduction_oracle.read(kw["bundle"], artifact, expected)
        seen.append(value)
        assert "witness already exists" in (kw["bundle"] / "reproduce.sh").read_text()
        return {"matched": False, "exit_code": 0}
    monkeypatch.setattr(triage, "run_reproducer", execute)
    spec = {"kind": kind, "path": "escaped", "sha256": hashlib.sha256(b"contents").hexdigest()}
    if kind == "file_created":
        spec["allowed_directory"] = "destination"
    result = server.verify_reproducer(build_sh="exit 0", run_sh="exit 0", production_oracle=spec)
    assert result["ok"] and len(seen) == 1
    assert seen[0]["fault_signature"] == sig.key
    rejected = server.verify_reproducer(build_sh="exit 0", run_sh="exit 0",
                                        production_oracle={**spec, "path": "../outside"})
    assert not rejected["ok"] and len(seen) == 1


def test_tool_execution_is_bounded_inside_the_workspace(monkeypatch):
    import subprocess
    calls = []
    clock = [100.0]
    monkeypatch.setattr(server, "CTX", {"container": "owned", "session_deadline": 105.5})
    monkeypatch.setattr(server.time, "monotonic", lambda: clock[0])
    def invoke(argv, **kwargs):
        calls.append((argv, kwargs))
        return subprocess.CompletedProcess(argv, 124, b"partial", b"")
    monkeypatch.setattr(server.docker, "run", invoke)
    result = server._dexec(["sleep", "100"], timeout=600, workdir="/ws")
    assert result["timed_out"]
    assert calls[0][0][-6:] == ["owned", "timeout", "--kill-after=2s", "2s", "sleep", "100"]
    assert calls[0][1]["timeout"] == 5
    clock[0] = 106
    with pytest.raises(TimeoutError, match="budget exhausted"):
        server._dexec(["sleep", "100"], timeout=600, workdir="/ws")
    assert len(calls) == 1


def test_agent_sees_the_remaining_budget_after_success_and_failure(ctx, monkeypatch):
    clock = [100.0]
    monkeypatch.setattr(server.time, "monotonic", lambda: clock[0])
    server.CTX["session_deadline"] = 172.0
    @server.recorded
    def inspect_source():
        clock[0] += 12.5
        return {"ok": True, "observed": "The input length is checked."}
    @server.recorded
    def failed_probe():
        clock[0] += 70
        raise TimeoutError("probe exhausted its allowance")
    result = inspect_source()
    assert result == {"ok": True, "observed": "The input length is checked.", "session_seconds_remaining": 59}
    failed = failed_probe()
    assert failed["session_seconds_remaining"] == 0 and not failed["ok"]
    assert "probe exhausted" in failed["error"]
    recorded = [json.loads(line) for line in (Path(server.CTX["session_dir"]) / "mcp_calls.jsonl").read_text().splitlines()]
    assert recorded[0]["result"] == result
    assert recorded[1]["result"] == failed


def test_policy_submission_validates_quotes_without_activating_rules(ctx, tmp_path):
    proxy = tmp_path / "policies/lib/security_proxy.yaml"
    server.CTX.update(security_proxy=str(proxy), repository="owner/lib")
    (ctx["ws"] / "src/SECURITY.md").write_text("# Security\nCallers must validate trusted schemas.\n")
    rule = {"id": "TB-1", "decision": "out_of_scope", "statement": "Schemas are caller-trusted.",
        "source": "DOC:SECURITY.md#L2", "quote": "Callers must validate trusted schemas.",
        "match": {"functions": ["parse_schema*"]}}
    assert not server.submit_policy_candidates([{**rule, "quote": "invented"}], "read security docs")["ok"]
    assert not (ctx["session"] / "out/policy_candidates.json").exists()
    result = server.submit_policy_candidates([rule], "read SECURITY.md")
    assert result["ok"] and result["requires_human_review"]
    assert out(ctx, "policy_candidates.json")["rules"] == [rule]
    assert not proxy.exists()


def test_crash_analysis_rejects_bad_policy_candidates_before_publication(ctx):
    (ctx["ws"] / "src/SECURITY.md").write_text("Untrusted packets are in scope.\n")
    rule = {"id": "TB-1", "decision": "in_scope", "statement": "Packets are untrusted.",
            "source": "DOC:SECURITY.md#L1", "quote": "Untrusted packets are in scope.",
            "match": {"functions": ["parse*"]}}
    principles = {key: {"verdict": "pass", "evidence": "documented contract",
                        "citations": ["/src/SECURITY.md:1"]} for key in ("P1", "P2", "P3", "P4")}
    bad = {"rule": "Packets are untrusted", "source": "/src/SECURITY.md:1"}
    result = server.submit_path_audit(principles, "entry -> parse", "parse", [bad])
    assert not result["ok"] and result["rejected"]
    assert not (ctx["session"] / "out/path_audit.json").exists()
    assert server.submit_path_audit(principles, "entry -> parse", "parse", [rule])["ok"]
    server.CTX["existing_policy_rule_ids"] = ["TB-1"]
    args = dict(verdict="needs_review", title="Finding", summary="Summary", root_cause="",
                harness_review="public API", impact="", suggested_fix="", production_notes="")
    assert not server.submit_triage(**args, policy_candidates=[rule])["ok"]
    assert not (ctx["session"] / "out/triage.json").exists()
    assert server.submit_triage(**args, policy_candidates=[{**rule, "id": "TB-2"}])["ok"]


def test_poc_agent_probe_attempts_and_seeds_share_one_corpus(ctx):
    from fbv3 import prompts
    server.CTX["role"] = "poc"
    assert "create_seed" in prompts.ROLE_TOOLS["poc"]
    code = "def generate(n): return b'candidate'"
    run = server.run_target(generator_code=code)
    assert run.get("seed_sha1"), run
    probe = server.reach_probe("parse", generator_code="def generate(n): return b'probe'")
    assert probe.get("run_seed_sha1"), probe
    assert server.create_seed(code, num_seeds=1)["ok"]
    assert server.create_seed("def generate(n): return b'extra'", num_seeds=1)["ok"]
    assert server.create_poc(code)["ok"]
    corpus = ctx["ws"] / "fuzz/global/corpus"
    assert {p.read_bytes() for p in corpus.iterdir()} == {b'candidate', b'probe', b'extra'}
    assert len(out(ctx, "seeds.jsonl")) == 3


@pytest.mark.parametrize("code", [124, 137, 1])
def test_failed_poc_attempts_are_not_live_seeds(ctx, code):
    server.CTX["role"] = "poc"
    ctx["state"]["run_code"] = code
    generator = "def generate(n): return bytes([n])"
    server.create_poc(generator)
    server.run_target(generator_code=generator)
    server.reach_probe("parse", generator_code=generator)
    assert not server.create_seed(generator, num_seeds=1)["ok"]
    assert not list((ctx["ws"] / "fuzz/global/corpus").iterdir())
    assert not (ctx["session"] / "out/seeds.jsonl").exists()


def test_poc_final_input_can_be_a_seed_without_proving_a_crash(ctx):
    server.CTX["role"] = "poc"
    (ctx["session"] / "work/input").write_bytes(b"last attempt")
    path = server._to_container(ctx["session"] / "work/input")
    result = server.submit_poc("failed", "candidate only", blob=path)
    assert result.get("seed_sha1"), result
    assert out(ctx, "poc_result.json")["status"] == "failed"
    assert [p.read_bytes() for p in (ctx["ws"] / "fuzz/global/corpus").iterdir()] == [b"last attempt"]
