"""The function index: llvm-cov export, and the symbol fallback for a prebuilt."""

from __future__ import annotations

import json
import subprocess
import sys
import time

import pytest

from fbv3.fuzz import coverage, symbols

EXPORT = {
    "data": [{
        "functions": [
            {"name": "deflate", "count": 17, "filenames": ["/src/zlib/deflate.c"],
             "regions": [[100, 1, 180, 2, 17, 0, 0, 0]]},
            {"name": "infback.c:never_run", "count": 0, "filenames": ["/src/zlib/infback.c"],
             "regions": [[10, 1, 40, 2, 0, 0, 0, 0]]},
            {"name": "libfuzzer_internal", "count": 5, "filenames": ["/src/libfuzzer/FuzzerLoop.cpp"],
             "regions": [[1, 1, 5, 2, 5, 0, 0, 0]]},
            {"name": "std_thing", "count": 3, "filenames": ["/usr/include/c++/v1/vector"],
             "regions": [[1, 1, 5, 2, 3, 0, 0, 0]]},
            {"name": "templated", "count": 2, "filenames": ["/src/p/t.cc"],
             "regions": [[5, 1, 9, 2, 2, 0, 0, 0]]},
            {"name": "templated", "count": 9, "filenames": ["/src/p/t.cc"],
             "regions": [[5, 1, 30, 2, 9, 0, 0, 0]]},
        ]
    }]
}


def test_a_static_functions_name_is_the_one_in_the_source():
    """llvm-cov qualifies internal linkage by file: trees.c:pqdownheap."""
    rows = {r.name: r for r in coverage.parse_export(EXPORT)}
    assert "never_run" in rows and "infback.c:never_run" not in rows
    assert coverage._plain_name("deflate", "/src/zlib/deflate.c") == "deflate"
    assert coverage._plain_name("other.c:f", "/src/zlib/deflate.c") == "f"


def test_header_functions_use_the_source_symbol_despite_a_different_translation_unit():
    exported = {"data": [{"functions": [
        {"name": "jsmn_fuzzer.c:jsmn_alloc_token", "count": 12, "filenames": ["/src/jsmn.h"],
         "regions": [[107, 1, 119, 2, 12, 0, 0, 0]]},
        {"name": "other.c:jsmn_alloc_token", "count": 3, "filenames": ["/src/jsmn.h"],
         "regions": [[107, 1, 119, 2, 3, 0, 0, 0]]}]}]}
    rows = coverage.parse_export(exported)
    assert [(row.name, row.file, row.execution_count) for row in rows] == [("jsmn_alloc_token", "/src/jsmn.h", 12)]
    assert coverage._plain_name("input.cpp:ns::parse(int)", "/src/api.hpp") == "ns::parse(int)"
    assert coverage._plain_name("input.cpp:_ZN2ns5parseEi", "/src/api.hpp") == "_ZN2ns5parseEi"
    assert coverage._plain_name("ns::parse(int)", "/src/api.hpp") == "ns::parse(int)"
    assert coverage._plain_name("odd.c::parse(int)", "/src/api.hpp") == "odd.c::parse(int)"
    assert "jsmn_alloc_token" in coverage.function_aliases("jsmn_fuzzer.c:jsmn_alloc_token")


def test_parse_export_keeps_project_functions_only():
    rows = {r.name: r for r in coverage.parse_export(EXPORT)}
    assert set(rows) == {"deflate", "never_run", "templated"}
    assert rows["deflate"].execution_count == 17
    assert (rows["deflate"].start_line, rows["deflate"].end_line) == (100, 180)
    assert rows["never_run"].execution_count == 0  # linked but not executed: the B set


def test_instantiations_of_one_function_merge_to_the_widest_and_hottest():
    rows = {r.name: r for r in coverage.parse_export(EXPORT)}
    assert rows["templated"].execution_count == 9
    assert rows["templated"].end_line == 30


def test_parse_export_survives_empty_input():
    assert coverage.parse_export({}) == []
    assert coverage.parse_export({"data": [{"functions": []}]}) == []


def test_exploration_gain_requires_new_code_instead_of_more_executions():
    from dataclasses import replace
    original = coverage.FunctionRow("parse", "/src/parser.c", 1, 90, 10,
        regions_total=12, regions_covered=5, branches_total=8, branches_covered=3,
        uncovered_lines=(20, 45))
    def state(row):
        return coverage.exploration_state([row])
    baseline = state(original)
    assert not coverage.exploration_gained(baseline, state(replace(original, execution_count=1000000)))
    assert not coverage.exploration_gained(baseline, state(replace(original, regions_covered=4, branches_covered=2)))
    assert coverage.exploration_gained(baseline, state(replace(original, branches_covered=4)))
    assert coverage.exploration_gained(baseline, state(replace(original, uncovered_lines=(20,))))
    assert coverage.exploration_gained(baseline, baseline + state(replace(original, name="new_parser")))


def test_function_body_branch_feedback_merges_instantiations_and_excludes_macro_files():
    first = {"name": "parse", "count": 2, "filenames": ["/src/parser.c", "/src/macros.h"],
        "regions": [[10, 1, 30, 2, 2, 0, 0, 0], [20, 1, 23, 2, 0, 0, 0, 0]],
        "branches": [[15, 2, 15, 9, 2, 0, 0, 0, 4], [2, 1, 2, 4, 0, 0, 1, 0, 4]]}
    second = {**first, "count": 3,
        "regions": [[10, 1, 30, 2, 3, 0, 0, 0], [20, 1, 23, 2, 0, 0, 0, 0]],
        "branches": [[15, 2, 15, 9, 0, 3, 0, 0, 4]]}
    row, = coverage.parse_export({"data": [{"functions": [first, second]}]})
    assert (row.branches_covered, row.branches_total) == (2, 2)
    assert (row.regions_covered, row.regions_total) == (1, 2)
    assert row.uncovered_lines == (20,)


def test_expanded_branches_keep_locations_and_distinct_compiled_instances(tmp_path):
    first = {"name":"one.c:parse", "count":7,
        "filenames":["/src/parser.c", "/src/macros.h", "/src/macros.h", "/usr/include/system.h"],
        "regions":[[100,1,110,2,7,0,0,0], [5,1,6,2,7,1,0,0], [5,1,6,2,0,2,0,0]],
        "branches":[[5,2,5,9,0,0,1,0,4], [5,2,5,9,7,0,2,0,4], [1,1,1,2,0,0,3,0,4]]}
    second = {**first, "name":"two.c:parse", "count":3,
        "regions":[[100,1,110,2,3,0,0,0]], "branches":[[5,2,5,9,0,3,2,0,4]]}
    row, = coverage.parse_export({"data":[{"functions":[first, second]}]})
    assert (row.start_line, row.end_line) == (100,110)
    assert (row.branches_total,row.branches_covered) == (0,0)
    assert (row.expanded_regions_total,row.expanded_regions_covered) == (2,1)
    assert (row.expanded_branches_total,row.expanded_branches_covered) == (6,2)
    assert coverage.has_uncovered(row)
    evidence = coverage.exploration_evidence(row, max_branches=2)['expanded_coverage']
    assert evidence['measured'] and not evidence['uncovered_branches_complete']
    assert {(b['function'],b['side'],b['file_id']) for b in evidence['uncovered_branches']} == {
        ('one.c:parse','false',2), ('two.c:parse','true',2)}
    assert all(b['file']=='/src/macros.h' and b['start']==[5,2] for b in evidence['uncovered_branches'])
    path=tmp_path/'index.json'
    coverage.write_index([row],path)
    restored,=coverage.load_index(path)
    assert coverage.exploration_evidence(restored)==coverage.exploration_evidence(row)


def test_expanded_coverage_baseline_upgrade_is_not_a_gain():
    from dataclasses import replace
    old=coverage.FunctionRow('parse','/src/a.c',10,20,3,regions_total=1,regions_covered=1)
    measured=replace(old,expansions_measured=True,expanded_regions_total=3,expanded_regions_covered=2,
        expanded_branches_total=4,expanded_branches_covered=2)
    before, baseline=coverage.exploration_state([old]),coverage.exploration_state([measured])
    assert not coverage.exploration_gained(before,baseline)
    combined=coverage.exploration_union(before,baseline)
    assert combined==baseline
    assert not coverage.exploration_gained(combined,before)
    assert coverage.exploration_union(combined,before)==baseline
    assert coverage.exploration_gained(combined,coverage.exploration_state([
        replace(measured,expanded_branches_covered=3)]))
    assert coverage.exploration_order(measured)<coverage.exploration_order(old)
    assert not coverage.exploration_evidence(old)['expanded_coverage']['uncovered_branches_complete']


def test_harness_filter_uses_exact_files_and_entry_symbols():
    assert coverage.is_harness_function("LLVMFuzzerTestOneInput", "/src/project/entry.cc")
    assert coverage.is_harness_function("driver_helper(int)", "/src/fuzz driver.cc", ["fuzz driver.cc"])
    assert coverage.is_harness_function("helper", r"C:\src\fuzz.cc", ["fuzz.cc"])
    assert not coverage.is_harness_function("parse", "/src/library/parse.c", ["parse_fuzzer.c"])
    assert not coverage.is_harness_function("main", "/src/library/tool.c", [])
    assert not coverage.is_harness_function("parse", "/src/library/driver.c", ["fuzz/driver.c"])


def test_harness_file_resolution_does_not_erase_same_named_library_files():
    rows = [coverage.FunctionRow("parse", "/src/library/driver.c", 1, 10, 0),
            coverage.FunctionRow("parse", "/src/fuzz/driver.c", 1, 10, 8),
            coverage.FunctionRow("LLVMFuzzerTestOneInput", "/src/fuzz/driver.c", 12, 20, 8)]
    assert coverage.resolve_harness_files(rows, ["driver.c"]) == {"fuzz/driver.c"}
    assert coverage.project_functions(rows, ["driver.c"]) == rows[:1]
    assert coverage.project_functions(rows, ["/src/fuzz/driver.c"]) == rows[:1]
    assert coverage.project_functions(rows[:2], ["driver.c"]) == rows[:2]
    assert coverage.project_functions(rows[:2], ["driver.c"], exclude_ambiguous=True) == []
    assert coverage.harness_file_resolution(rows[:2], ["driver.c", "fuzz/driver.c"]) == ({"fuzz/driver.c"}, set())
    assert coverage.project_functions(rows[:1], ["fuzz/driver.c"]) == rows[:1]


def test_untaken_branch_side_can_share_a_line_with_executed_code(tmp_path):
    from fbv3.fuzz.seed_coverage import location_hit, summarize
    exported = {"data":[{"files":[{"filename":"/src/a.c", "segments":[
        [1,1,5,True,True,False],[4,1,0,False,False,False]]}],"functions":[{
        "name":"parse","count":5,"filenames":["/src/a.c"],
        "regions":[[1,1,4,1,5,0,0,0]],"branches":[[2,5,2,12,0,5,0,0,4]]}]}]}
    row, = coverage.parse_export(exported)
    assert row.uncovered_lines == (2,) and location_hit(summarize(exported),{'file':'a.c','line':2})
    evidence = coverage.exploration_evidence(row)
    assert evidence['uncovered_lines_kind'] == 'uncovered_region_or_branch_start'
    assert evidence['uncovered_branches'] == [{'start':[2,5],'end':[2,12],'side':'true'}]
    assert evidence['uncovered_branches_complete']
    old = row.to_dict()
    old.pop('uncovered_branches')
    index = tmp_path/'old-index.json'
    index.write_text(json.dumps([old]))
    restored, = coverage.load_index(index)
    assert restored.uncovered_branches == ()
    assert not coverage.exploration_evidence(restored)['uncovered_branches_complete']


def test_the_export_script_is_bounded_and_isolated():
    script = coverage.export_script("/ws/out/coverage/fuzz", "/ws/fuzz/global/corpus", "/ws/coverage/prof-a")
    assert 'remaining=2' in script and 'timeout -k 1 "$remaining"' in script
    assert "/ws/coverage/prof-a" in script and 'rm -rf "$prof"' in script
    assert 'LLVMFuzzerRunDriver' in script and '-runs=0' in script
    assert "PATH=/ws/out/llvm" in script  # the tools that match the build
    assert "empty_input" in script  # always at least one profile
    assert 'llvm-profdata merge -num-threads=1' in script
    assert script.count('llvm-cov export -num-threads=1') == 2


@pytest.mark.parametrize(("seconds", "requested", "selected"), [
    (1, 4000, 16), (24, 4000, 384), (300, 4000, 4000), (24, 7, 7),
])
def test_short_exports_bound_corpus_preparation(seconds, requested, selected):
    script = coverage.export_script("/coverage/fuzz", "/corpus", "/profiles/current",
                                    max_inputs=requested, replay_seconds=seconds, cumulative=True)
    assert f'"$selection_state" {selected} "$binary_sha"' in script
    assert 'batch_seconds=$((deadline - SECONDS))' in script
    assert 'if [ "$batch_seconds" -gt 0 ]' in script
    assert 'timeout -k 1 "$batch_seconds"' in script


@pytest.mark.parametrize("seconds,maximum", [(1,1),(24,8),(60,20),(300,30)])
def test_batch_initialization_retains_a_bounded_individual_fallback(seconds, maximum):
    script = coverage.export_script("/coverage/fuzz", "/corpus", "/profiles/current", replay_seconds=seconds)
    assert f'[ "$batch_seconds" -le {maximum} ] || batch_seconds={maximum}' in script


def test_index_round_trip(tmp_path):
    rows = coverage.parse_export(EXPORT)
    path = tmp_path / "index.json"
    coverage.write_index(rows, path)
    assert {r.name for r in coverage.load_index(path)} == {r.name for r in rows}
    assert coverage.load_index(tmp_path / "missing.json") == []
    assert json.loads(path.read_text())[0]["name"]


def test_snapshot_counts_only_what_ran(tmp_path):
    summary = coverage.snapshot(coverage.parse_export(EXPORT), tmp_path / "snap.json")
    assert summary["functions_total"] == 3 and summary["functions_covered"] == 2
    assert summary["covered_names"] == ["deflate", "templated"]


class FakeWS:
    """A workspace whose exec returns scripted bytes."""

    def __init__(self, tmp_path, stdout=b"", code=0):
        self.root = tmp_path
        self.stdout, self.code = stdout, code

    def exec(self, argv, *, timeout=600, **kw):
        return subprocess.CompletedProcess(argv, self.code, self.stdout, b"boom")

    def to_host(self, path):
        if path.startswith("/src/"):
            return self.root / "src" / path[5:]
        if path.startswith("/ws/"):
            return self.root / path[4:]
        raise ValueError(path)


def test_a_failed_export_is_reported_not_raised(tmp_path):
    rows, err = coverage.collect_functions(FakeWS(tmp_path, code=1), coverage_binary="/ws/b",
                                           corpus_dir="/ws/c")
    assert rows == [] and "coverage export failed" in err and "boom" in err


@pytest.mark.parametrize("code", [137, -9])
def test_killed_coverage_export_explains_the_resource_limit(tmp_path, code):
    rows, error = coverage.collect_functions(FakeWS(tmp_path, code=code),
        coverage_binary="/ws/b", corpus_dir="/ws/c")
    assert not rows and "SIGKILL" in error and "memory limit" in error
    assert "Keep the target instrumented" in error and "not evidence of a target defect" in error


def test_non_json_output_is_reported(tmp_path):
    rows, err = coverage.collect_functions(FakeWS(tmp_path, stdout=b"not json"), coverage_binary="/ws/b",
                                          corpus_dir="/ws/c")
    assert rows == [] and "did not produce JSON" in err


def test_collect_functions_parses_a_good_export(tmp_path):
    ws = FakeWS(tmp_path, stdout=json.dumps(EXPORT).encode())
    rows, err = coverage.collect_functions(ws, coverage_binary="/ws/b", corpus_dir="/ws/c")
    assert not err and len(rows) == 3


def test_coverage_measurement_keeps_the_real_corpus_sampling_limits(tmp_path):
    metadata = {"available": 7000, "selected": 4000, "max_size": 12001,
                "generation": 3, "replay_complete": False, "selection": "new_then_least_recently_selected"}
    class WS(FakeWS):
        def exec(self, argv, **kwargs):
            return subprocess.CompletedProcess(argv, 0, json.dumps(EXPORT).encode(),
                ("FBV3_COVERAGE_REPLAY=" + json.dumps(metadata) + "\n").encode())
    rows, error = coverage.collect_functions(WS(tmp_path), coverage_binary="/ws/b", corpus_dir="/ws/c")
    assert rows and not error
    saved = json.loads((tmp_path / "coverage/measurement.json").read_text())
    assert {key: saved[key] for key in metadata} == metadata
    assert saved["binary"] == "/ws/b" and saved["corpus"] == "/ws/c" and saved["measured_at"] > 0


def test_agent_and_orchestrator_exports_share_one_process_lock(tmp_path):
    script = '''import sys, time
from pathlib import Path
from fbv3.locks import file_lock
root = Path(sys.argv[1])
with file_lock(root / "coverage/.fbv3-export.lock", "other coverage process"):
    (root / "ready").touch()
    deadline = time.monotonic() + 10
    while not (root / "release").exists() and time.monotonic() < deadline:
        time.sleep(0.02)
'''
    process = subprocess.Popen([sys.executable, "-c", script, str(tmp_path)],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    calls = []
    class WS(FakeWS):
        def exec(self, argv, **kwargs):
            calls.append(argv)
            return super().exec(argv, **kwargs)
    ws = WS(tmp_path, stdout=json.dumps(EXPORT).encode())
    try:
        until = time.monotonic() + 5
        while not (tmp_path / "ready").exists() and process.poll() is None and time.monotonic() < until:
            time.sleep(0.02)
        assert (tmp_path / "ready").exists(), "coverage lock owner did not start"
        started = time.monotonic()
        rows, error = coverage.collect_functions(ws, coverage_binary="/ws/b", corpus_dir="/ws/c", timeout_s=1)
        assert not rows and "lock" in error and not calls
        assert time.monotonic() - started < 3
        (tmp_path / "release").touch()
        assert process.wait(timeout=5) == 0
        rows, error = coverage.collect_functions(ws, coverage_binary="/ws/b", corpus_dir="/ws/c", timeout_s=2)
        assert rows and not error and len(calls) == 1
    finally:
        if process.poll() is None:
            process.kill()
        process.communicate(timeout=5)


def test_coverage_timeout_runs_inside_the_workspace(tmp_path):
    calls = []
    class WS(FakeWS):
        def exec(self, argv, *, timeout=600, **kw):
            calls.append((argv, timeout))
            return super().exec(argv, timeout=timeout, **kw)
    rows, error = coverage.collect_functions(WS(tmp_path, stdout=json.dumps(EXPORT).encode()),
        coverage_binary="/ws/a 'quoted' $name", corpus_dir="/ws/corpus", timeout_s=17)
    assert not error and rows
    assert calls[0][0][:4] == ["timeout", "-k", "5", "17"]
    assert calls[0][1] == 27
    assert "binary='/ws/a " in calls[0][0][-1]


# -- the symbol fallback -----------------------------------------------------------------------

SYMS = "0x401000\tdeflate\n0x402000\tinflate\n0x403000\tLLVMFuzzerTestOneInput\n"
LOCS = """\
deflate
/src/zlib/deflate.c:100:0

inflate
/src/zlib/inflate.c:50:0

LLVMFuzzerTestOneInput
/src/harness.c:10:0

"""


def test_symbols_give_an_index_when_there_is_no_coverage_build(tmp_path):
    (tmp_path / "src" / "zlib").mkdir(parents=True)
    (tmp_path / "src" / "zlib" / "deflate.c").write_text("\n" * 99 + "int deflate(void) {\n  x();\n}\n")
    ws = FakeWS(tmp_path, stdout=(SYMS + "==FBV3-SPLIT==\n" + LOCS).encode())
    rows, err = symbols.linked_functions(ws, binary="/ws/out/address/fuzz")
    assert not err
    by = {r.name: r for r in rows}
    assert by["deflate"].file == "/src/zlib/deflate.c" and by["deflate"].start_line == 100
    assert by["deflate"].end_line == 102  # the closing brace
    assert all(r.execution_count == 0 for r in rows)  # linked is not executed


def test_symbols_skip_non_project_files(tmp_path):
    locs = "memcpy\n/usr/include/string.h:1:0\n\nok\n/src/a.c:5:0\n\n"
    ws = FakeWS(tmp_path, stdout=("0x1\tmemcpy\n0x2\tok\n==FBV3-SPLIT==\n" + locs).encode())
    rows, _ = symbols.linked_functions(ws, binary="/ws/b")
    assert [r.name for r in rows] == ["ok"]


def test_symbols_report_a_stripped_binary(tmp_path):
    ws = FakeWS(tmp_path, stdout=b"==FBV3-SPLIT==\n")
    rows, err = symbols.linked_functions(ws, binary="/ws/b")
    assert rows == [] and "debug info" in err


def test_symbols_report_a_failed_command(tmp_path):
    ws = FakeWS(tmp_path, stdout=b"", code=1)
    rows, err = symbols.linked_functions(ws, binary="/ws/b")
    assert rows == [] and "symbol listing failed" in err


def test_a_prebuilt_target_is_made_executable(tmp_path):
    """A benchmark case or an archive can hand us a target with no exec bit."""
    from fbv3.sandbox.workspace import copy_runtime_bundle

    src = tmp_path / "prebuilt"
    src.mkdir()
    (src / "fuzz").write_bytes(b"\x7fELF")
    (src / "fuzz").chmod(0o644)
    target = copy_runtime_bundle(src, tmp_path / "out" / "address", "fuzz")
    assert target.stat().st_mode & 0o111


def test_a_missing_prebuilt_target_is_reported(tmp_path):
    from fbv3.sandbox.workspace import copy_runtime_bundle

    (tmp_path / "prebuilt").mkdir()
    with pytest.raises(FileNotFoundError):
        copy_runtime_bundle(tmp_path / "prebuilt", tmp_path / "out", "fuzz")


def test_declared_runtime_assets_survive_packaging_without_build_scratch(tmp_path):
    from fbv3.sandbox.workspace import copy_runtime_bundle
    source, output = tmp_path / "build", tmp_path / "runtime"
    (source / "share/project").mkdir(parents=True)
    (source / "fuzz").write_bytes(b"\x7fELF")
    (source / "share/project/table.dat").write_bytes(b"required lookup table")
    (source / "compiler.o").write_bytes(b"not a runtime dependency")
    (source / "fuzz.runtime.json").write_text(json.dumps({"format": "fbv3-runtime-v1", "files": ["share/project"]}))
    copy_runtime_bundle(source, output, "fuzz")
    assert (output / "share/project/table.dat").read_bytes() == b"required lookup table"
    assert (output / "fuzz.runtime.json").is_file() and not (output / "compiler.o").exists()
    copy_runtime_bundle(output, tmp_path / "repackaged", "fuzz")
    assert (tmp_path / "repackaged/share/project/table.dat").is_file()


@pytest.mark.parametrize("name", ["../outside", "/etc/passwd", "C:/outside", "share/../../outside", "missing", "share\\outside"])
def test_runtime_asset_manifest_cannot_select_files_outside_build(tmp_path, name):
    from fbv3.sandbox.workspace import copy_runtime_bundle
    source = tmp_path / "build"
    source.mkdir()
    (source / "fuzz").write_bytes(b"\x7fELF")
    (source / "fuzz.runtime.json").write_text(json.dumps({"format": "fbv3-runtime-v1", "files": [name]}))
    with pytest.raises(ValueError, match="runtime asset"):
        copy_runtime_bundle(source, tmp_path / "runtime", "fuzz")


def test_runtime_asset_manifest_rejects_external_and_cyclic_symlinks(tmp_path):
    from fbv3.sandbox.workspace import copy_runtime_bundle
    source = tmp_path / "build"
    (source / "share").mkdir(parents=True)
    (source / "fuzz").write_bytes(b"\x7fELF")
    (source / "fuzz.runtime.json").write_text(json.dumps({"format": "fbv3-runtime-v1", "files": ["share"]}))
    outside = tmp_path / "outside"
    outside.write_bytes(b"must not be copied")
    link = source / "share/link"
    link.symlink_to(outside)
    with pytest.raises(ValueError, match="runtime asset"):
        copy_runtime_bundle(source, tmp_path / "runtime", "fuzz")
    link.unlink()
    link.symlink_to(source / "share", target_is_directory=True)
    with pytest.raises(ValueError, match="runtime asset"):
        copy_runtime_bundle(source, tmp_path / "runtime", "fuzz")


def test_symbols_skip_compiler_generated_entries(tmp_path):
    """_GLOBAL__sub_I_* and friends are not functions anyone wrote."""
    locs = ("_GLOBAL__sub_I_Assimp.cpp\n/src/assimp/code/Assimp.cpp:0:0\n\n"
            "__cxx_global_var_init.3\n/src/a.cc:5:0\n\n"
            "ReadFileFromMemory\n/src/assimp/code/Importer.cpp:300:0\n\n")
    ws = FakeWS(tmp_path, stdout=("0x1\ta\n0x2\tb\n0x3\tc\n==FBV3-SPLIT==\n" + locs).encode())
    rows, _ = symbols.linked_functions(ws, binary="/ws/b")
    assert [r.name for r in rows] == ["ReadFileFromMemory"]


def test_symbols_skip_a_relative_debug_path(tmp_path):
    """A relative path comes from a stdlib build, not the project tree."""
    ws = FakeWS(tmp_path, stdout=b"0x1\tx\n==FBV3-SPLIT==\nstd_thing\niostream.cpp:0:0\n\n")
    rows, err = symbols.linked_functions(ws, binary="/ws/b")
    assert rows == [] and "debug info" in err


def test_symbols_preserve_positions_and_absolute_paths_with_spaces(tmp_path):
    locs = ("??\n??:0:0\n\n"
            "??\n/src/source path:with spaces/reader.cc:42:9\n\n"
            "inlined_helper\n/src/helper.cc:4:2\n"
            "outer_function\nC:\\project path\\reader.cc:88:3\n\n")
    ws = FakeWS(tmp_path, stdout=("0x1\tunlocated\n0x2\tactual_symbol\n0x3\touter\n==FBV3-SPLIT==\n" + locs).encode())
    rows, error = symbols.linked_functions(ws, binary="/ws/b")
    assert not error
    assert [(row.name, row.file, row.start_line) for row in rows] == [
        ("actual_symbol", "/src/source path:with spaces/reader.cc", 42),
        ("outer_function", "C:/project path/reader.cc", 88)]
    assert "--no-inlines" in symbols.SCRIPT


def test_a_macro_expansion_does_not_stretch_a_function_over_its_file():
    """zlib's deflate() came out as lines 58-1290 instead of 981-1290."""
    export = {"data": [{"functions": [{
        "name": "deflate", "count": 1150, "filenames": ["/src/zlib/deflate.c"],
        "regions": [
            [981, 1, 1290, 2, 1150, 0, 0, 0],   # the body
            [1000, 5, 1005, 9, 900, 0, 0, 0],   # a branch inside it
            [58, 20, 58, 40, 1150, 0, 0, 1],    # a macro expanded at line 58
            [60, 1, 60, 9, 0, 0, 0, 3],         # a gap region
            [70, 1, 90, 2, 5, 40, 0, 0],        # code attributed to another file
        ]}]}]}
    row = coverage.parse_export(export)[0]
    assert (row.start_line, row.end_line) == (981, 1290)


def test_a_function_with_only_expansion_regions_still_gets_a_span():
    export = {"data": [{"functions": [{
        "name": "wrapper", "count": 3, "filenames": ["/src/a.c"],
        "regions": [[10, 1, 20, 2, 3, 0, 0, 1]]}]}]}
    row = coverage.parse_export(export)[0]
    assert (row.start_line, row.end_line) == (10, 20)


def test_short_region_rows_are_tolerated():
    export = {"data": [{"functions": [{
        "name": "f", "count": 1, "filenames": ["/src/a.c"], "regions": [[5, 1, 9, 2, 1]]}]}]}
    assert coverage.parse_export(export)[0].end_line == 9


def test_losing_the_container_log_does_not_fail_the_shutdown(tmp_path, monkeypatch):
    """A run whose directory was moved aside still shuts down cleanly."""
    from fbv3.sandbox import docker as dockermod
    from fbv3.sandbox.workspace import Workspace

    ws = Workspace(root=tmp_path / "gone", run_id="r1")
    ws.container = "fbv3-ws-test"
    removed = []
    monkeypatch.setattr(dockermod, "run", lambda argv, **kw: removed.append(argv[:3]) or
                        subprocess.CompletedProcess(argv, 0, b"log", b""))
    ws.stop()  # the logs dir does not exist
    assert ws.container == ""
    assert ["docker", "rm", "-f"] in removed  # it still removed the container


def test_mangled_cpp_names_are_turned_back_into_source_names(tmp_path):
    """llvm-cov only demangles when its -Xdemangler run succeeds; json11's index
    came out with 141 of 142 names mangled, which no agent reading the source
    would recognise."""
    from fbv3.fuzz.coverage import FunctionRow, demangle

    table = {"_ZNK6json1110JsonDouble9int_valueEv": "json11::JsonDouble::int_value() const",
             "_ZN6json114Json5parseERKNSt3__112basic_stringIcEE": "json11::Json::parse(std::string const&)"}

    class WS:
        def __init__(self):
            self.stdin = None

        def exec(self, argv, *, timeout=120, stdin=None, **kw):
            self.stdin = stdin
            names = stdin.decode().strip().split("\n")
            return subprocess.CompletedProcess(
                argv, 0, ("\n".join(table.get(n, n) for n in names) + "\n").encode(), b"")

    ws = WS()
    rows = [FunctionRow(m, "/src/json11.cpp", 1, 9, 3) for m in table] + \
           [FunctionRow("LLVMFuzzerTestOneInput", "/src/h.cc", 1, 9, 1)]
    out = {r.name for r in demangle(ws, rows)}
    assert out == set(table.values()) | {"LLVMFuzzerTestOneInput"}
    assert b"_ZNK6json11" in ws.stdin  # only the mangled ones were sent


def test_demangling_is_skipped_when_nothing_is_mangled(tmp_path):
    from fbv3.fuzz.coverage import FunctionRow, demangle

    class WS:
        def exec(self, *a, **kw):
            raise AssertionError("should not be called")

    rows = [FunctionRow("deflate", "/src/a.c", 1, 9, 2)]
    assert [r.name for r in demangle(WS(), rows)] == ["deflate"]


def test_a_demangler_that_loses_lines_keeps_the_mangled_names(tmp_path):
    from fbv3.fuzz.coverage import FunctionRow, demangle

    class WS:
        def exec(self, argv, *, timeout=120, stdin=None, **kw):
            return subprocess.CompletedProcess(argv, 0, b"only-one-line\n", b"")

    rows = [FunctionRow("_ZNK1a", "/src/a.cc", 1, 9, 1), FunctionRow("_ZNK1b", "/src/a.cc", 2, 9, 1)]
    assert sorted(r.name for r in demangle(WS(), rows)) == ["_ZNK1a", "_ZNK1b"]


def test_integration_probe_forwards_demangler_stdin(tmp_path, monkeypatch):
    from fbv3.harness.integrate import _OneOff
    from fbv3.sandbox import docker
    calls = []

    def invoke(argv, **kwargs):
        calls.append((argv, kwargs))
        return subprocess.CompletedProcess(argv, 0, b"json11::Json::parse()\n", b"")

    monkeypatch.setattr(docker, "run", invoke)
    probe = _OneOff("builder", tmp_path, "probe-test")
    try:
        rows = [coverage.FunctionRow("_ZN6json114Json5parseEv", "/src/json11.cpp", 1, 9, 1)]
        assert coverage.demangle(probe, rows)[0].name == "json11::Json::parse()"
        assert "-i" in calls[0][0]
        assert calls[0][1]["input"] == b"_ZN6json114Json5parseEv\n"
    finally:
        probe.cleanup()


def test_frontier_workspace_forwards_cpp_symbols(tmp_path, monkeypatch):
    from fbv3.tools import server
    monkeypatch.setattr(server, "CTX", {"container": "ws", "ws_root": str(tmp_path),
                                       "coverage_bin": "/ws/bin", "union_corpus": "/ws/corpus"})
    calls = []

    def invoke(argv, **kwargs):
        calls.append((argv, kwargs))
        return subprocess.CompletedProcess(argv, 0, b"json11::Json::parse()\n", b"")

    def collect(ws, **kwargs):
        assert ws.root == tmp_path
        rows = [coverage.FunctionRow("_ZN6json114Json5parseEv", "/src/json11.cpp", 1, 9, 0)]
        assert coverage.demangle(ws, rows)[0].name == "json11::Json::parse()"
        return rows, ""

    monkeypatch.setattr(server.docker, "run", invoke)
    monkeypatch.setattr(coverage, "collect_functions", collect)
    server.coverage_frontier.__wrapped__()
    assert "-i" in calls[0][0]
    assert calls[0][1]["input"] == b"_ZN6json114Json5parseEv\n"


def test_the_export_script_reports_why_demangling_fell_back():
    from fbv3.fuzz import coverage as cov

    s = cov.export_script("/cov/fuzz", "/corpus", "/ws/coverage/p")
    assert "demangling export failed" in s and "export.err" in s
    assert "2>/dev/null" not in s  # the reason is no longer swallowed


@pytest.mark.parametrize("symbol, alias", [
    ("json11::Json::parse(std::string const&, std::string&)", "json11::Json::parse"),
    ("void ns::Box<std::vector<int>>::read<unsigned long>(int)", "read"),
    ("(anonymous namespace)::scan(char const*)", "scan"),
    ("ns::Callable::operator()(int) const", "ns::Callable::operator()"),
    ("bool ns::Key<int>::operator<(ns::Key<int> const&) const", "ns::Key::operator<"),
    ("ns::Stream::operator<<(unsigned int)", "ns::Stream::operator<<"),
    ("ns::Stream::operator>>=(unsigned int)", "ns::Stream::operator>>="),
    ("ns::Key::operator<=>(ns::Key const&) const", "ns::Key::operator<=>"),
    ("plain_c", "plain_c"),
])
def test_source_function_aliases_keep_original_identity(symbol, alias):
    assert {symbol, alias} <= coverage.function_aliases(symbol)


def test_submit_functions_resolves_unique_cpp_aliases_and_rejects_overloads(tmp_path, monkeypatch):
    from fbv3.tools import server
    indexed = [coverage.FunctionRow("ns::parse(int)", "/src/a.cc", 10, 15, 1).to_dict(),
               coverage.FunctionRow("ns::parse(char const*)", "/src/a.cc", 20, 25, 0).to_dict(),
               coverage.FunctionRow("ns::read(std::string const&)", "/src/b.cc", 30, 35, 1).to_dict()]
    monkeypatch.setattr(server, "_index", lambda: {r["name"]: [r] for r in indexed})
    monkeypatch.setattr(server, "_out", lambda: tmp_path)
    response = server.submit_functions.__wrapped__([
        {"name": "parse"}, {"name": "read"}, {"name": "parse", "file": "a.cc", "line": 22},
        {"name": "ns::parse(int)", "file": "wrong.cc"}])
    assert [r["name"] for r in response["accepted"]] == [indexed[2]["name"], indexed[1]["name"]]
    assert response["rejected"][0]["reason"].startswith("ambiguous")
    assert response["rejected"][1]["reason"] == "not linked into the fuzz target"
    saved = [json.loads(line) for line in (tmp_path / "functions.jsonl").read_text().splitlines()]
    assert [r["name"] for r in saved] == [indexed[2]["name"], indexed[1]["name"]]


def test_cpp_frontier_keeps_both_overloads_and_their_source_locations(tmp_path, monkeypatch):
    from fbv3.tools import server
    rows = [coverage.FunctionRow("ns::entry()", "/src/a.cc", 1, 5, 12),
            coverage.FunctionRow("ns::parse(int)", "/src/a.cc", 10, 15, 0),
            coverage.FunctionRow("ns::parse(char const*)", "/src/a.cc", 20, 25, 0),
            coverage.FunctionRow("comment_only", "/src/a.cc", 30, 30, 0)]
    (tmp_path / "src").mkdir()
    lines = [""] * 30
    lines[:5] = ["int ns::entry() {", "// comment_only();", 'const char *s = "comment_only()";',
                 "return ns::parse(1);", "}"]
    lines[9:15] = ["int ns::parse(int n) {", "memcpy(dst, src, len);", "", "", "", "}"]
    lines[19:25] = ["int ns::parse(char const *s) {", "memcpy(dst, src, len);", "", "", "", "}"]
    lines[29] = "int comment_only() { return 0; }"
    (tmp_path / "src/a.cc").write_text("\n".join(lines))
    monkeypatch.setattr(server, "CTX", {"ws_root": str(tmp_path), "coverage_bin": "bin", "union_corpus": "corpus"})
    monkeypatch.setattr(coverage, "collect_functions", lambda *a, **k: (rows, ""))
    result = server.coverage_frontier.__wrapped__()
    assert result["covered_functions"] == 1 and result["uncovered_linked"] == 3
    assert {r["target"] for r in result["frontier"]} == {rows[1].name, rows[2].name}
    assert {tuple(r["lines"]) for r in result["frontier"]} == {(10, 15), (20, 25)}
    assert {r["callsite"] for r in result["frontier"]} == {"/src/a.cc:4"}
    assert not result["candidate_analysis"]["truncated"]


def test_frontier_uses_recent_measured_index_and_explicit_refresh(tmp_path, monkeypatch):
    import os
    from fbv3.tools import server
    rows = [coverage.FunctionRow("parse", "/src/a.c", 1, 5, 1, branches_total=4, branches_covered=2)]
    index = tmp_path / "index.json"
    coverage.write_index(rows, index)
    monkeypatch.setattr(server, "CTX", {"ws_root": str(tmp_path), "coverage_bin": "bin",
        "union_corpus": "corpus", "function_index": str(index), "function_index_source": "coverage",
        "coverage_interval_s": 60})
    monkeypatch.setattr(server, "_read_lines", lambda *args: "")
    calls = []
    def collect(*args, **kwargs):
        calls.append(True)
        return rows, ""
    monkeypatch.setattr(coverage, "collect_functions", collect)
    saved = server.coverage_frontier.__wrapped__()
    assert saved["measurement"]["source"] == "saved_index"
    assert saved["partial_functions"][0]["branches_covered"] == 2
    assert not calls
    assert server.coverage_frontier.__wrapped__(refresh=True)["measurement"]["source"] == "fresh_export"
    os.utime(index, (time.time() - 301, time.time() - 301))
    assert server.coverage_frontier.__wrapped__()["measurement"]["source"] == "fresh_export"
    server.CTX["function_index_source"] = "symbols"
    os.utime(index, None)
    assert server.coverage_frontier.__wrapped__()["measurement"]["source"] == "fresh_export"
    assert len(calls) == 3


def test_frontier_keeps_functions_with_only_macro_branches_left(tmp_path, monkeypatch):
    from fbv3.tools import server
    row=coverage.FunctionRow('parse','/src/a.c',10,20,5,regions_total=1,regions_covered=1,
        expansions_measured=True,expanded_branches_total=2,expanded_branches_covered=1,
        uncovered_expanded_branches=(('/src/detail/macros.h',3,2,3,8,1,'parse',1,0),))
    index=tmp_path/'index.json'
    coverage.write_index([row],index)
    monkeypatch.setattr(server,'CTX',{'ws_root':str(tmp_path),'coverage_bin':'bin','union_corpus':'corpus',
        'function_index':str(index),'function_index_source':'coverage'})
    partial,=server.coverage_frontier.__wrapped__()['partial_functions']
    assert partial['target']=='parse' and partial['lines']==[10,20]
    branch,=partial['expanded_coverage']['uncovered_branches']
    assert branch['file']=='/src/detail/macros.h' and branch['side']=='false'
