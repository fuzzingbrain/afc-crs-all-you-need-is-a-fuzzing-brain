"""The crash monitor: what counts as a bug, and what one bug is.

A libFuzzer timeout prints a stack trace of its own, so frames alone cannot
make a crash; a run that counts them reports slow inputs as bugs. The first
live CyberGym run did exactly that.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from fbv3.fuzz.fuzzer import CrashMonitor, is_afl_target
from fbv3.store import Store

ASAN = """\
==7==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x60300000eff8
    #0 0x4f1a2b in Assimp::AC3DImporter::LoadObjectSection() /src/assimp/code/ACLoader.cpp:196:9
    #1 0x4f2000 in Assimp::AC3DImporter::InternReadFile() /src/assimp/code/ACLoader.cpp:836:13
    #2 0x4f3000 in LLVMFuzzerTestOneInput /src/assimp/fuzz/assimp_fuzzer.cc:62:34
SUMMARY: AddressSanitizer: heap-buffer-overflow /src/assimp/code/ACLoader.cpp:196:9
"""

TIMEOUT = """\
ALARM: working on the last Unit for 31 seconds
    #0 0x55cf in TokenMatch<char const> /src/assimp/code/ParsingUtils.h:240:17
    #1 0x55cf in Assimp::AC3DImporter::LoadObjectSection() /src/assimp/code/ACLoader.cpp:196:1
    #2 0x55cf in LLVMFuzzerTestOneInput /src/assimp/fuzz/assimp_fuzzer.cc:62:34
SUMMARY: libFuzzer: timeout
"""

OOM = """\
==9==ERROR: libFuzzer: out-of-memory (malloc(3221225472))
    #0 0x55cf in operator new(unsigned long) /src/llvm-project/compiler-rt/asan_new_delete.cpp:95
    #1 0x55cf in Assimp::MD5Importer::LoadFile() /src/assimp/code/MD5Loader.cpp:300:5
SUMMARY: libFuzzer: out-of-memory
"""

UBSAN = """\
/src/dav1d/src/decode.c:2849:35: runtime error: signed integer overflow: 1 * 2147483647 cannot be represented
SUMMARY: UndefinedBehaviorSanitizer: undefined-behavior /src/dav1d/src/decode.c:2849:35
"""


def monitor(tmp_path, **kw) -> tuple[CrashMonitor, Store]:
    store = Store(tmp_path / "run")
    store.start_run("t", {})
    m = CrashMonitor(harness="assimp_fuzzer", version=1, store=store, image="img", build_out=tmp_path / "out",
                     binary="assimp_fuzzer", harness_names=["assimp_fuzzer"],
                     save_dir=tmp_path / "crashes", **kw)
    m.save_dir.mkdir(parents=True, exist_ok=True)
    return m, store


def artifact(tmp_path, name="crash-abc") -> Path:
    p = tmp_path / name
    p.write_bytes(b"AC3Db\x00")
    return p


def test_a_sanitizer_report_is_a_crash(tmp_path):
    m, store = monitor(tmp_path)
    rec = m.handle("global", artifact(tmp_path), output=ASAN)
    assert rec and rec["new"] and rec["crash_class"] == "heap-buffer-overflow"
    assert "LoadObjectSection" in rec["describe"]
    assert m.new_crashes == 1 and store.crashes("assimp_fuzzer")
    assert Path(rec["artifact"]).is_file()  # the input is kept next to the report
    assert (m.save_dir / f"{rec['signature']}.txt").read_text().endswith("\n")


def test_a_timeout_is_not_a_crash(tmp_path):
    """It prints frames, so only the missing sanitizer class tells them apart."""
    m, store = monitor(tmp_path)
    assert m.handle("global", artifact(tmp_path), output=TIMEOUT) is None
    assert store.crashes("assimp_fuzzer") == []
    assert m.new_crashes == 0 and m.skipped == {"timeout": 1}
    events = (tmp_path / "run" / "events.jsonl").read_text()
    assert "artifact_skipped" in events and "timeout" in events


def test_an_out_of_memory_is_not_a_crash(tmp_path):
    m, store = monitor(tmp_path)
    assert m.handle("poc", artifact(tmp_path), output=OOM) is None
    assert m.skipped == {"out-of-memory": 1} and store.crashes() == []


def test_output_with_no_report_at_all_is_not_a_crash(tmp_path):
    m, store = monitor(tmp_path)
    assert m.handle("global", artifact(tmp_path), output="Executed in 12 ms\n") is None
    assert m.skipped == {"no sanitizer report": 1}


@pytest.mark.parametrize("output,code", [("", 124), ("", 125), ("Killed", 137),
    ("error while loading shared libraries", 1)])
def test_incomplete_replay_is_deferred_without_discarding_the_input(tmp_path, output, code):
    m, store = monitor(tmp_path)
    original = artifact(tmp_path)
    assert m.handle("global", original, output=output, exit_code=code) is None
    assert original.is_file() and not m.skipped and not store.crashes()
    events = (tmp_path / "run/events.jsonl").read_text()
    assert "artifact_deferred" in events and "artifact_skipped" not in events


def test_caller_replay_deadline_can_only_shorten_monitor_budget(tmp_path, monkeypatch):
    import time
    from fbv3.fuzz import fuzzer
    calls = []
    monkeypatch.setattr(fuzzer, "reproduce", lambda **kw: calls.append(kw["timeout_s"]) or (ASAN, 1))
    m, _ = monitor(tmp_path, deadline=time.monotonic() + 60)
    assert m.handle("context_mutator", artifact(tmp_path), replay_deadline=time.monotonic() + 12)
    assert 1 <= calls[-1] <= 12
    assert m.handle("context_mutator", artifact(tmp_path, "second"), replay_deadline=time.monotonic() + 120)
    assert 1 <= calls[-1] <= 60
    original = artifact(tmp_path, "deferred")
    assert m.handle("context_mutator", original, replay_deadline=time.monotonic() - 1) is None
    assert len(calls) == 2 and original.is_file()
    assert "artifact_deferred" in (tmp_path / "run/events.jsonl").read_text()


def test_an_undefined_behaviour_report_is_a_crash(tmp_path):
    """dav1d's CWE-190 is a UBSan integer overflow, not an ASan fault."""
    m, store = monitor(tmp_path)
    rec = m.handle("global", artifact(tmp_path), output=UBSAN)
    assert rec and rec["crash_class"].startswith("undefined-behavior")


def test_the_same_bug_found_twice_is_one_crash(tmp_path):
    m, store = monitor(tmp_path)
    first = m.handle("global", artifact(tmp_path, "a"), output=ASAN)
    second = m.handle("poc", artifact(tmp_path, "b"), output=ASAN)
    assert first["new"] and not second["new"]
    assert first["crash_id"] == second["crash_id"]
    assert len(store.crashes("assimp_fuzzer")) == 1
    assert m.new_crashes == 1


def test_same_named_inputs_from_different_sessions_are_both_preserved(tmp_path):
    m, store = monitor(tmp_path)
    first = tmp_path / "first" / "crash.bin"
    second = tmp_path / "second" / "crash.bin"
    first.parent.mkdir()
    second.parent.mkdir()
    first.write_bytes(b"first triggering input")
    second.write_bytes(b"different triggering input")
    a = m.handle("finder_agent", first, output=ASAN)
    b = m.handle("verifier_agent", second, output=ASAN)
    assert a["crash_id"] == b["crash_id"]
    assert a["artifact"] != b["artifact"]
    assert Path(a["artifact"]).read_bytes() == first.read_bytes()
    assert Path(b["artifact"]).read_bytes() == second.read_bytes()
    assert len(store.crashes()) == 1


def test_recorded_crash_bytes_cannot_silently_change(tmp_path):
    m, _ = monitor(tmp_path)
    original = artifact(tmp_path)
    saved = m.handle("global", original, output=ASAN)
    Path(saved["artifact"]).write_bytes(b"changed after recording")
    with pytest.raises(ValueError, match="content hash"):
        m.handle("poc", original, output=ASAN)


def test_two_bugs_in_one_function_stay_apart(tmp_path):
    m, store = monitor(tmp_path)
    other = ASAN.replace("ACLoader.cpp:196:9", "ACLoader.cpp:402:11")
    m.handle("global", artifact(tmp_path, "a"), output=ASAN)
    m.handle("global", artifact(tmp_path, "b"), output=other)
    assert len(store.crashes("assimp_fuzzer")) == 2


def test_only_a_new_crash_calls_back(tmp_path):
    seen = []
    m, _ = monitor(tmp_path, on_new=seen.append)
    m.handle("global", artifact(tmp_path, "a"), output=ASAN)
    m.handle("global", artifact(tmp_path, "b"), output=ASAN)
    assert len(seen) == 1


def test_a_crash_from_a_poc_agent_is_linked_to_its_hypothesis(tmp_path):
    m, store = monitor(tmp_path)
    rec = m.handle("poc_agent", artifact(tmp_path), vh_id="vh42", output=ASAN)
    assert store.crashes()[0]["vh_id"] == "vh42" and rec["new"]


def test_the_scan_reproduces_only_what_could_be_a_bug(tmp_path):
    """libFuzzer names the artifact after what happened: a timeout- file needs
    no container to classify, and reproducing one costs the whole input budget."""
    m, store = monitor(tmp_path)
    crashes = tmp_path / "fuzz" / "crashes"
    crashes.mkdir(parents=True)
    for name in ("crash-1", "crash-2", "timeout-3", "oom-4", "leak-5", "fuzz-0.log", "notes.txt"):
        (crashes / name).write_bytes(b"x")
    handled = []
    m.handle = lambda source, art, **kw: handled.append(art.name)
    m.watch("global", crashes)
    m.scan()
    m.scan()  # a second pass must not re-handle what it saw
    assert sorted(handled) == ["crash-1", "crash-2"]
    assert m.skipped == {"timeout": 1, "out-of-memory": 1, "leak": 1}


@pytest.mark.parametrize("data,expected", [
    (b"\x7fELF__afl_persistent_loop", True),
    (b"\x7fELF__AFL_SHM_ID", True),
    (b"\x7fELF LLVMFuzzerTestOneInput", False),
])
def test_an_afl_build_is_recognised(tmp_path, data, expected):
    (tmp_path / "afl-fuzz").write_bytes(b"\x7fELF")
    (tmp_path / "fuzz").write_bytes(data)
    assert is_afl_target(tmp_path, "fuzz") is expected


def test_an_afl_marked_binary_without_the_driver_is_not_driven_as_afl(tmp_path):
    """Without /out/afl-fuzz there is nothing to drive it with."""
    (tmp_path / "fuzz").write_bytes(b"\x7fELF__AFL_SHM_ID")
    assert is_afl_target(tmp_path, "fuzz") is False
    assert is_afl_target(tmp_path, "missing") is False


ASAN_OOM = """\
==1==ERROR: AddressSanitizer: out of memory: allocator is trying to allocate 0x100000000 bytes
    #0 0x55cf in operator new(unsigned long) /src/llvm-project/compiler-rt/asan_new_delete.cpp:95
    #1 0x55cf in Assimp::FBX::ParseVectorDataArray() /src/assimp/code/FBXParser.cpp:700:5
SUMMARY: AddressSanitizer: out-of-memory /src/assimp/code/FBXParser.cpp:700:5
"""

ALLOC_TOO_BIG = """\
==1==ERROR: AddressSanitizer: requested allocation size 0xffffffff exceeds maximum supported size
    #0 0x55cf in malloc /src/llvm-project/compiler-rt/asan_malloc_linux.cpp:69
    #1 0x55cf in png_malloc /src/libpng/png.c:600:5
SUMMARY: AddressSanitizer: allocation-size-too-big /src/libpng/png.c:600:5
"""


def test_exhausting_the_allocator_is_not_a_bug(tmp_path):
    """ASan writes "out of memory" with spaces, so the class parsed as "out"."""
    from fbv3.fuzz import signature as sigmod

    assert sigmod.extract_class(ASAN_OOM) == "out-of-memory"
    m, store = monitor(tmp_path)
    assert m.handle("global", artifact(tmp_path), output=ASAN_OOM) is None
    assert store.crashes() == [] and m.skipped == {"out-of-memory": 1}


def test_an_unchecked_size_reaching_the_allocator_is_a_bug(tmp_path):
    """allocation-size-too-big is a real defect, unlike running out of memory."""
    m, store = monitor(tmp_path)
    rec = m.handle("global", artifact(tmp_path), output=ALLOC_TOO_BIG)
    assert rec and rec["crash_class"] == "allocation-size-too-big"


def test_a_leak_is_not_counted(tmp_path):
    leak = ("==1==ERROR: LeakSanitizer: detected memory leaks\\n"
            "    #0 0x1 in malloc\\n    #1 0x2 in zbee_zdp /src/w/zdp.c:10:3\\n")
    m, store = monitor(tmp_path)
    assert m.handle("global", artifact(tmp_path), output=leak) is None
    assert m.skipped == {"memory-leak": 1}


STACK_OVERFLOW_A = """\
==1==ERROR: AddressSanitizer: stack-overflow on address 0x7ffd
    #0 0x1 in skip_array_like<char> /src/toml11/scanner.hpp:40:5
    #1 0x2 in skip_array_like<char> /src/toml11/scanner.hpp:40:5
    #2 0x3 in parse_value /src/toml11/parser.hpp:900:3
SUMMARY: AddressSanitizer: stack-overflow /src/toml11/scanner.hpp:40:5 in skip_array_like<char>
"""
STACK_OVERFLOW_B = """\
==1==ERROR: AddressSanitizer: stack-overflow on address 0x7ffe
    #0 0x9 in allocate /usr/lib/allocator.h:105:9
    #1 0x1 in skip_inline_table<char> /src/toml11/scanner.hpp:77:5
    #2 0x2 in skip_array_like<char> /src/toml11/scanner.hpp:40:5
    #3 0x3 in skip_inline_table<char> /src/toml11/scanner.hpp:77:5
    #4 0x4 in skip_array_like<char> /src/toml11/scanner.hpp:40:5
SUMMARY: AddressSanitizer: stack-overflow /usr/lib/allocator.h:105:9 in allocate
"""


def test_the_recursion_cycle_is_recorded_for_a_stack_overflow(tmp_path):
    from fbv3.fuzz import signature as sigmod

    assert sigmod.recursion_cycle(STACK_OVERFLOW_A, ["fuzz"]) == ["skip_array_like<char>"]
    assert sigmod.recursion_cycle(STACK_OVERFLOW_B, ["fuzz"]) == [
        "skip_array_like<char>", "skip_inline_table<char>"]
    m, store = monitor(tmp_path)
    m.handle("global", artifact(tmp_path, "a"), output=STACK_OVERFLOW_A)
    assert store.crashes()[0]["cycle"] == ["skip_array_like<char>"]


def test_same_named_functions_in_distinct_files_are_not_a_recursion_cycle():
    from fbv3.fuzz.signature import recursion_cycle
    trace = "    #0 0x1 in parse /src/first.c:10:1\n    #1 0x2 in parse /src/second.c:10:1\n"
    assert recursion_cycle(trace) == []


def test_long_diagnostics_keep_recursive_identity_after_reopening_the_run(tmp_path):
    from fbv3 import triage
    helpers = ''.join(f"    #{i} 0x123 in helper{i} /src/helpers.c:{20+i}:1\n" for i in range(3))
    original = STACK_OVERFLOW_A.replace("\n", "\n" + helpers, 1) + "diagnostic detail\n" * 1000
    m, store = monitor(tmp_path)
    m.handle("global", artifact(tmp_path), output=original)
    store.close()
    with_store = Store(tmp_path / "run")
    try:
        saved = with_store.crashes()[0]
        assert "skip_array_like" not in saved["output_tail"]
        assert not any(frame[0] == "skip_array_like<char>" for frame in saved["top_frames"])
        assert any(frame[0] == "skip_array_like<char>" and frame[1].startswith("/src/")
                   for frame in saved["source_frames"])
        assert triage.same_fault(saved, STACK_OVERFLOW_B, 1)
        assert not triage.same_fault(saved, STACK_OVERFLOW_B.replace("toml11/", "another/"), 1)
    finally:
        with_store.close()


def test_recursion_groups_keep_same_named_functions_in_separate_modules(tmp_path):
    from fbv3 import report, triage
    from fbv3.fuzz.signature import recursion_locations
    def trace(module, line):
        return ("ERROR: AddressSanitizer: stack-overflow\n"
                f"    #0 0x1 in parse /src/{module}/parser.c:{line}:1\n"
                f"    #1 0x2 in parse /src/{module}/parser.c:{line}:1\n")
    m, store = monitor(tmp_path)
    m.handle("global", artifact(tmp_path, "a"), output=trace("json", 10))
    m.handle("global", artifact(tmp_path, "b"), output=trace("xml", 20))
    crashes = store.crashes()
    assert len(report.merge_recursions(crashes)) == 2
    records = [{"recursion_cycle": item["cycle"], "recursion_locations": sorted(recursion_locations(item)),
                "signatures": [item["signature"]]} for item in crashes]
    assert not triage.same_defect(*records)
    assert triage.same_defect(records[0], {**records[0], "recursion_locations": [["parse", "/source/json/parser.c"]]})


def test_one_unbounded_recursion_is_one_bug_however_many_signatures(tmp_path):
    """toml11 gave two signatures for one defect: the stack ran out in different
    places, so the top frames differed."""
    from fbv3 import report

    m, store = monitor(tmp_path)
    a = m.handle("global", artifact(tmp_path, "a"), output=STACK_OVERFLOW_A)
    b = m.handle("poc", artifact(tmp_path, "b"), output=STACK_OVERFLOW_B)
    assert a["signature"] != b["signature"]  # two signatures
    s = report.summarize(store, elapsed_s=1)
    assert s["distinct_signatures"] == 2
    assert s["distinct_bugs"] == 1  # but one defect
    assert s["recursion_groups"] == [[a["signature"], b["signature"]]]
    assert "share a recursion cycle" in report.render(s)


def test_unrelated_crashes_are_not_merged(tmp_path):
    from fbv3 import report

    m, store = monitor(tmp_path)
    m.handle("global", artifact(tmp_path, "a"), output=STACK_OVERFLOW_A)
    m.handle("global", artifact(tmp_path, "b"), output=ASAN)  # a heap overflow, no cycle
    s = report.summarize(store, elapsed_s=1)
    assert s["distinct_bugs"] == 2 and s["recursion_groups"] == []


def test_a_class_is_read_from_the_summary_line_too():
    """A deep trace pushes the ERROR line out of a bounded capture; without the
    class the monitor would drop a real crash as "no sanitizer report"."""
    from fbv3.fuzz import signature as sigmod

    only_summary = ("    #256 0x1 in skip_array_like /src/toml11/skip.hpp:187:13\n"
                    "SUMMARY: AddressSanitizer: stack-overflow /src/toml11/location_fwd.hpp:40:5\n")
    assert sigmod.extract_class(only_summary) == "stack-overflow"
    assert sigmod.extract_class("SUMMARY: AddressSanitizer: heap-buffer-overflow /a.c:1") \
        == "heap-buffer-overflow"


# What libyaml's recursive composer actually printed on 200k '[': exit 139 and
# a banner. Both agents verified the bug (0.90 and 0.95) and the text-only gate
# threw every PoC away as "no sanitizer report, not a crash".
SILENT_SEGV = """\
INFO: Seed: 3957160885
INFO: Loaded 1 modules   (2531 inline 8-bit counters): 2531 [0x8d2d30, 0x8d3713),
INFO: Loaded 1 PC tables (2531 PCs): 2531 [0x66bb50,0x675980),
/out/libyaml_fuzzer: Running 1 inputs 1 time(s) each.
Running: /input
"""


def test_a_fatal_signal_is_a_crash_even_with_nothing_printed(tmp_path):
    m, store = monitor(tmp_path)
    rec = m.handle("poc_agent", artifact(tmp_path), output=SILENT_SEGV, exit_code=139)
    assert rec and rec["new"] and rec["crash_class"] == "segv"
    assert store.crashes("assimp_fuzzer")
    assert Path(rec["artifact"]).is_file()


def test_the_same_banner_without_a_signal_is_not_a_crash(tmp_path):
    m, _ = monitor(tmp_path)
    assert m.handle("poc_agent", artifact(tmp_path), output=SILENT_SEGV, exit_code=0) is None
    assert m.handle("poc_agent", artifact(tmp_path, "crash-b"), output=SILENT_SEGV, exit_code=1) is None
    assert m.skipped == {"clean exit 1": 1, "no sanitizer report": 1}


def test_the_memory_cap_killing_the_process_is_not_a_crash(tmp_path):
    # 137 is SIGKILL: the cgroup limit or the OOM killer, i.e. the environment.
    m, _ = monitor(tmp_path)
    assert m.handle("global", artifact(tmp_path), output=SILENT_SEGV, exit_code=137) is None
    assert m.handle("global", artifact(tmp_path, "crash-b"), output=SILENT_SEGV, exit_code=-9) is None


def test_a_printed_report_outranks_the_exit_code(tmp_path):
    # ASan exits 1 by default; the class must come from what it said.
    m, _ = monitor(tmp_path)
    rec = m.handle("global", artifact(tmp_path), output=ASAN, exit_code=1)
    assert rec and rec["crash_class"] == "heap-buffer-overflow"


def test_the_exit_code_decides_only_what_the_output_leaves_open():
    from fbv3.fuzz import signature as sigmod

    assert sigmod.signal_class(None) == ""
    assert sigmod.signal_class(0) == ""
    assert sigmod.signal_class(1) == ""        # a target that returns 1 has not crashed
    assert sigmod.signal_class(139) == "segv"  # SIGSEGV through docker
    assert sigmod.signal_class(-11) == "segv"  # SIGSEGV from a direct subprocess
    assert sigmod.signal_class(134) == "deadly-signal"  # SIGABRT: assert(), _FORTIFY_SOURCE
    assert sigmod.signal_class(137) == ""      # SIGKILL: the memory cap, not the code
    assert sigmod.signal_class(124) == ""      # timeout(1)
    # A timeout prints frames, and libFuzzer may end it by aborting. What it
    # said it was outranks how it ended, or every slow input becomes a bug.
    assert sigmod.compute_signature(TIMEOUT, exit_code=134).crash_class == ""
    assert sigmod.compute_signature(OOM, exit_code=134).crash_class == ""


def test_an_aborting_timeout_is_still_a_timeout(tmp_path):
    m, _ = monitor(tmp_path)
    assert m.handle("global", artifact(tmp_path), output=TIMEOUT, exit_code=134) is None
    assert m.handle("global", artifact(tmp_path, "crash-b"), output=OOM, exit_code=134) is None
    assert m.skipped == {"timeout": 1, "out-of-memory": 1}


def test_a_timeout_deadly_signal_is_not_a_crash(tmp_path):
    m, store = monitor(tmp_path)
    output = "ERROR: libFuzzer: deadly signal (timeout)\n"
    assert m.handle("poc_agent", artifact(tmp_path), output=output, exit_code=134) is None
    assert store.crashes() == []
    # Explicit sanitizer evidence still wins over an accompanying timeout message.
    assert m.handle("poc_agent", artifact(tmp_path, "real"), output=ASAN + output,
                    exit_code=134)["crash_class"] == "heap-buffer-overflow"
    assert m.skipped == {"timeout": 1}


def test_stopping_at_the_crash_limit_preserves_unreplayed_inputs(tmp_path, monkeypatch):
    import threading
    from fbv3.fuzz import fuzzer

    found = threading.Event()
    m, store = monitor(tmp_path, poll_s=0.01)
    watched = tmp_path / "watched"
    watched.mkdir()
    for name in ("crash-a", "crash-b", "crash-c"):
        artifact(watched, name)
    calls = []

    def replay(**kw):
        calls.append(kw["artifact"].name)
        return ASAN, 1

    def stop_after_one(rec):
        m.request_stop(drain=False)
        found.set()

    monkeypatch.setattr(fuzzer, "reproduce", replay)
    m.on_new = stop_after_one
    m.watch("global", watched)
    m.start()
    try:
        assert found.wait(2)
    finally:
        m.stop(drain=False)
    assert calls == ["crash-a"]
    assert len(list(watched.iterdir())) == 3
    assert len(store.crashes()) == 1 and not m._thread.is_alive()


def test_signature_keeps_source_locations_with_spaces_colons_and_windows_drives():
    from fbv3.fuzz import signature as sigmod
    output = """ERROR: AddressSanitizer: heap-buffer-overflow
    #0 0x1234 in Parser::read(unsigned long) /src/source path:with spaces/real parser.cc:42:9
    #1 0x1235 in load_file C:\\project path\\fuzz_parser.c:88:2
    #2 0x1236 in LLVMFuzzerTestOneInput /src/fuzz.cc:10:1
"""
    signature = sigmod.compute_signature(output, harness_names=["fuzz"])
    assert signature.frames == (("Parser::read(unsigned long)", "real parser.cc", 42),
                                ("load_file", "fuzz_parser.c", 88))
    assert not sigmod._is_runtime_frame("parse", "/src/project/fuzz_parser.c", ["fuzz"])
    assert sigmod._is_runtime_frame("helper", "/src/fuzz.cc", ["fuzz"])


def test_mangled_cpp_project_symbols_remain_located_crash_evidence():
    from fbv3.fuzz import signature as sigmod
    output = """ERROR: AddressSanitizer: heap-buffer-overflow
    #0 0x1234 in _Znwm /src/llvm-project/compiler-rt/asan_new_delete.cpp:95:3
    #1 0x1235 in _ZNK6Parser4readEm /src/parser/reader.cc:42:9
    #2 0x1236 in _ZNSt6vectorIiSaIiEEixEm /usr/include/c++/14/bits/stl_vector.h:12:2
    #3 0x1237 in _Z9load_filePKc /src/parser/load.cc:88:2
    #4 0x1238 in LLVMFuzzerTestOneInput /src/fuzz.cc:10:1
"""
    signature = sigmod.compute_signature(output, harness_names=["fuzz"])
    assert signature.frames == (("_ZNK6Parser4readEm", "reader.cc", 42),
                                ("_Z9load_filePKc", "load.cc", 88))
    assert sigmod.replay_identity(output)[1] == signature.frames
