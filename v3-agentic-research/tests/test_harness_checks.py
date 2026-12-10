"""The principle checks and the reachability verdict: AGF's gate, made to bite.

In AGF P3/P4 were never enforced and P5 was inconsistent between the checker
and the generator prompt; these tests pin all of that down.
"""

from __future__ import annotations

import pytest

from fbv3.harness import smoke
from fbv3.harness.principles import PRINCIPLES, classify_reachability, principles_text, static_findings

GOOD = """
#include <stdint.h>
#include <stdlib.h>
#include "zlib.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 1) return 0;
  uLongf dlen = size * 2 + 32;
  Bytef *dest = (Bytef *)malloc(dlen);
  if (!dest) return 0;
  compress2(dest, &dlen, data, size, data[0] % 10);
  free(dest);
  return 0;
}
"""


def of(findings, principle=None, severity=None):
    return [f for f in findings
            if (principle is None or f.principle == principle)
            and (severity is None or f.severity == severity)]


def test_a_correct_harness_has_no_findings():
    assert static_findings(GOOD) == []


def test_a_missing_entry_point_is_an_error():
    f = static_findings("int main(void) { return 0; }")
    assert of(f, "P1", "error")
    assert any("LLVMFuzzerTestOneInput" in x.message for x in f)
    assert any("main()" in x.message for x in f)


def test_exit_and_abort_are_warnings_with_a_line():
    f = of(static_findings(GOOD.replace("return 0;\n}", "abort();\n}")), "P1", "warning")
    assert f and f[0].line > 1


def test_a_members_own_exit_is_not_flagged():
    """``obj->exit(x)`` and ``s.abort()`` are API calls, not the harness exiting."""
    code = GOOD.replace("free(dest);", "ctx->exit(1); s.abort(); free(dest);")
    assert of(static_findings(code), "P1", "warning") == []


def test_internal_headers_are_flagged_for_p3():
    for header in ("zlib_internal.h", "internal/deflate.h", "priv/x.h", "../src/deflate.c"):
        f = of(static_findings(GOOD.replace('#include "zlib.h"', f'#include "{header}"')), "P3")
        assert f, header


def test_sanitizer_headers_are_not_internal():
    code = GOOD.replace('#include "zlib.h"', '#include <sanitizer/msan_interface.h>\n#include "zlib.h"')
    assert of(static_findings(code), "P3") == []


def test_msan_requires_output_checks_only_for_an_msan_build():
    assert of(static_findings(GOOD, ("address",)), "P5") == []
    f = of(static_findings(GOOD, ("memory",)), "P5", "error")
    assert f and "__msan_check_mem_is_initialized" in f[0].message


def test_an_unguarded_msan_include_breaks_other_builds():
    """The AGF inconsistency: the checker wanted the include, the prompt forbade it."""
    bad = GOOD.replace('#include "zlib.h"', '#include <sanitizer/msan_interface.h>\n#include "zlib.h"')
    assert of(static_findings(bad, ("memory",)), "P5", "error")
    good = bad.replace('#include <sanitizer/msan_interface.h>',
                       "#if defined(__has_feature)\n#if __has_feature(memory_sanitizer)\n"
                       "#include <sanitizer/msan_interface.h>\n#endif\n#endif") \
               .replace("free(dest);", "__msan_check_mem_is_initialized(dest, dlen); free(dest);")
    assert of(static_findings(good, ("memory",)), "P5", "error") == []


# The guard that cost a run: libyaml's composer recurses once per nesting level
# and dies on 200k '[', and the generated harness skipped exactly that input --
# then said why, and the reviewer agreed with it.
FILTERING = """
#include <stdint.h>
#include <yaml.h>

/* Rough nesting-depth bound to avoid uninteresting stack exhaustion from
 * unbounded recursion in loader/dumper (libyaml has no depth limit). */
static int too_deep(const uint8_t *d, size_t n) { return n > 1000; }

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 3 || size > 65536) return 0;
  if (too_deep(data, size)) return 0;
  return 0;
}
"""


def test_a_harness_that_says_which_fault_it_keeps_out_fails_the_gate():
    f = of(static_findings(FILTERING), "P6", "error")
    assert len(f) == 1
    assert "stack exhaustion" in f[0].message
    assert f[0].line == 5  # the comment, not the guard it introduces


def test_an_upper_bound_on_the_input_is_a_warning():
    f = of(static_findings(FILTERING), "P6", "warning")
    assert len(f) == 1 and "65536" in f[0].message


def test_the_size_a_format_needs_is_not_a_filter():
    # "size < 1" is the header the API requires; only an upper bound throws
    # the fuzzer's longer inputs away.
    assert of(static_findings(GOOD), "P6") == []


def test_a_bound_that_is_not_an_early_return_is_not_a_filter():
    # Choosing a buffer size from the input is what the prompt asks for.
    src = GOOD.replace("uLongf dlen = size * 2 + 32;",
                       "uLongf dlen = size > 100000 ? 100000 : size * 2 + 32;")
    assert of(static_findings(src), "P6") == []


def test_a_filter_copied_from_the_project_is_still_the_agents_to_remove():
    # In integrate mode the agent writes build.sh plus a first harness, and it
    # may copy the project's own -- assimp's drops every input over 1MB "to
    # prevent OOMs and timeouts". Copied or written, it submitted the file and
    # the gate's feedback round is where it deletes the guard.
    upstream = "// Limit input size to 1MB to prevent OOMs and timeouts\n" + GOOD
    assert of(static_findings(upstream), "P6", "error")


@pytest.mark.parametrize("comment", ["/* avoid overflow wrap */",
    "/* Bound harness-only scratch allocation to prevent OOM. */",
    "/* Avoid arithmetic overflow when computing capacity for input storage. */",
    "/* Avoid overflow across chunk boundaries in input. */"])
def test_harness_internal_protection_needs_review_without_a_false_input_filter(comment):
    findings = static_findings(comment + "\n" + GOOD)
    assert not of(findings, "P6", "error")
    assert len(of(findings, "P6", "warning")) == 1
    assert "own arithmetic and storage" in of(findings, "P6", "warning")[0].message


def test_calling_an_input_filter_harness_protection_does_not_exempt_it():
    source = "/* Limit input size to prevent OOM in the harness. */\n" + GOOD
    assert of(static_findings(source), "P6", "error")


def test_the_prompt_text_matches_the_task_sanitizers():
    text = principles_text(("address",))
    assert "P4" in text and "P5" not in text
    assert "P5" in principles_text(("address", "memory"))
    for key, (title, _) in PRINCIPLES.items():
        if key != "P5":
            assert title in text


def test_reachability_verdicts():
    ok = classify_reachability({"edges": 500, "exec_s": 9000}, min_edges=20, min_exec_s=10,
                               crashed=False, ran=True)
    assert ok.verdict == "ok"
    dead = classify_reachability({"edges": 3, "exec_s": 9000}, min_edges=20, min_exec_s=10,
                                 crashed=False, ran=True)
    assert dead.verdict == "dead" and "3 edges" in dead.detail
    slow = classify_reachability({"edges": 500, "exec_s": 4}, min_edges=20, min_exec_s=10,
                                 crashed=False, ran=True)
    assert slow.verdict == "slow"
    assert classify_reachability({}, min_edges=20, min_exec_s=10, crashed=False, ran=False).verdict == "no_run"
    assert classify_reachability({"edges": 500}, min_edges=20, min_exec_s=10, crashed=True,
                                 ran=True).verdict == "crash"


LIBFUZZER_OUT = """\
INFO: Running with entropic power schedule (0xFF, 100).
#2	INITED cov: 21 ft: 22 corp: 1/1b exec/s: 0 rss: 33Mb
#512	NEW    cov: 118 ft: 140 corp: 9/23b lim: 8 exec/s: 25600 rss: 35Mb
stat::number_of_executed_units: 262144
"""


def test_smoke_parses_libfuzzer_counters_and_judges():
    out = smoke.judge(LIBFUZZER_OUT, seconds=10, min_edges=20, min_exec_s=10, harness_names=["fuzz"])
    assert out["stats"]["edges"] == 118 and out["stats"]["features"] == 140
    assert out["stats"]["exec_s"] == 25600
    assert out["verdict"] == "ok"


def test_smoke_reads_fork_mode_counters_without_a_colon():
    out = smoke.judge(LIBFUZZER_OUT.replace("exec/s: 25600", "exec/s 25600"), seconds=10, min_edges=20,
                      min_exec_s=10, harness_names=[])
    assert out["stats"]["exec_s"] == 25600


def test_smoke_falls_back_to_total_executions_for_the_rate():
    text = "INITED cov: 300 ft: 310 corp: 1/1b rss: 33Mb\nstat::number_of_executed_units: 1000\n"
    out = smoke.judge(text, seconds=10, min_edges=20, min_exec_s=10, harness_names=[])
    assert out["stats"]["exec_s"] == 100 and out["verdict"] == "ok"


def test_smoke_reports_a_crash_with_its_signature():
    text = LIBFUZZER_OUT + """
==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000078
    #0 0x4a1b2c in inflate /src/zlib/inflate.c:1234:5
    #1 0x4a2000 in LLVMFuzzerTestOneInput /src/fuzz.c:10:3
"""
    out = smoke.judge(text, seconds=10, min_edges=20, min_exec_s=10, harness_names=["fuzz"])
    assert out["verdict"] == "crash"
    assert "inflate" in out["detail"] and out["signature"]


def test_smoke_memory_exhaustion_is_never_an_interesting_crash():
    for code, diagnostic in ((71, "ERROR: libFuzzer: out-of-memory (used: 401Mb; limit: 384Mb)"),
                             (77, "ERROR: AddressSanitizer: out of memory: allocator is trying to allocate 0x100000000 bytes")):
        text = LIBFUZZER_OUT + "\n" + smoke.EXIT_MARK + str(code) + "\n" + diagnostic
        result = smoke.smoke(lambda *args: (0, text), binary="/out/fuzz", work_dir="/ws/logs",
                             seconds=5, min_edges=20, min_exec_s=10, harness_names=[])
        assert result["verdict"] == "resource_limit" and not result["signature"]
        assert result["exit_code"] == code and result["stats"]["edges"] == 118
        assert diagnostic in result["output_tail"]
    real = LIBFUZZER_OUT + "\nERROR: AddressSanitizer: heap-buffer-overflow\n    #0 0x123 in parse /src/a.c:7:1\n"
    real += "ERROR: libFuzzer: out-of-memory\n"
    assert smoke.judge(real, seconds=5, min_edges=20, min_exec_s=10, harness_names=[])["verdict"] == "crash"


def test_smoke_detects_a_target_that_never_ran():
    out = smoke.judge("/out/fuzz: error while loading shared libraries: libz.so.1", seconds=10,
                      min_edges=20, min_exec_s=10, harness_names=[])
    assert out["verdict"] == "no_run"


def test_the_smoke_script_bounds_the_run():
    script = smoke.script("/ws/builds/b1/out/fuzz", "/ws/logs/smoke-x", 30)
    assert "-max_total_time=30" in script and "timeout 60 " in script
    assert "-detect_leaks=0" in script  # no leak challenges: a leak is not the bug we want


def test_smoke_preserves_fuzzer_exit_status_despite_trailing_log_commands(tmp_path):
    import os
    import shutil
    import subprocess
    import pytest
    if not shutil.which("bash") or not shutil.which("timeout") or os.name == "nt":
        pytest.skip("requires a POSIX shell and timeout")
    binary = tmp_path / "fuzzer"
    binary.write_text('#!/bin/sh\nprintf "#2 INITED cov: 100 ft: 101 exec/s: 200\\n"\nexit 137\n')
    binary.chmod(0o755)
    def run(script, timeout):
        proc = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=timeout)
        return proc.returncode, proc.stdout + proc.stderr
    result = smoke.smoke(run, binary=str(binary), work_dir=str(tmp_path), seconds=5,
                         min_edges=20, min_exec_s=10, harness_names=[])
    assert result["verdict"] == "infra" and result["exit_code"] == 137
    assert "resource limit" in result["infra"]


def test_complete_sanitizer_fault_survives_interrupted_smoke_collection():
    trace = LIBFUZZER_OUT + "\nERROR: AddressSanitizer: heap-buffer-overflow\n    #0 0x123 in parse /src/a.c:7:1\n"
    result = smoke.smoke(lambda *args: (124, trace), binary="/out/fuzz", work_dir="/ws/logs",
                         seconds=5, min_edges=20, min_exec_s=10, harness_names=[])
    assert result["verdict"] == "crash" and result["signature"]


def test_smoke_paths_survive_shell_metacharacters_and_unicode(tmp_path):
    import os
    import shutil
    import subprocess
    import pytest
    if not shutil.which("bash") or not shutil.which("timeout") or os.name == "nt":
        pytest.skip("requires a POSIX shell and timeout")
    binary = tmp_path / "fuzz '$(touch INJECTED)' 中文"
    binary.write_text('#!/bin/sh\nprintf "%s\\n" "$@" > "$FBV3_TEST_ARGV"\nprintf "#2 INITED cov: 5 ft: 6\\n"\n')
    binary.chmod(0o755)
    corpus = tmp_path / "corpus '$(touch INJECTED)' 中文"
    captured = tmp_path / "arguments.txt"
    result = subprocess.run(["bash", "-c", smoke.script(str(binary), str(corpus), 5)], cwd=tmp_path,
        env={**os.environ, "FBV3_TEST_ARGV": str(captured)}, capture_output=True, text=True, timeout=15)
    assert result.returncode == 0 and "cov: 5 ft: 6" in result.stdout
    args = captured.read_text().splitlines()
    assert args[0] == str(corpus) and "-artifact_prefix=" + str(corpus) + "/" in args
    assert not (tmp_path / "INJECTED").exists()


def test_smoke_replays_bounded_initial_seeds_without_modifying_them(tmp_path):
    import os
    import shutil
    import subprocess
    import pytest
    if not shutil.which("bash") or not shutil.which("timeout") or os.name == "nt":
        pytest.skip("requires a POSIX shell and timeout")
    seeds = tmp_path / "seeds '$(touch INJECTED)'"
    seeds.mkdir()
    (seeds / "00-valid").write_bytes(b'{"op":"replace"}')
    (seeds / "01-link").symlink_to(seeds / "00-valid")
    with (seeds / "02-large").open("wb") as stream:
        stream.truncate(8388609)
    for i in range(70):
        (seeds / f"seed-{i:02}").write_bytes(bytes([i]))
    binary = tmp_path / "fuzzer"
    binary.write_text('#!/bin/sh\ntest -f "$1/initial-0" || exit 99\nprintf "#2 INITED cov: 100 ft: 101 exec/s: 200\\n"\n')
    binary.chmod(0o755)
    corpus = tmp_path / "smoke corpus"
    completed = subprocess.run(["bash", "-c", smoke.script(str(binary), str(corpus), 5, str(seeds))],
                               cwd=tmp_path, capture_output=True, text=True, timeout=15)
    assert completed.returncode == 0 and smoke.EXIT_MARK + "0" in completed.stdout
    copied = list(corpus.iterdir())
    assert len(copied) == 64 and all(p.is_file() and not p.is_symlink() for p in copied)
    assert (corpus / "initial-0").read_bytes() == b'{"op":"replace"}'
    assert (seeds / "02-large").stat().st_size == 8388609
    assert not (tmp_path / "INJECTED").exists()


def test_docker_failing_is_not_a_verdict_on_the_harness():
    for text in ("Error: No such container: fbv3-ws-abc",
                 "Cannot connect to the Docker daemon at unix:///var/run/docker.sock",
                 "Error response from daemon: container abc is not running"):
        out = smoke.judge(text, seconds=10, min_edges=20, min_exec_s=10, harness_names=[])
        assert out["verdict"] == "no_run"  # judge alone cannot tell
        assert smoke.infra_failure(text)   # but this can
    assert not smoke.infra_failure(LIBFUZZER_OUT)


def test_p4_covers_the_peer_a_protocol_library_needs():
    """Code that only runs against a peer is reachable: loopback and in-process
    transports work, only the outward network is closed."""
    text = principles_text(("address",))
    assert "in-process transport" in text and "127.0.0.1" in text
    assert "Never an outside host" in text
    assert "could not be reproduced" in text


DEEP_TRACE_TAIL = """\
#254 0x1 in skip_array_like /src/toml11/skip.hpp:187:13
#255 0x1 in skip_array_like /src/toml11/skip.hpp:187:13
#256 0x1 in skip_array_like /src/toml11/skip.hpp:187:13

SUMMARY: AddressSanitizer: stack-overflow /src/toml11/location_fwd.hpp:40:5 in location
==211==ABORTING
stat::number_of_executed_units: 53797
"""


def test_a_crash_is_recognised_from_the_summary_line_alone():
    """A 256-frame trace pushes the ERROR line out of any bounded tail; toml11's
    recursion did that and a real crash was read as a harness that covered nothing."""
    out = smoke.judge(DEEP_TRACE_TAIL, seconds=30, min_edges=20, min_exec_s=10,
                      harness_names=["parse_fuzzer"])
    assert out["verdict"] == "crash"
    assert "stack-overflow" in out["detail"]


def test_the_smoke_script_keeps_the_counters_out_of_the_trail():
    s = smoke.script("/out/fuzz", "/ws/logs/smoke-a", 30)
    assert "cov: [0-9]+" in s and "grep -a" in s      # counters first, whatever follows
    assert "grep -aE 'ERROR: |SUMMARY: '" in s        # and the report lines
    assert smoke.TAIL_MARK in s and "tail -c 30000" in s


def test_counters_grepped_ahead_of_a_trace_are_still_parsed():
    text = ("#512 NEW cov: 318 ft: 402 corp: 9/23b exec/s: 4138 rss: 35Mb\n"
            "SUMMARY: AddressSanitizer: stack-overflow /src/a.hpp:40:5 in location\n"
            + smoke.TAIL_MARK + "\n" + DEEP_TRACE_TAIL)
    out = smoke.judge(text, seconds=30, min_edges=20, min_exec_s=10, harness_names=["fuzz"])
    assert out["stats"]["edges"] == 318 and out["stats"]["exec_s"] == 4138
    assert out["verdict"] == "crash"  # a crash, not "dead"
