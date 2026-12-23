"""The principle checks and the reachability verdict: what a harness source may not do.
"""

from __future__ import annotations

import pytest

from fbv3.harness.adversarial_probing.principles import PRINCIPLES, principles_text, static_findings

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
    """The include has to be guarded."""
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
    # A session may start from the project's own fuzzer -- assimp's drops every
    # input over 1MB "to prevent OOMs and timeouts". Copied or written, the
    # guard has to go before the submission counts.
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


def test_p4_covers_the_peer_a_protocol_library_needs():
    """Code that only runs against a peer is reachable: loopback and in-process
    transports work, only the outward network is closed."""
    text = principles_text(("address",))
    assert "in-process transport" in text and "127.0.0.1" in text
    assert "Never an outside host" in text
    assert "could not be reproduced" in text


def test_code_rules_do_not_read_comments():
    assert static_findings("// v2: removed the abort() call\n/* int\nmain() */\n" + GOOD) == static_findings(GOOD)
    found = of(static_findings(GOOD.replace("return 0;", "/* no\n leak */ abort();", 1)), "P1", "warning")
    assert found and found[0].line == GOOD[:GOOD.index("return 0;")].count("\n") + 2
