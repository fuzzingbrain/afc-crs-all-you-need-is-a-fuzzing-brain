"""A fault of the harness itself is located like any other crash."""

import pytest

from fbv3.core.fuzz.signature import compute_signature

ASAN = ("==1==ERROR: AddressSanitizer: ABRT on unknown address 0x1 (pc 0x2 bp 0x3 sp 0x4 T0)\n"
        "    #0 0x1 in pthread_kill (/lib/x86_64-linux-gnu/libc.so.6+0x9e8fc)\n"
        "    #1 0x1 in abort (/lib/x86_64-linux-gnu/libc.so.6+0x288fe)\n{project}"
        "    #3 0x5 in {function} /src/fbv3_a.c:{line}:5\n"
        "    #4 0x5 in LLVMFuzzerTestOneInput /src/fbv3_a.c:101:7\n"
        "    #5 0x5 in fuzzer::Fuzzer::ExecuteCallback() /src/llvm-project/compiler-rt/lib/fuzzer/FuzzerLoop.cpp:619:13\n")
JAVA = ("== Java Exception: java.lang.IllegalStateException: broken\n"
        "\tat {function}(Fuzz_a.java:{line})\n\tat Fuzz_a.fuzzerTestOneInput(Fuzz_a.java:9)\n")


def signature(text, names, **kw):
    return compute_signature(text.format(**{"project": "", **kw}), harness_names=names)


@pytest.mark.parametrize("text,names,functions", [(ASAN, ["fbv3_a", "fuzz_a"], ("consume", "build")),
                                                  (JAVA, ["Fuzz_a"], ("Fuzz_a.consume", "Fuzz_a.build"))])
def test_two_faults_of_one_harness_stay_apart(text, names, functions):
    first, second = (signature(text, names, function=f, line=20) for f in functions)
    assert first.frames[0][0].endswith("consume") and first.frames[0][2] == 20
    assert first.short != second.short and first.short != signature(text, names, function=functions[0], line=21).short
    assert ":20)" in first.describe()


def test_a_fault_in_the_project_is_still_identified_without_the_harness():
    project = "    #2 0x5 in api_parse /src/lib/api.c:7:1\n"
    found = [signature(ASAN, ["fbv3_a"], project=project, function=f, line=20) for f in ("consume", "build")]
    assert found[0] == found[1] and [f[0] for f in found[0].frames] == ["api_parse"]


def test_a_fault_directly_in_the_entry_function_is_located():
    text = ASAN.replace("    #3 0x5 in {function} /src/fbv3_a.c:{line}:5\n", "").replace("{function}", "")
    assert compute_signature(text.format(project=""), harness_names=["fbv3_a"]).frames == (
        ("LLVMFuzzerTestOneInput", "fbv3_a.c", 101),)
