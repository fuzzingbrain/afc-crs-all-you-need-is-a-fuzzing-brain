import pytest

from fbv3.core.jvm.smap import MAX_TEXT, kotlin_source_map


def source_map(debug="10#1:101,3", *, legacy=False, filename="A.kt", path="p/A"):
    return ("SMAP\nA.kt\nKotlin\n*S Kotlin\n*F\n+ 1 A.kt\np/A\n+ 2 B.kt\nq/B\n"
            "*L\n1#1,100:1\n20#2,3:101\n" + ("*E\n" if legacy else "") +
            "*S KotlinDebug\n*F\n+ 1 " + filename + "\n" + path + "\n*L\n" + debug + "\n*E\n")


@pytest.mark.parametrize("debug,legacy", [("10#1:101,3", False), ("10#1,3:101", True)])
def test_kotlin_debug_preserves_caller_location_for_new_and_legacy_compilers(debug, legacy):
    value = kotlin_source_map(source_map(debug, legacy=legacy), "p/A$Companion", "A.kt")
    assert not value.error and value.legacy is legacy
    assert [value.caller_line(line) for line in (1, 100, 101, 102, 103, 104)] == [1, 100, 10, 10, 10, None]


def test_standard_repeat_count_advances_the_input_line():
    value = kotlin_source_map(source_map("10#1,3:101"), "p/A", "A.kt")
    assert [value.caller_line(line) for line in (101, 102, 103)] == [10, 11, 12]


def test_foreign_source_with_same_filename_is_not_the_caller():
    value = kotlin_source_map(source_map(filename="A.kt", path="q/A"), "p/A", "A.kt")
    assert value.caller_line(10) == 10 and value.caller_line(101) is None


@pytest.mark.parametrize("debug", ["10#1:101,3\n11#1:102", "10#2:101", "0#1:101",
    "10#1:0", "10#1:101,0", "10#1,999999999999:101", "10#1:2147483647,2"])
def test_invalid_or_ambiguous_debug_mapping_is_retained_as_unknown(debug):
    value = kotlin_source_map(source_map(debug), "p/A", "A.kt")
    assert value.error and value.caller_line(10) is None


def test_non_kotlin_and_oversized_maps_are_bounded():
    assert kotlin_source_map("SMAP\nA.java\nJava\n*E", "p/A", "A.java") is None
    value = kotlin_source_map(source_map() + "x" * MAX_TEXT, "p/A", "A.kt")
    assert "size limit" in value.error
