import hashlib
import json

from fbv3.jvm.coverage_recovery import exclude_fatal_input


def setup(tmp_path):
    for name in ("corpus", "crashes"):
        (tmp_path / name).mkdir()
    (tmp_path / "corpus/valid").write_bytes(b"ordinary input")
    (tmp_path / "corpus/bad").write_bytes(b"bad")
    (tmp_path / "crashes/crash-abcdef").write_bytes(b"bad")
    text = """==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1
    #0 0x1 in parse /src/parser.c:42:1
SUMMARY: AddressSanitizer: heap-buffer-overflow /src/parser.c:42:1 in parse
Test unit written to /campaign/crashes/crash-abcdef
"""
    return text, {"native_sanitizers": ["address"], "target_class": "fuzz.Target"}


def test_fatal_input_is_retained_and_excluded_only_from_measured_copy(tmp_path):
    text, recipe = setup(tmp_path)
    excluded = []
    result = exclude_fatal_input(tmp_path, "coverage-before", text, recipe, excluded, "coverage-before.log")
    assert result == "/campaign/coverage-before-inputs-1"
    assert [p.read_bytes() for p in (tmp_path / "coverage-before-inputs-1").iterdir()] == [b"ordinary input"]
    assert (tmp_path / "corpus/bad").read_bytes() == (tmp_path / "crashes/crash-abcdef").read_bytes() == b"bad"
    assert excluded[0]["input_sha256"] == hashlib.sha256(b"bad").hexdigest()
    assert excluded[0]["fault"]["class"] == "heap-buffer-overflow"
    assert json.loads((tmp_path / "coverage-before-exclusions.json").read_text()) == excluded
    assert exclude_fatal_input(tmp_path, "coverage-before", text, recipe, excluded, "retry.log") is None


def test_unidentified_crash_and_exhausted_corpus_do_not_fabricate_coverage(tmp_path):
    text, recipe = setup(tmp_path)
    assert exclude_fatal_input(tmp_path, "coverage-before", text, {}, [], "a.log") is None
    assert exclude_fatal_input(tmp_path, "coverage-before", text.replace("crash-abcdef", "crash-deadbeef"), recipe, [], "a.log") is None
    (tmp_path / "corpus/valid").unlink()
    excluded = []
    assert exclude_fatal_input(tmp_path, "coverage-before", text, recipe, excluded, "a.log") is None
    assert len(excluded) == 1 and (tmp_path / "corpus/bad").is_file()
