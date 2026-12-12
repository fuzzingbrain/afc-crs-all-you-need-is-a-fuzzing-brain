import json

from fbv3.fuzz.signature import compute_signature
from fbv3.jvm.evidence import FAULT_V1, FAULT_V2, FAULT_V3, FAULT_V4, fault
from fbv3.jvm.recursion import cycle
from fbv3.triage import same_fault


FRAMES = [["library.Parser.group", "Parser.java", 20],
          ["library.Parser.expression", "Parser.java", 45],
          ["library.Parser.term", "Parser.java", 76]]


def trace(frames, kind="java.lang.StackOverflowError"):
    return "== Java Exception: " + kind + "\n" + "".join(
        f"\tat {name}({file}:{line})\n" for name, file, line in frames)


def test_recursion_identity_is_rotation_independent_and_retains_all_callsites():
    first = fault(trace(FRAMES * 20), format=FAULT_V4)
    rotated = FRAMES[1:] + FRAMES[:1]
    second = fault(trace([["library.Helper.read", "Helper.java", 12], *rotated * 19]), format=FAULT_V4)
    assert first["signature"] == second["signature"]
    assert len(first["recursion_cycle"]) == 3
    expected = {"crash_class": first["class"], "top_frames": first["frames"], "jvm_fault_format": FAULT_V4,
                "jvm_recursion_cycle": first["recursion_cycle"]}
    assert same_fault(expected, trace(rotated * 20), 77)
    assert compute_signature(trace(rotated * 20), jvm_fault_format=FAULT_V4).key == first["signature"]
    different = [*FRAMES[:2], [*FRAMES[2][:2], 77]]
    assert first["signature"] != fault(trace(different * 20), format=FAULT_V4)["signature"]
    assert not same_fault(expected, trace(different * 20), 77)
    assert not same_fault(expected, trace(first["frames"]), 77)


def test_recursion_detection_requires_dominant_repeated_source_frames():
    assert not cycle(FRAMES * 2)
    assert not cycle(FRAMES * 4 + [[f"library.Other.m{i}", "Other.java", i + 1] for i in range(30)])
    assert cycle([FRAMES[0]] * 100) == [FRAMES[0]]
    assert not fault(trace(FRAMES * 20, "java.lang.IllegalStateException"), format=FAULT_V4).get("recursion_cycle")


def test_prior_fault_formats_keep_their_original_stack_identity():
    original, rotated = trace(FRAMES * 20), trace((FRAMES[1:] + FRAMES[:1]) * 20)
    for format in (FAULT_V1, FAULT_V2, FAULT_V3):
        first, second = fault(original, format=format), fault(rotated, format=format)
        assert first["signature"] != second["signature"] and "recursion_cycle" not in first
    assert fault(trace(FRAMES[:2]), format=FAULT_V4)["signature"] == fault(trace(FRAMES[:2]), format=FAULT_V3)["signature"]


def test_recursion_identity_survives_crash_store_and_report_export(tmp_path):
    from fbv3.store import Store
    from fbv3.triage import write_finding
    observed = fault(trace(FRAMES * 20), format=FAULT_V4)
    store = Store(tmp_path / "run")
    try:
        store.start_run("recursion", {})
        store.add_crash("jvm", observed["signature"], observed["signature_short"],
            crash_class=observed["class"], top_frames=observed["frames"],
            jvm_fault_format=FAULT_V4, jvm_recursion_cycle=observed["recursion_cycle"])
        saved = store.crashes()[0]
        assert saved["jvm_recursion_cycle"] == observed["recursion_cycle"]
        dest = tmp_path / "finding"
        dest.mkdir()
        write_finding(dest, {"id": "cycle", "project": "parser", "status": "needs_review"}, saved, {})
        exported = json.loads((dest / "crash.json").read_text())
        assert exported["jvm_recursion_cycle"] == observed["recursion_cycle"]
        assert same_fault(exported, trace((FRAMES[1:] + FRAMES[:1]) * 20), 77)
        assert not same_fault(exported, trace(observed["frames"]), 77)
    finally:
        store.close()


def test_report_reconciliation_does_not_merge_different_recursive_callsites():
    from types import SimpleNamespace
    from fbv3.triage import _initial_record, same_defect
    observed = fault(trace(FRAMES * 20), format=FAULT_V4)
    changed = fault(trace([*FRAMES[:2], [*FRAMES[2][:2], 77]] * 20), format=FAULT_V4)
    def record(value):
        crash = {"id": "one", "signature": value["signature"], "signature_short": value["signature_short"],
                 "crash_class": value["class"], "jvm_recursion_cycle": value["recursion_cycle"]}
        return _initial_record(SimpleNamespace(project="parser", triage=SimpleNamespace(discoverer="")),
                               SimpleNamespace(name="jvm"), [crash], {})
    first, second = record(observed), record(changed)
    assert same_defect(first, dict(first)) and not same_defect(first, second)
    assert not same_defect(first, {"signatures": first["signatures"], "crash_class": first["crash_class"]})
