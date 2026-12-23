import json

from fbv3.core.fuzz.signature import compute_signature
from fbv3.core.jvm.evidence import fault
from fbv3.core.jvm.recursion import cycle
from fbv3.triage.triage import same_fault


FRAMES = [["library.Parser.group", "Parser.java", 20],
          ["library.Parser.expression", "Parser.java", 45],
          ["library.Parser.term", "Parser.java", 76]]


def trace(frames, kind="java.lang.StackOverflowError"):
    return "== Java Exception: " + kind + "\n" + "".join(
        f"\tat {name}({file}:{line})\n" for name, file, line in frames)


def test_recursion_identity_is_rotation_independent_and_retains_all_callsites():
    first = fault(trace(FRAMES * 20))
    rotated = FRAMES[1:] + FRAMES[:1]
    second = fault(trace([["library.Helper.read", "Helper.java", 12], *rotated * 19]))
    assert first["signature"] == second["signature"]
    assert len(first["recursion_cycle"]) == 3
    expected = {"crash_class": first["class"], "top_frames": first["frames"],
                "jvm_recursion_cycle": first["recursion_cycle"]}
    assert same_fault(expected, trace(rotated * 20), 77)
    assert compute_signature(trace(rotated * 20)).key == first["signature"]
    different = [*FRAMES[:2], [*FRAMES[2][:2], 77]]
    assert first["signature"] != fault(trace(different * 20))["signature"]
    assert not same_fault(expected, trace(different * 20), 77)
    assert not same_fault(expected, trace(first["frames"]), 77)


def test_recursion_detection_requires_dominant_repeated_source_frames():
    assert not cycle(FRAMES * 2)
    assert not cycle(FRAMES * 4 + [[f"library.Other.m{i}", "Other.java", i + 1] for i in range(30)])
    assert cycle([FRAMES[0]] * 100) == [FRAMES[0]]
    assert not fault(trace(FRAMES * 20, "java.lang.IllegalStateException")).get("recursion_cycle")


def test_recursion_identity_survives_crash_store_and_report_export(tmp_path):
    from fbv3.common.store import Store
    from fbv3.triage.triage import write_finding
    observed = fault(trace(FRAMES * 20))
    store = Store(tmp_path / "run")
    try:
        store.start_run("recursion", {})
        store.add_crash("jvm", 1, observed["signature"], observed["signature_short"],
            crash_class=observed["class"], top_frames=observed["frames"],
            jvm_recursion_cycle=observed["recursion_cycle"])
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
    from fbv3.triage.triage import _initial_record, same_defect
    observed = fault(trace(FRAMES * 20))
    changed = fault(trace([*FRAMES[:2], [*FRAMES[2][:2], 77]] * 20))
    def record(value):
        crash = {"id": "one", "signature": value["signature"], "signature_short": value["signature_short"],
                 "crash_class": value["class"], "jvm_recursion_cycle": value["recursion_cycle"]}
        return _initial_record(SimpleNamespace(project="parser", triage=SimpleNamespace(discoverer="")),
                               SimpleNamespace(name="parse", used=SimpleNamespace(number=1)), [crash], {})
    first, second = record(observed), record(changed)
    assert same_defect(first, dict(first)) and not same_defect(first, second)
    assert not same_defect(first, {"signatures": first["signatures"], "crash_class": first["crash_class"]})
