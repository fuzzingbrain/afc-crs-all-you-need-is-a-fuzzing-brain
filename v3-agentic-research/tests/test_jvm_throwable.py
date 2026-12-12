import base64

from fbv3.jvm.evidence import FAULT_V2, FAULT_V3, fault
from fbv3.jvm.throwable import parse


def _text(value):
    return base64.b64encode(value.encode()).decode()


def _block(kind="p.RealFailure", *, end="1\tcomplete"):
    return ("FBV3_THROWABLE_CHAIN\t1\nT\t0\t" + _text(kind)
        + "\nF\t" + _text("p.Library.read") + "\t" + _text("Library.java")
        + "\t42\nFBV3_THROWABLE_END\t" + end + "\n")


def test_runtime_type_overrides_pretty_message_but_preserves_legacy_identity():
    human = "== Java Exception: while parsing\n\tat p.Library.read(Library.java:42)\n"
    output = human + _block()
    assert fault(output, format=FAULT_V2) == fault(human, format=FAULT_V2)
    actual = fault(output, format=FAULT_V3)
    assert actual["class"] == "p.RealFailure" and actual["exception_class_status"] == "runtime"
    assert actual["exception_chain"] == ["p.RealFailure"] and actual["exception_chain_complete"]
    assert actual["frames"] == [["p.Library.read", "Library.java", 42]]
    without_frames = "\n".join(line for line in _block().splitlines() if not line.startswith("F\t")) + "\n"
    fallback = fault(human + without_frames, format=FAULT_V3)
    assert fallback["class"] == "p.RealFailure" and fallback["frames"] == actual["frames"]
    assert fallback["exception_frames_status"] == "reported"
    assert fault(output + human, format=FAULT_V3)["class"] == "jvm.unknown-throwable"


def test_nested_types_use_actual_cause_frames_and_reject_incomplete_records():
    nested = _block().replace("FBV3_THROWABLE_END\t1\tcomplete", "T\t1\t" + _text("p.RootFailure")
        + "\nF\t" + _text("p.Root.fail") + "\t" + _text("Root.kt") + "\t11\nFBV3_THROWABLE_END\t2\ttruncated")
    value = parse(nested)
    assert value == {"class": "p.RootFailure", "frames": [["p.Root.fail", "Root.kt", 11]],
                     "chain": ["p.RealFailure", "p.RootFailure"], "complete": False}
    assert parse(_block(end="2\tcomplete")) is None
    assert parse(_block().replace("F\t", "wrong\t")) is None
    assert parse(_block(kind="p.Bad\nInjected")) is None
    assert parse(_block().replace("T\t0\t", "T\t1\t")) is None
    assert parse(_block() + "FBV3_THROWABLE_CHAIN\t1\nT\t0\tbroken") is None
