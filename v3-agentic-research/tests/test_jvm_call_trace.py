import base64

import pytest

from fbv3.jvm import call_trace as trace


@pytest.mark.parametrize("descriptor,count", [("()V", 0), ("([BII)Ljava/lang/String;", 3),
    ("([[Ljava/lang/Object;JDFZ)I", 5)])
def test_method_descriptor_parameter_counts(descriptor, count):
    assert trace._descriptor(descriptor) == count


@pytest.mark.parametrize("descriptor", ["", "V", "(V)V", "([V)V", "(L;)V", "()", "()Vgarbage",
    "(Ljava.lang.String;)V", "(" + "[" * 256 + "I)V", "(" + "I" * 256 + ")V"])
def test_method_descriptor_rejects_invalid_or_unbounded_types(descriptor):
    with pytest.raises(ValueError):
        trace._descriptor(descriptor)


def test_call_trace_keeps_lossless_surrogates_and_requires_complete_receipt(tmp_path):
    plan = {"methods": [{"method": "p.C.m(Ljava/lang/String;)V", "argument_count": 1}]}
    enc = lambda data: base64.b64encode(data).decode()
    argument = "string_utf16be|1|1|" + enc(b"java.lang.String") + "|" + enc(b"\xd8\x00")
    lines = ["H\t" + trace.FORMAT + "\t" + trace.key(plan),
             "C\t1\t1\t0\t-1\t\t1\t1\t" + argument + "\tnull|0|0||\t0\t0", "Z\t1\t0"]
    path = tmp_path / "calls.tsv"
    path.write_text("\n".join(lines) + "\n")
    result = trace.parse(path, plan)
    assert base64.b64decode(result["events"][0]["arguments"][0]["data_base64"]) == b"\xd8\x00"
    assert result["events"][0]["outcome"] == "returned"
    path.write_text("\n".join(lines[:-1]) + "\n")
    with pytest.raises(ValueError, match="did not finish"):
        trace.parse(path, plan)
    path.write_text("\n".join(lines).replace("C\t1\t1\t0", "C\t2\t1\t0"))
    with pytest.raises(ValueError, match="sequence changed"):
        trace.parse(path, plan)


def test_execution_control_rejects_new_fault_and_changed_failure_signature(monkeypatch):
    from fbv3.jvm import evidence
    monkeypatch.setattr(evidence, "fault", lambda output, _: {"signature": output} if output else None)
    assert trace._control({"exit_code": 0}, "", 0, "target")["matched"]
    assert not trace._control({"exit_code": 0}, "new-fault", 77, "target")["matched"]
    assert trace._control({"exit_code": 77, "fault": {"signature": "old"}}, "old", 77, "target")["matched"]
    assert not trace._control({"exit_code": 77, "fault": {"signature": "old"}}, "new", 77, "target")["matched"]
