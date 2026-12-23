import base64

import pytest

from fbv3.core.jvm import call_trace as trace


@pytest.mark.parametrize("descriptor,count", [("()V", 0), ("([BII)Ljava/lang/String;", 3),
    ("([[Ljava/lang/Object;JDFZ)I", 5)])
def test_method_descriptor_parameter_counts(descriptor, count):
    assert trace._descriptor(descriptor) == count


@pytest.mark.parametrize("descriptor", ["", "V", "(V)V", "([V)V", "(L;)V", "()", "()Vgarbage",
    "(Ljava.lang.String;)V", "(" + "[" * 256 + "I)V", "(" + "I" * 256 + ")V"])
def test_method_descriptor_rejects_invalid_or_unbounded_types(descriptor):
    with pytest.raises(ValueError):
        trace._descriptor(descriptor)


def test_constructor_observation_requires_a_real_void_returning_compiled_entry():
    constructor = "p.Parser.<init>(Ljava/lang/String;)V"
    invalid = "p.Parser.<init>()Lp/Parser;"
    initializer = "p.Parser.<clinit>()V"
    graph = {"methods": {name: {"file": "Parser.java", "line": 4} for name in (constructor, invalid, initializer)}, "edges": []}
    cfg = {"recipe": {"target_class": "fuzz.Target"}, "runtime_sha256": "a" * 64, "call_graph_sha256": "b" * 64}
    for phase in ("entry", "return"):
        selected = trace._plan(graph, cfg, [constructor], phase=phase)
        assert selected["methods"][0]["argument_count"] == 1
        assert 'targetMethod="<init>"' in trace.source(selected)
    with pytest.raises(ValueError, match="return void"):
        trace._plan(graph, cfg, [invalid])
    with pytest.raises(ValueError, match="instance constructor"):
        trace._plan(graph, cfg, [initializer])


def test_call_trace_keeps_lossless_surrogates_and_requires_complete_receipt(tmp_path):
    plan = {"format": trace.FORMAT, "methods": [{"method": "p.C.m(Ljava/lang/String;)V", "argument_count": 1}]}
    def enc(data):
        return base64.b64encode(data).decode()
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
    from fbv3.core.jvm import evidence
    monkeypatch.setattr(evidence, "fault", lambda output, _, **kw: {"signature": output} if output else None)
    assert trace._control({"exit_code": 0}, "", 0, "target")["matched"]
    assert not trace._control({"exit_code": 0}, "new-fault", 77, "target")["matched"]
    assert trace._control({"exit_code": 77, "fault": {"signature": "old"}}, "old", 77, "target")["matched"]
    assert not trace._control({"exit_code": 77, "fault": {"signature": "old"}}, "new", 77, "target")["matched"]
    assert not trace._control({"exit_code": 124, "fault": {"signature": "old"}}, "old", 124, "target")["matched"]


def test_entry_observation_cannot_claim_a_return(tmp_path):
    plan = {"format": trace.ENTRY_FORMAT, "methods": [{"method": "p.C.fill([B)V", "argument_count": 1}]}
    argument = "bytes|2|2|" + base64.b64encode(b"[B").decode() + "|AAA="
    lines = ["H\t" + trace.ENTRY_FORMAT + "\t" + trace.key(plan),
             "C\t1\t1\t0\t1\t\t1\t1\t" + argument + "\tnull|0|0||\t0\t0", "Z\t1\t0"]
    path = tmp_path / "calls.tsv"
    path.write_text("\n".join(lines) + "\n")
    event = trace.parse(path, plan)["events"][0]
    assert event["outcome"] == "entered" and "return_value" not in event
    assert base64.b64decode(event["arguments"][0]["data_base64"]) == b"\0\0"
    path.write_text("\n".join(lines).replace("\tnull|0|0||\t", "\tbytes|0|0||\t"))
    with pytest.raises(ValueError, match="cannot contain a return"):
        trace.parse(path, plan)


def test_jvm_context_call_reference_routes_only_to_jvm(monkeypatch):
    from fbv3.core.jvm import guidance
    from fbv3.agent.tools import server
    seen = []
    monkeypatch.setattr(server, "CTX", {"language": "jvm", "jvm": {"runtime_sha256": "a" * 64}})
    monkeypatch.setattr(guidance, "submit_context", lambda *args, **kwargs: seen.append(kwargs) or {"ok": True})
    reference = {"trace_id": "b" * 64, "sequence": 3}
    args = ("p/C.java:1", "condition", "description", "c" * 64, [], ["p/C.java:1"])
    assert server.submit_context.__wrapped__(*args, jvm_call=reference)["ok"]
    assert seen == [{"jvm_call": reference}]
    monkeypatch.setattr(server, "CTX", {"language": "c"})
    with pytest.raises(ValueError, match="require a JVM context"):
        server.submit_context.__wrapped__(*args, jvm_call=reference)
