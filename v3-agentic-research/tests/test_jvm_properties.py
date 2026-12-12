import base64
import hashlib
import struct

import pytest

from fbv3.config import ConfigError
from fbv3.jvm.properties import API_EXCEPTION, api_source, declarations, matches, validate_contracts, violation


def property_spec(value=b"</script", *, insensitive=True):
    return {"id": "html_script_embedding", "description": "The public output contract excludes this sequence",
            "citations": ["p/README.md:1"], "check": {"kind": "forbidden_bytes",
            "value_base64": base64.b64encode(value).decode(), "ascii_case_insensitive": insensitive}}


def test_property_contract_requires_original_non_test_citations_and_bounded_checks(tmp_path):
    (tmp_path / "README.md").write_text("The output must not contain </script, ignoring ASCII case.\n")
    item = property_spec()
    assert validate_contracts({"semantic_properties": [item]}, tmp_path, "p") == [item]
    for changed in ({**item, "id": "Upper"}, {**item, "check": {**item["check"], "value_base64": ""}},
                    {**item, "check": {**item["check"], "ascii_case_insensitive": 1}},
                    property_spec(b"a" * 257), {**item, "citations": []}):
        with pytest.raises(ConfigError):
            declarations({"semantic_properties": [changed]})
    with pytest.raises(ConfigError):
        declarations({"semantic_properties": [item, item]})
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests/Test.java").write_text("// This input used to crash.\n")
    with pytest.raises(ConfigError, match="non-test public"):
        validate_contracts({"semantic_properties": [{**item, "citations": ["p/tests/Test.java:1"]}]}, tmp_path, "p")


def test_property_identity_and_byte_predicate_do_not_accept_arbitrary_assertions():
    item = property_spec()
    assert matches(item["check"], b"prefix</ScRiPt>suffix")
    assert not matches(item["check"], b"prefix\\u003c/script>suffix")
    assert matches(property_spec(b"\x00\xff", insensitive=False)["check"], b"a\x00\xffb")
    text = "== Java Exception: " + API_EXCEPTION + ": FBV3_PROPERTY:html_script_embedding\n"
    assert violation(API_EXCEPTION, text) == "html_script_embedding"
    assert not violation("java.lang.AssertionError", text)
    assert not violation(API_EXCEPTION, text.replace("embedding\n", "embedding extra\n"))
    assert 'RULES.put("html_script_embedding"' in api_source({"semantic_properties": [item]})


def test_integer_properties_require_exact_signed_values_and_original_implementation():
    from fbv3.jvm.properties import check_spec, implementation_sha256, runtime_identity, API_DIR, supported_checks
    bounded = {"kind": "integer_range", "minimum": -7, "maximum": 1024}
    allowed = {"kind": "allowed_integers", "values": [417, 100, 413]}
    assert check_spec(allowed)["values"] == [100, 413, 417]
    for value in (-(1 << 63), -8, -7, 0, 100, 413, 417, 1024, 1025, (1 << 63) - 1):
        raw = struct.pack(">q", value)
        assert matches(bounded, raw) == (not -7 <= value <= 1024)
        assert matches(allowed, raw) == (value not in (100, 413, 417))
    for malformed in (b"", b"1025", b"\0" * 7, b"\0" * 9):
        with pytest.raises(ConfigError, match="exactly eight"):
            matches(bounded, malformed)
    for bad in ({**bounded, "minimum": True}, {**bounded, "maximum": 1 << 63},
                {**bounded, "minimum": 1025}, {**allowed, "values": []},
                {**allowed, "values": [1, 1]}, {**allowed, "values": [False]},
                {**allowed, "values": list(range(65))}, {**allowed, "extra": 0}):
        with pytest.raises(ConfigError):
            check_spec(bad)
    recipe = {"semantic_properties": [{**property_spec(), "check": bounded}]}
    current = implementation_sha256()
    assert "integer_range" in supported_checks(current)
    legacy = "5d5f46cfd918788e6458b2cb5a24df0123a9ffc0f2be282d74952ff158e8215a"
    assert supported_checks(legacy) == ["forbidden_bytes"]
    with pytest.raises(ConfigError, match="does not support integer"):
        api_source(recipe, legacy)
    identity = runtime_identity(recipe, {API_DIR + "/PropertyChecks.java": hashlib.sha256(api_source(recipe).encode()).hexdigest(),
        API_DIR + "/fbv3/api/PropertyChecks.class": "a" * 64})
    assert identity["api_implementation_sha256"] == current


def test_numeric_property_tool_schema_keeps_strict_signed_integer_fields():
    from pydantic import ValidationError
    from fbv3.tools.server import JvmSemanticProperty
    for spec in ({"kind": "integer_range", "minimum": -(1 << 63), "maximum": (1 << 63) - 1},
                 {"kind": "allowed_integers", "values": [100, 413, 417]}):
        assert JvmSemanticProperty.model_validate({**property_spec(), "check": spec}).model_dump()["check"] == spec
    for spec in ({"kind": "integer_range", "minimum": False, "maximum": 8},
                 {"kind": "integer_range", "minimum": 0, "maximum": 1 << 63},
                 {"kind": "allowed_integers", "values": ["100"]},
                 {"kind": "allowed_integers", "values": [True]}):
        with pytest.raises(ValidationError):
            JvmSemanticProperty.model_validate({**property_spec(), "check": spec})


def test_property_fault_keeps_a_real_checker_frame_and_pins_its_contract():
    from fbv3.jvm.evidence import fault
    from fbv3.jvm.properties import API_DIR, binding, validate_binding
    from fbv3.fuzz.signature import compute_signature
    from fbv3.triage import same_fault
    recipe = {"semantic_properties": [property_spec()]}
    trace = "== Java Exception: " + API_EXCEPTION + ": FBV3_PROPERTY:html_script_embedding\n" + \
        "\tat fbv3.api.PropertyChecks.check(PropertyChecks.java:39)\n\tat fuzz.Target.fuzzerTestOneInput(Target.java:8)\n"
    found = fault(trace, "fuzz.Target")
    assert found["class"] == "jvm-property:html_script_embedding"
    assert compute_signature(trace, harness_names=["Target"]).key == found["signature"]
    expected = {"crash_class": found["class"], "top_frames": found["frames"], "output_tail": trace}
    assert same_fault(expected, trace, 77, ["Target"])
    files = {API_DIR + "/PropertyChecks.java": hashlib.sha256(api_source(recipe).encode()).hexdigest(),
             API_DIR + "/fbv3/api/PropertyChecks.class": "a" * 64}
    bound = binding(recipe, found, files)
    assert validate_binding(bound) == bound
    for changed in ({}, {**files, API_DIR + "/PropertyChecks.java": "b" * 64}):
        with pytest.raises(ConfigError, match="pinned runtime"):
            binding(recipe, found, changed)
    with pytest.raises(ConfigError, match="assertion frame"):
        validate_binding({**bound, "assertion_frame": ["fabricated.target", "Target.java", 1]})
    assert fault(trace.replace("PropertyChecks.java:39", "Other.java:39"), "fuzz.Target")["class"] == API_EXCEPTION
