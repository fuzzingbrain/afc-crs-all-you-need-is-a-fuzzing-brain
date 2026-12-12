import base64
import hashlib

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
