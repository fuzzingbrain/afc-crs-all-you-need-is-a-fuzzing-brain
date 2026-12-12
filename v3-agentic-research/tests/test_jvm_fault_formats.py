import json

import pytest

from fbv3.config import ConfigError
from fbv3.fuzz.signature import compute_signature, source_frames
from fbv3.jvm.evidence import FAULT_V1, FAULT_V2, FAULT_V3, UNKNOWN_THROWABLE, fault, fault_format
from fbv3.store import Store
from fbv3.triage import same_fault

TRACE = """== Java Exception: com.code_intelligence.jazzer.api.FuzzerSecurityIssueHigh: Remote Code Execution
\tat jaz.Zer.reportFinding(Zer.java:121)
\tat jaz.Zer.reportFindingIfEnabled(Zer.java:116)
\tat jaz.Zer.<init>(Zer.java:91)
\tat java.base/java.lang.reflect.Constructor.newInstance(Constructor.java:486)
\tat library.First.read(First.java:42)
\tat library.Api.parse(Api.java:20)
\tat fuzz.Target.fuzzerTestOneInput(Target.java:9)
"""


def test_new_canary_signature_distinguishes_project_sites_and_old_reports_still_replay():
    other = TRACE.replace("library.First.read(First.java:42)", "library.Second.read(Second.java:55)")
    old, new = fault(TRACE, "fuzz.Target"), fault(TRACE, "fuzz.Target", format=FAULT_V2)
    assert old["frames"][0] == ["jaz.Zer.reportFinding", "Zer.java", 121]
    assert old["signature"] == fault(other, "fuzz.Target")["signature"]
    assert new["frames"][0] == ["library.First.read", "First.java", 42]
    assert new["signature"] != fault(other, "fuzz.Target", format=FAULT_V2)["signature"]
    assert new["fault_format"] == FAULT_V2 and "fault_format" not in old
    for observed, format in ((old, FAULT_V1), (new, FAULT_V2)):
        expected = {"crash_class": observed["class"], "top_frames": observed["frames"], "jvm_fault_format": format}
        assert same_fault(expected, TRACE, 77, ["fuzz.Target"])
        assert compute_signature(TRACE, harness_names=["fuzz.Target"], jvm_fault_format=format).key == observed["signature"]
    assert not same_fault({"crash_class": new["class"], "top_frames": new["frames"], "jvm_fault_format": FAULT_V2}, other, 77)
    assert all(not row[0].startswith("jaz.Zer.") for row in source_frames(TRACE, jvm_fault_format=FAULT_V2))


def test_canary_filter_does_not_hide_other_jaz_package_classes():
    actual = fault(TRACE.replace("library.First.read", "jaz.Application.read"), format=FAULT_V2)
    assert actual["frames"][0][0] == "jaz.Application.read"
    assert fault_format({}) == FAULT_V1
    with pytest.raises(ConfigError, match="unsupported"):
        fault_format({"fault_format": "unknown"})


def test_pretty_throwable_messages_do_not_become_exception_classes():
    trace = """== Java Exception: while constructing a mapping
 in 'string', line 1, column 1:
    <<:
expected a mapping or list of mappings for merging, but found scalar
\tat org.yaml.snakeyaml.constructor.SafeConstructor.mergeNode(SafeConstructor.java:183)
\tat org.yaml.snakeyaml.constructor.SafeConstructor.flattenMapping(SafeConstructor.java:83)
"""
    assert fault(trace, format=FAULT_V2)["class"] == "while"
    actual = fault(trace, format=FAULT_V3)
    assert actual["class"] == UNKNOWN_THROWABLE
    assert actual["exception_class_status"] == "unavailable"
    assert actual["frames"][0] == ["org.yaml.snakeyaml.constructor.SafeConstructor.mergeNode", "SafeConstructor.java", 183]
    expected = {"crash_class": actual["class"], "top_frames": actual["frames"], "jvm_fault_format": FAULT_V3}
    assert same_fault(expected, trace, 77)
    nested = 'Exception in thread "main" java.lang.RuntimeException: wrapper\nCaused by: ' + trace.split(": ", 1)[1]
    assert fault(nested, format=FAULT_V3)["class"] == UNKNOWN_THROWABLE
    assert fault(trace.replace("while constructing a mapping", "1.23"), format=FAULT_V3)["class"] == UNKNOWN_THROWABLE


@pytest.mark.parametrize("kind", ["java.lang.IllegalArgumentException", "CustomFailure", "p.$Custom_1"])
def test_v3_retains_reported_exception_classes_and_canary_filter(kind):
    trace = TRACE.replace("com.code_intelligence.jazzer.api.FuzzerSecurityIssueHigh", kind)
    actual = fault(trace, "fuzz.Target", format=FAULT_V3)
    assert actual["class"] == kind and actual["exception_class_status"] == "reported"
    assert actual["frames"][0] == ["library.First.read", "First.java", 42]
    assert actual["signature"] == fault(trace, "fuzz.Target", format=FAULT_V2)["signature"]


def test_crash_store_preserves_signature_format(tmp_path):
    value = fault(TRACE, "fuzz.Target", format=FAULT_V2)
    store = Store(tmp_path)
    try:
        store.start_run("fault-format", {})
        store.add_crash("jvm", value["signature"], value["signature_short"], crash_class=value["class"],
                        top_frames=value["frames"], source_frames=value["source_frames"], jvm_fault_format=FAULT_V2)
        assert store.crashes()[0]["jvm_fault_format"] == FAULT_V2
        assert json.loads(store._rows("SELECT data FROM crash_context")[0]["data"])["jvm_fault_format"] == FAULT_V2
    finally:
        store.close()
