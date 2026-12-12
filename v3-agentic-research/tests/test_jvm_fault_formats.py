import json

import pytest

from fbv3.config import ConfigError
from fbv3.fuzz.signature import compute_signature, source_frames
from fbv3.jvm.evidence import FAULT_V1, FAULT_V2, fault, fault_format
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
