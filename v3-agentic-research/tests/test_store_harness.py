"""The store holds the only copy of a harness's state."""

import pytest

from fbv3.harness.model import ACCEPTED, FAILED, Harness, LogicGroup
from fbv3.common.store import Store


def test_every_step_is_saved_and_a_final_status_never_changes(tmp_path):
    store = Store(tmp_path)
    harness = Harness("parse", LogicGroup("parse", ("api_parse",)), stage="research")
    store.save_harness(harness)
    first = harness.add_version(path="fbv3_parse.c", binary="fuzz_parse", builds={"address": "/b/1"})
    first.qualified, harness.last_good_build, harness.stage = True, 1, "adversarial_probing"
    store.save_harness(harness)
    harness.add_version(path="fbv3_parse.c")
    harness.status = ACCEPTED
    store.save_harness(harness)
    store.close()

    store = Store(tmp_path)
    saved = store.harness("parse")
    assert saved == harness and saved.best_build == 1 and saved.final.binary == "fuzz_parse"
    harness.status = FAILED
    with pytest.raises(ValueError, match="already accepted"):
        store.save_harness(harness)
    assert store.harness("parse").status == ACCEPTED
    store.close()


def test_a_new_version_reports_a_known_signature_again(tmp_path):
    store = Store(tmp_path)
    first, new = store.add_crash("parse", 1, "long", "short")
    assert new and store.add_crash("parse", 1, "long", "short") == (first, False)
    second, new = store.add_crash("parse", 2, "long", "short")
    assert new and second != first
    assert [c["version"] for c in store.crashes("parse")] == [1, 2]
    store.close()
