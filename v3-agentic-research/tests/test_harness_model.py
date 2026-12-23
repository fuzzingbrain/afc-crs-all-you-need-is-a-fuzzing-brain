"""LogicGroup, Harness and HarnessVersion."""

import pytest

from fbv3.harness.model import ACCEPTED, Harness, LogicGroup

LG = LogicGroup("Header parsing", ("parse",), ("read_header",), "Parses headers.", {"src/p.c": "the parser"})


def test_best_build_falls_back_when_a_version_is_disqualified():
    h = Harness("header", LG)
    for qualified in (False, True, True, False):
        h.add_version(binary="fuzz").qualified = qualified
    assert h.best_build == 3
    h.version(3).disqualified = "the harness leaks"
    assert h.best_build == 2
    h.version(2).disqualified = "the same leak"
    assert h.best_build is None
    with pytest.raises(ValueError, match="no version"):
        h.final


def test_a_harness_survives_storage_unchanged():
    h = Harness("header", LG, status=ACCEPTED, adversarial_probing_rounds=2, last_good_build=1)
    h.add_version(binary="fuzz", builds={"address": "/a", "coverage": "/c"}, source_path="/s/fuzz.c").qualified = True
    again = Harness.from_dict(h.to_dict())
    assert again == h and again.usable
    assert again.entries == ("parse",) and again.own_names() == ["fuzz"] and str(again.coverage_out) == "/c"
