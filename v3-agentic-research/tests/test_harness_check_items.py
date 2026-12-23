import pytest

from fbv3.harness.adversarial_probing import checks


@pytest.fixture()
def source(tmp_path):
    root = tmp_path / "src"
    root.mkdir()
    (root / "api.c").write_text("line\n" * 200)
    (tmp_path / "outside.c").write_text("line\n")
    return root


def report(evidence="api.c:3-7", entries=("parse",)):
    return {e: {c.id: {"claim": "none: it takes no state", "evidence": [evidence]} for c in checks.P2["native"]}
            for e in entries}


@pytest.mark.parametrize("language,kind", [("c", "native"), ("c++", "native"), ("java", "java"), ("jvm", "java")])
def test_both_variants_have_the_same_numbering(language, kind):
    assert checks.variant(language) == kind
    assert [c.id for c in checks.items("P1", language)] == [f"P1.{n}" for n in range(1, 10)]
    assert [c.id for c in checks.items("P2", language)] == [f"P2.{n}" for n in range(1, 12)]
    assert all(c.id in checks.attack_text(language) for p in ("P1", "P2") for c in checks.items(p, language))


@pytest.mark.parametrize("evidence", ["api.c:3", "/src/api.c:1-100", "api.c:200"])
def test_a_complete_report_is_accepted(source, evidence):
    value = report(evidence, ("parse", "finish"))
    assert checks.merge_report({}, value, ["parse", "finish"], source) == (value, [], {})
    assert "P2.11 Input expectations" in checks.report_text(value, "c")


@pytest.mark.parametrize("evidence,reason", [
    ("api.c", "file:line"), ("api.c:0", "ascending"), ("api.c:9-3", "ascending"), ("api.c:1-101", "1 to 100"),
    ("missing.c:1", "no such file"), ("../outside.c:1", "no such file"), ("api.c:201", "has 200 lines"), (7, "file:line")])
def test_bad_evidence_is_named(source, evidence, reason):
    merged, errors, missing = checks.merge_report({}, report(evidence), ["parse"], source)
    assert merged == {"parse": {}} and len(missing["parse"]) == len(errors) == 11 and all(reason in e for e in errors)


def test_entries_items_and_claims_must_be_complete(source):
    value = report(entries=("parse", "other"))
    del value["parse"]["P2.4"]
    value["parse"]["P2.5"]["claim"] = " "
    value["parse"]["P2.6"]["evidence"] = []
    merged, errors, missing = checks.merge_report({}, value, ["parse", "finish"], source)
    for expected in ("not an entry function of this logic group: other", "parse P2.5: the claim is empty",
                     "parse P2.6: give at least one"):
        assert expected in "\n".join(errors)
    assert missing["parse"] == ["P2.4", "P2.5", "P2.6"] and len(missing["finish"]) == 11
    rest = report(entries=("parse", "finish"))
    rest["parse"] = {"P2.4": rest["parse"]["P2.4"], "P2.5": rest["parse"]["P2.5"], "P2.6": rest["parse"]["P2.6"]}
    assert checks.merge_report(merged, rest, ["parse", "finish"], source)[1:] == ([], {})
    assert checks.merge_report({}, "text", ["parse"], source)[2]
