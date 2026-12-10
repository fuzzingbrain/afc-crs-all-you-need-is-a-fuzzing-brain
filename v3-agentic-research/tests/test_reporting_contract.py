"""The recipient's reportability decision follows the published business rules."""

import json

import pytest

from business_helpers import run_cli
from report_contract import verification_evidence


def write_record(root, record):
    finding = root / "results/findings/candidate"
    finding.mkdir(parents=True, exist_ok=True)
    record = {"id": "candidate", "status": "confirmed",
              "report": "results/findings/candidate/report.md", **record}
    (finding / "triage.json").write_text(json.dumps(record))
    (finding / "report.md").write_text("# Candidate awaiting the recorded verification gates\n")
    # Deliberately stale counts: readers must evaluate the evidence itself.
    (root / "result.json").write_text(json.dumps({"run_id": "recorded-run", "name": "project",
        "status": "completed", "reportable_bugs": 99, "triage": {"findings": [record]}}))
    return root


def assert_submission_state(root, expected, blocker=""):
    result = json.loads(run_cli("findings", root, "--json").stdout)
    assert len(result) == 1 and result[0]["reportable"] is expected
    assert result[0]["report"] == str(root / "results/findings/candidate/report.md")
    if blocker:
        assert blocker in result[0]["blocked_by"]
    summary = json.loads(run_cli("summary", root, "--json").stdout)
    assert summary["counts"]["reportable"] == int(expected)
    assert summary["findings"][0]["reportable"] is expected
    badges = {"harness_replay": "harness", "stable_replay": "stable", "production_reproduction": "production",
              "production_review": "review"}
    if blocker in badges:
        assert summary["findings"][0]["verification"][badges[blocker]] is False


@pytest.mark.parametrize("missing", ["P1", "P2", "P3", "P4", "public_entry", "api_contract",
                                     "unchanged_target", "authentic_fault"])
def test_each_independent_review_obligation_is_mandatory(tmp_path, missing):
    evidence = verification_evidence()
    group = evidence["path_audit"]["principles"] if missing.startswith("P") else evidence["production_review"]["checks"]
    del group[missing]
    assert_submission_state(write_record(tmp_path / "run", evidence), False,
                            "crash_path_audit" if missing.startswith("P") else "production_review")


@pytest.mark.parametrize("missing", ["attacker_control", "production_path", "security_consequence", "feasibility"])
def test_real_crash_is_not_reportable_without_each_security_obligation(tmp_path, missing):
    evidence = verification_evidence()
    evidence["security_impact"]["checks"][missing]["verdict"] = "unknown"
    assert_submission_state(write_record(tmp_path / "run", evidence), False, "security_impact")


def test_a_previous_verified_report_needs_the_new_independent_security_review(tmp_path):
    evidence = verification_evidence()
    evidence["verification_version"] = 3
    del evidence["security_impact"]
    root = write_record(tmp_path / "run", evidence)
    assert_submission_state(root, False, "security_impact")
    assert "current_policy" in json.loads(run_cli("findings", root, "--json").stdout)[0]["blocked_by"]


@pytest.mark.parametrize("field,value", [("input_sha256", None), ("bundle_sha256", None),
    ("input_sha256", "c" * 64), ("bundle_sha256", "c" * 64), ("input_sha256", "b"),
    ("bundle_sha256", "")])
def test_positive_impact_must_belong_to_the_same_input_and_reviewed_bundle(tmp_path, field, value):
    evidence = verification_evidence()
    if value is None:
        evidence["security_impact"].pop(field)
    else:
        evidence["security_impact"][field] = value
    assert_submission_state(write_record(tmp_path / "run", evidence), False, "security_impact")


def test_submission_draft_does_not_reuse_an_impact_from_a_different_input(tmp_path):
    from fbv3 import html_report, triage
    record = {**verification_evidence(), "id": "changed-input", "project": "parser", "status": "confirmed",
              "input_sha256": "c" * 64, "analysis": {"title": "Changed reproduction"}}
    triage.write_finding(tmp_path, record, {"crash_class": "heap-buffer-overflow"}, {})
    for document in ((tmp_path / "issue.md").read_text(), html_report.render({"triage": {"findings": [record]}})):
        assert "Independent security impact has not been established" in document
        assert "Supported consequences: memory corruption" not in document
    assert json.loads((tmp_path / "triage.json").read_text())["security_impact"]["input_sha256"] == "b" * 64


@pytest.mark.parametrize("decision,expected", [("credible", True), ("demonstrated", True),
    ("needs_review", False), ("not_security", False)])
def test_reportability_uses_the_independent_impact_decision(tmp_path, decision, expected):
    evidence = verification_evidence()
    evidence["security_impact"]["decision"] = decision
    assert_submission_state(write_record(tmp_path / "run", evidence), expected,
                            "" if expected else "security_impact")


@pytest.mark.parametrize("reviewed", [True, False])
def test_submission_draft_cannot_repeat_an_unsubstantiated_impact(tmp_path, reviewed):
    from fbv3 import html_report, triage
    evidence = verification_evidence()
    initial_claim = "The crash permits arbitrary code execution."
    record = {**evidence, "id": "parser-read", "project": "parser", "status": "needs_review",
              "analysis": {"title": "Out-of-bounds read", "impact": initial_claim}}
    if reviewed:
        record["security_impact"].update(impact_types=["denial_of_service"],
            observed_effect="The production process exits on the retained input.",
            limitations="No read or write primitive beyond the recorded fault is demonstrated.")
    else:
        record.pop("security_impact")
    triage.write_finding(tmp_path, record, {"crash_class": "stack-buffer-overflow"}, {})
    documents = [(tmp_path / name).read_text() for name in ("report.md", "issue.md")]
    documents.append(html_report.render({"triage": {"findings": [record]}}))
    for document in documents:
        assert initial_claim not in document
        if reviewed:
            assert "denial of service" in document
            assert record["security_impact"]["observed_effect"] in document
            assert record["security_impact"]["limitations"] in document
        else:
            assert "Independent security impact has not been established" in document
    assert json.loads((tmp_path / "triage.json").read_text())["analysis"]["impact"] == initial_claim


def test_credible_invalid_read_does_not_claim_a_write_or_disclosure(tmp_path):
    from fbv3.security_impact import narrative, summary
    evidence = verification_evidence()
    impact = evidence["security_impact"]
    impact.update(impact_types=["invalid_memory_read"],
                  observed_effect="The supported parser reads one byte before its line buffer.",
                  limitations="No attacker-visible disclosure or invalid write was observed.")
    assert_submission_state(write_record(tmp_path / "run", evidence), True)
    assert summary(impact, verified=True)["label"] == "Credible: invalid memory read"
    assert "Supported consequences: invalid memory read." in narrative(impact)
    assert "memory corruption" not in narrative(impact)


@pytest.mark.parametrize("field,value,blocker", [
    ("basic_verified", False, "harness_replay"),
    ("basic_verified", "false", "harness_replay"),
    ("basic_verified", 1, "harness_replay"),
    ("production_verified", False, "production_reproduction"),
    ("production_verified", "false", "production_reproduction"),
    ("production_verified", 1, "production_reproduction"),
    ("stable_replay", {"passed": False}, "stable_replay"),
    ("stable_replay", {"passed": "false"}, "stable_replay"),
    ("stable_replay", {"passed": 1}, "stable_replay"),
    ("security_gate", {"decision": "needs_review"}, "security_scope"),
    ("verification_version", 0, "current_policy"),
    ("evidence_packaging", {"complete": False}, "evidence_packaging"),
    ("evidence_packaging", {"complete": "true"}, "evidence_packaging"),
])
def test_saved_reproduction_claims_require_explicit_success(tmp_path, field, value, blocker):
    evidence = verification_evidence()
    evidence[field] = value
    assert_submission_state(write_record(tmp_path / "run", evidence), False, blocker)


@pytest.mark.parametrize("field,value,blocker", [
    ("stable_replay", True, "stable_replay"),
    ("stable_replay", "passed", "stable_replay"),
    ("security_gate", "in_scope", "security_scope"),
    ("security_gate", ["in_scope"], "security_scope"),
    ("path_audit", True, "crash_path_audit"),
    ("production_review", ["pass"], "production_review"),
    ("upstream_lookup", True, "upstream_lookup"),
])
def test_incomplete_saved_review_shapes_remain_inspectable(tmp_path, field, value, blocker):
    evidence = verification_evidence()
    evidence[field] = value
    root = write_record(tmp_path / "run", evidence)
    assert_submission_state(root, False, blocker)
    run_cli("summary", root, "--html")
    assert (root / "summary.html").is_file()


@pytest.mark.parametrize("group,key,field,value,blocker", [
    ("path_audit", "P1", "evidence", "   ", "crash_path_audit"),
    ("path_audit", "P3", "citations", [""], "crash_path_audit"),
    ("path_audit", "P4", "citations", "parser.c:7", "crash_path_audit"),
    ("production_review", "public_entry", "evidence", "\n", "production_review"),
    ("production_review", "api_contract", "citations", [None], "production_review"),
    ("production_review", "unchanged_target", "citations", "parser.c:7", "production_review"),
])
def test_a_review_needs_readable_evidence_and_actual_citation_entries(tmp_path, group, key, field, value, blocker):
    evidence = verification_evidence()
    evidence[group]["principles" if group == "path_audit" else "checks"][key][field] = value
    assert_submission_state(write_record(tmp_path / "run", evidence), False, blocker)


@pytest.mark.parametrize("pending", [None, False])
def test_recorded_maintainer_questions_cannot_be_cleared_by_a_missing_resolution(tmp_path, pending):
    evidence = verification_evidence()
    evidence["upstream_feedback"] = [{"id": "reviewed-comment", "message": "Show the public API reproduction.",
                                      "decision": "needs_information"}]
    if pending is not None:
        evidence["feedback_pending"] = pending
    assert_submission_state(write_record(tmp_path / "run", evidence), False, "maintainer_feedback")


@pytest.mark.parametrize("state,expected", [
    ("missing", False), ("empty", False), ("issue_only", False), ("wrong_repository", False),
    ("different_terms", False), ("incomplete", False), ("failed", False), ("string_override", False),
    ("complete", True), ("mixed_case", True), ("manual_override", True),
])
def test_upstream_search_needs_recorded_issue_and_pr_results(tmp_path, state, expected):
    evidence = verification_evidence()
    lookup = evidence["upstream_lookup"]
    if state == "missing":
        del evidence["upstream_lookup"]
    elif state == "empty":
        evidence["upstream_lookup"] = {}
    elif state == "issue_only":
        lookup["queries"].pop()
    elif state == "wrong_repository":
        lookup["repository"] = "another/project"
    elif state == "different_terms":
        lookup["queries"][1] = 'repo:example/project is:pr "another_function"'
    elif state == "incomplete":
        lookup["incomplete_queries"] = lookup["queries"][:1]
    elif state == "failed":
        lookup["error"] = "API rate limit"
    elif state == "string_override":
        evidence["upstream_lookup"] = {"disabled": "true"}
    elif state == "mixed_case":
        lookup["repository"] = "Example/Project"
        lookup["queries"] = [query.replace("example/project", "Example/Project") for query in lookup["queries"]]
    elif state == "manual_override":
        evidence["upstream_lookup"] = {"disabled": True}
    assert_submission_state(write_record(tmp_path / "run", evidence), expected,
                            "" if expected else "upstream_lookup")


def test_known_issue_preserves_its_link_without_becoming_a_new_report(tmp_path):
    evidence = verification_evidence()
    url = "https://github.com/example/project/issues/12"
    evidence.update(upstream_status="known_issue", existing_issue_gate={"matched": [
        {"url": url, "title": "Existing upstream report"}]})
    root = write_record(tmp_path / "run", evidence)
    assert_submission_state(root, False, "new_upstream_issue")
    text = run_cli("summary", root).stdout
    assert url in text and str(root / "results/findings/candidate/report.md") in text
