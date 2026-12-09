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


@pytest.mark.parametrize("missing", ["P1", "P2", "P3", "P4", "public_entry", "api_contract",
                                     "unchanged_target", "authentic_fault"])
def test_each_independent_review_obligation_is_mandatory(tmp_path, missing):
    evidence = verification_evidence()
    group = evidence["path_audit"]["principles"] if missing.startswith("P") else evidence["production_review"]["checks"]
    del group[missing]
    assert_submission_state(write_record(tmp_path / "run", evidence), False,
                            "crash_path_audit" if missing.startswith("P") else "production_review")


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
