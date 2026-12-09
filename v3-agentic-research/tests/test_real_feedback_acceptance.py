"""Opt-in read-only upstream feedback on a copy of a real completed scan."""

import hashlib
import json
import os
import shutil
import uuid
from pathlib import Path

import pytest

from business_helpers import assert_git_source, inspect_archive, run_cli

pytestmark = pytest.mark.docker


def test_public_reporter_feedback_preserves_evidence_without_creating_a_maintainer_rule():
    selected = os.environ.get("FBV3_TEST_REPORT_CASE")
    if not selected:
        pytest.skip("set FBV3_TEST_REPORT_CASE to a reviewed external case JSON")
    case_path = Path(selected).resolve(strict=True)
    case = json.loads(case_path.read_text())
    if "feedback_source_run" not in case:
        pytest.skip("the reviewed case has no independently checked feedback source")
    source = (case_path.parent / case["feedback_source_run"]).resolve(strict=True)
    expected = case["feedback_statement"]
    assert expected["association"] not in {"OWNER", "MEMBER", "COLLABORATOR"}
    before_source = hashlib.sha256((source / "result.json").read_bytes()).hexdigest()
    output = Path(os.environ.get("FBV3_TEST_REPORT_OUTPUT", "runs/report-tests")).resolve()
    root = output / ("feedback-" + uuid.uuid4().hex[:12])
    root.mkdir(parents=True)
    run = root / "run"
    shutil.copytree(source, run, symlinks=True)
    log = root / "commands.log"
    assert_git_source(run / "shared/src", case["source_commit"])
    finding_id = case["feedback_finding"]
    finding = run / "results/findings" / finding_id
    original = (finding / "crash_input.bin").read_bytes()
    original_report = (finding / "report.md").read_bytes()
    record = json.loads((finding / "triage.json").read_text())
    policy = root / "policies"
    run_cli("policy", "init", "--project", record["project"], "--src", run / "shared/src",
            "--policy-dir", policy, log_path=log)
    run_cli("feedback", run, finding_id, "--decision", "known_issue", "--url", expected["url"],
            "--policy-dir", policy, "--budget", "20", timeout=180, log_path=log)
    feedback = json.loads(run_cli("feedback", run, finding_id, "--list", log_path=log).stdout)
    imported = [item for item in feedback if (item.get("document") or {}).get("url") == expected["url"]]
    assert len(imported) == 1
    document = imported[0]["document"]
    assert document["author"] == expected["author"]
    assert document["author_association"] == expected["association"]
    assert document["verified_maintainer"] is False
    assert hashlib.sha256(document["body"].encode()).hexdigest() == expected["body_sha256"]
    assert (finding / "crash_input.bin").read_bytes() == original
    assert expected["url"] in (finding / "report.md").read_text()
    current = json.loads(run_cli("findings", run, finding_id, "--json", log_path=log).stdout)[0]
    assert current["upstream_status"] == "known_issue" and not current["reportable"]
    assert "maintainer_feedback" in current["blocked_by"]
    revisions = json.loads(run_cli("history", run, "--finding", finding_id, "--json", log_path=log).stdout)
    previous = [item for item in revisions["revisions"] if item["feedback_id"] == imported[0]["id"]]
    assert len(previous) == 1
    saved = run / previous[0]["directory"]
    assert (saved / "crash_input.bin").read_bytes() == original
    assert (saved / "report.md").read_bytes() == original_report

    # An authentic public report can inform triage, but its author association
    # cannot be promoted into an upstream maintainer's security-scope decision.
    proposal = root / "unreviewed-rule.json"
    proposal.write_text(json.dumps({"id": "PUBLIC-REPORT", "decision": "out_of_scope",
        "statement": "Review the reported path before deciding security scope.",
        "source": "DOC:" + expected["url"], "quote": document["body"].splitlines()[0],
        "match": {"functions": [case["fault_function"]]}}))
    rejected = json.loads(run_cli("policy", "propose", "--project", record["project"],
        "--src", run / "shared/src", "--policy-dir", policy, "--file", proposal,
        expected=1, log_path=log).stdout)
    assert rejected[0]["status"] == "rejected" and "maintainer" in rejected[0]["reason"]
    checked = json.loads(run_cli("policy", "check", "--project", record["project"],
        "--src", run / "shared/src", "--policy-dir", policy, log_path=log).stdout)
    assert checked["active_rules"] == []
    archive = root / "updated-report.tar.gz"
    run_cli("export", run, "--finding", finding_id, "--include-history", "-o", archive, log_path=log)
    delivered = inspect_archive(archive)
    assert previous[0]["directory"] + "/report.md" in delivered["names"]
    assert "results/feedback/" + imported[0]["id"] + ".json" in delivered["names"]
    assert hashlib.sha256((source / "result.json").read_bytes()).hexdigest() == before_source


def test_real_maintainer_discussion_sync_is_repeatable_and_keeps_each_statement():
    selected = os.environ.get("FBV3_TEST_MAINTAINER_CASE")
    if not selected:
        pytest.skip("set FBV3_TEST_MAINTAINER_CASE to independently reviewed discussion expectations")
    case_path = Path(selected).resolve(strict=True)
    case = json.loads(case_path.read_text())
    source = (case_path.parent / case["run"]).resolve(strict=True)
    before_source = hashlib.sha256((source / "result.json").read_bytes()).hexdigest()
    expected = {item["url"]: item for item in case["statements"]}
    assert expected and all(item["association"] in {"OWNER", "MEMBER", "COLLABORATOR"}
                            for item in expected.values())
    output = Path(os.environ.get("FBV3_TEST_REPORT_OUTPUT", "runs/report-tests")).resolve()
    root = output / ("maintainer-" + uuid.uuid4().hex[:12])
    root.mkdir(parents=True)
    run = root / "run"
    shutil.copytree(source, run, symlinks=True)
    log = root / "commands.log"
    assert_git_source(run / "shared/src", case["source_commit"])
    finding_id = case["finding"]
    finding = run / "results/findings" / finding_id
    original = (finding / "crash_input.bin").read_bytes()
    original_report = (finding / "report.md").read_bytes()
    record = json.loads((finding / "triage.json").read_text())
    policies = root / "policies"
    run_cli("policy", "init", "--project", record["project"], "--src", run / "shared/src",
            "--policy-dir", policies, log_path=log)
    run_cli("feedback", run, finding_id, "--decision", "needs_information", "--url", next(iter(expected)),
            "--policy-dir", policies, "--budget", "20", timeout=180, log_path=log)
    sync = ("sync-feedback", run, "--finding", finding_id, "--policy-dir", policies, "--budget", "20", "--json")
    first = json.loads(run_cli(*sync, timeout=300, log_path=log).stdout)
    assert first["issues"] >= 1 and not first["errors"]
    second = json.loads(run_cli(*sync, timeout=300, log_path=log).stdout)
    assert second["added"] == 0 and not second["errors"]
    saved = json.loads(run_cli("feedback", run, finding_id, "--list", log_path=log).stdout)
    actual = {item["document"]["url"]: item for item in saved
              if (item.get("document") or {}).get("url") in expected}
    assert set(actual) == set(expected)
    for url, item in actual.items():
        doc, oracle = item["document"], expected[url]
        assert doc["author"] == oracle["author"] and doc["author_association"] == oracle["association"]
        assert doc["verified_maintainer"] is True
        assert hashlib.sha256(doc["body"].encode()).hexdigest() == oracle["body_sha256"]
    current = json.loads(run_cli("findings", run, finding_id, "--json", log_path=log).stdout)[0]
    assert not current["reportable"] and "maintainer_feedback" in current["blocked_by"]
    assert (finding / "crash_input.bin").read_bytes() == original
    revisions = json.loads(run_cli("history", run, "--finding", finding_id, "--json", log_path=log).stdout)
    first_id = actual[next(iter(expected))]["id"]
    previous = next(item for item in revisions["revisions"] if item["feedback_id"] == first_id)
    assert (run / previous["directory"] / "report.md").read_bytes() == original_report
    archive = root / "maintainer-history.tar.gz"
    run_cli("export", run, "--finding", finding_id, "--include-history", "-o", archive, log_path=log)
    delivered = inspect_archive(archive)
    assert all("results/feedback/" + item["id"] + ".json" in delivered["names"] for item in actual.values())
    assert hashlib.sha256((source / "result.json").read_bytes()).hexdigest() == before_source
