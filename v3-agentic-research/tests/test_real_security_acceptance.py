"""Opt-in security-impact review of a privately retained, independently known defect."""

import hashlib
import json
import os
import shutil
import uuid
from pathlib import Path

import pytest

from business_helpers import assert_git_source, inspect_archive, run_cli

pytestmark = pytest.mark.agent


def test_real_known_security_defect_gets_independent_impact_review():
    selected = os.environ.get("FBV3_TEST_SECURITY_CASE")
    if not selected:
        pytest.skip("set FBV3_TEST_SECURITY_CASE to an independently reviewed private case")
    case_path = Path(selected).resolve(strict=True)
    case = json.loads(case_path.read_text())
    required = {"source_run", "finding", "source_commit", "crash_class", "fault_function", "upstream_url", "backend"}
    assert required <= case.keys(), required - case.keys()
    assert case["backend"] in ("claude", "codex", "local")
    for key in ("required_impacts", "forbidden_impacts"):
        assert isinstance(case.get(key, []), list) and all(isinstance(item, str) for item in case.get(key, []))
    source = (case_path.parent / case["source_run"]).resolve(strict=True)
    original_result = hashlib.sha256((source / "result.json").read_bytes()).hexdigest()
    output = Path(os.environ.get("FBV3_TEST_SECURITY_OUTPUT", "runs/security-tests")).resolve()
    root = output / ("security-" + uuid.uuid4().hex[:12])
    root.mkdir(parents=True)
    run = root / "run"
    shutil.copytree(source, run, symlinks=True)
    assert_git_source(run / "shared/src", case["source_commit"])
    finding = run / "results/findings" / case["finding"]
    before_input = hashlib.sha256((finding / "crash_input.bin").read_bytes()).hexdigest()
    initial = json.loads((finding / "triage.json").read_text())
    assert initial["crash_class"] == case["crash_class"]
    log = root / "commands.log"
    # Configure the actual model roles; there is no recorded-model
    # response or injected verdict in this acceptance journey.
    args = ["triage", run, "--finding", case["finding"], "--budget", "20", "--backend", case["backend"], "--sessions", "1",
            "--set", "agents.fallback=false",
            "--set", "triage.enabled=true", "--set", "triage.upstream_lookup=true"]
    if case.get("daybreak"):
        args += ["--daybreak"]
    if case["backend"] == "local":
        if case.get("local_url"):
            args += ["--local-url", case["local_url"]]
        if case.get("local_model"):
            args += ["--local-model", case["local_model"]]
        settings = case.get("local_settings", {})
        assert isinstance(settings, dict) and set(settings) <= {
            "max_output_tokens", "context_tokens", "reasoning_effort", "sampling"}
        for key, value in settings.items():
            args += ["--set", "agents.local." + key + "=" + json.dumps(value)]
    run_cli(*args, timeout=1320, log_path=log)
    record = json.loads((finding / "triage.json").read_text())
    impact = json.loads((finding / "security_impact.json").read_text())
    assert record["status"] == "confirmed" and record["upstream_status"] == "known_issue"
    assert record["verification_version"] == 5
    assert any(frame[0] == case["fault_function"] and frame[1] and int(frame[2]) > 0
               for frame in record["security_call_path"])
    assert record["basic_verified"] is True and record["production_verified"] is True
    assert impact == record["security_impact"]
    assert impact["decision"] in ("credible", "demonstrated")
    assert set(case.get("required_impacts", [])) <= set(impact["impact_types"])
    assert not set(case.get("forbidden_impacts", [])) & set(impact["impact_types"])
    assert set(impact["checks"]) == {"attacker_control", "production_path", "security_consequence", "feasibility"}
    assert all(item["verdict"] == "pass" and item["evidence"] and item["citations"] for item in impact["checks"].values())
    assert impact["input_sha256"] == before_input == record["input_sha256"]
    assert impact["bundle_sha256"] == record["production_review"]["bundle_sha256"]
    assert record["security_review_session_id"] != record["session_id"]
    text = (finding / "report.md").read_text()
    assert case["upstream_url"] in text and case["fault_function"] in text
    assert "Independent security impact" in text and impact["limitations"] in text
    checked = json.loads(run_cli("findings", run, case["finding"], "--json", log_path=log).stdout)[0]
    assert checked["blocked_by"] == ["new_upstream_issue"] and not checked["reportable"]
    run_cli("verify-report", run, "--finding", case["finding"], "--json", log_path=log)
    archive = root / "reviewed-report.tar.gz"
    run_cli("export", run, "--finding", case["finding"], "-o", archive, log_path=log)
    delivered = inspect_archive(archive)
    assert f"results/findings/{case['finding']}/security_impact.json" in delivered["names"]
    assert hashlib.sha256((source / "result.json").read_bytes()).hexdigest() == original_result
