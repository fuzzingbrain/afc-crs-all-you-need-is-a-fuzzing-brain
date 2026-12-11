"""Opt-in discovery of an externally reviewed real upstream defect."""

import hashlib
import json
import math
import os
import uuid
from pathlib import Path

import pytest

from business_helpers import assert_git_source, inspect_archive, local_settings_args, run_cli

pytestmark = pytest.mark.agent


def test_real_known_defect_is_discovered_without_a_supplied_crash():
    selected = os.environ.get("FBV3_TEST_DISCOVERY_CASE")
    if not selected:
        pytest.skip("set FBV3_TEST_DISCOVERY_CASE to an independently checked upstream case")
    case_path = Path(selected).resolve(strict=True)
    case = json.loads(case_path.read_text())
    required = {"repository", "source_commit", "backend", "crash_classes", "fault_function",
                "fault_file", "fault_line", "upstream_url", "oracle_files"}
    assert required <= case.keys(), required - case.keys()
    backend = case["backend"]
    assert backend in {"claude", "codex", "local"}
    assert isinstance(case["crash_classes"], list) and case["crash_classes"]
    fault_path = Path(case["fault_file"])
    assert not fault_path.is_absolute() and ".." not in fault_path.parts
    assert case["oracle_files"], "independent upstream/reproduction evidence is required"
    for item in case["oracle_files"]:
        path = (case_path.parent / item["path"]).resolve(strict=True)
        with path.open("rb") as stream:
            assert hashlib.file_digest(stream, "sha256").hexdigest() == item["sha256"]
    minutes, duration = float(case.get("budget_minutes", 20)), int(case.get("duration_seconds", 600))
    assert math.isfinite(minutes) and minutes > 0 and 0 < duration <= 1800
    output = Path(os.environ.get("FBV3_TEST_DISCOVERY_OUTPUT", "runs/discovery-tests")).resolve()
    root = output / ("discovery-" + uuid.uuid4().hex[:12])
    root.mkdir(parents=True)
    run, log = root / "run", root / "commands.log"
    # Only the repository and revision reach the agent. The independently
    # reviewed defect, patch, and triggering inputs remain outside its run.
    args = ["scan", case["repository"], "--revision", case["source_commit"],
            "--backend", backend, "--profile", "small", "--sessions", "1",
            "--budget", str(minutes), "--duration", str(duration),
            "--set", "agents.fallback=false", *local_settings_args(backend, case.get("local_settings", {}))]
    if case.get("context_guidance"):
        args += ["--set", "directed.context_guidance=true"]
    if backend == "local":
        for key in ("local_url", "local_model"):
            if case.get(key):
                args += ["--" + key.replace("_", "-"), case[key]]
    run_cli(*args, "-o", run, timeout=int(minutes * 60) + 120, log_path=log)
    result = json.loads((run / "result.json").read_text())
    assert result["status"] == "completed", f"unfinished discovery: {run}"
    assert_git_source(run / "shared/src", case["source_commit"])
    assert result["source"]["source_dirty"] is False
    assert set(result["sessions"]["by_backend"]) == {backend}
    assert any(group["functions_analysed"] > 0 and group["coverage_final"]["functions_covered"] > 0
               for group in result["logic_groups"])
    if case.get("context_guidance"):
        assert any(group.get("context_guidance", {}).get("seeds", 0) > 0 for group in result["logic_groups"])
    matches = [record for record in result["triage"]["findings"]
               if record.get("crash_class") in case["crash_classes"] and any(
                   frame[0] == case["fault_function"] and Path(frame[1]).parts[-len(fault_path.parts):] == fault_path.parts
                   and int(frame[2]) == case["fault_line"] for frame in record.get("security_call_path", []))]
    assert len(matches) == 1, f"expected one independently known defect, got {len(matches)}: {run}"
    finding = matches[0]
    assert finding["status"] == "confirmed" and finding["upstream_status"] == "known_issue", finding["id"]
    impact = finding["security_impact"]
    assert impact["decision"] in {"credible", "demonstrated"}
    assert set(case.get("required_impacts", [])) <= set(impact["impact_types"])
    assert not set(case.get("forbidden_impacts", [])) & set(impact["impact_types"])
    checked = json.loads(run_cli("findings", run, finding["id"], "--json", log_path=log).stdout)[0]
    assert checked["blocked_by"] == ["new_upstream_issue"] and not checked["reportable"]
    assert case["upstream_url"] in (run / "results/findings" / finding["id"] / "report.md").read_text()
    run_cli("verify-report", run, "--finding", finding["id"], "--json", log_path=log)
    archive = root / "discovered-report.tar.gz"
    run_cli("export", run, "--finding", finding["id"], "-o", archive, log_path=log)
    delivered = inspect_archive(archive)
    assert f"results/findings/{finding['id']}/security_impact.json" in delivered["names"]
