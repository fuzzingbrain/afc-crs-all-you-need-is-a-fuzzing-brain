"""Opt-in replay of a real detector event independently known to be non-security."""

import hashlib
import json
import os
import shutil
import sqlite3
import uuid
from pathlib import Path

import pytest

from business_helpers import assert_git_source, inspect_archive, local_settings_args, run_cli

pytestmark = pytest.mark.agent


def digest(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def test_real_nonsecurity_event_is_replayed_and_resolved_without_false_impact():
    selected = os.environ.get("FBV3_TEST_NEGATIVE_SECURITY_CASE")
    if not selected:
        pytest.skip("set FBV3_TEST_NEGATIVE_SECURITY_CASE to a reviewed real negative case")
    case_path = Path(selected).resolve(strict=True)
    case = json.loads(case_path.read_text())
    required = {"source_run", "finding", "source_commit", "crash_class", "fault_function",
                "input_sha256", "group", "binary", "binary_sha256", "backend",
                "expected_statuses", "forbidden_impacts", "oracle_files"}
    assert required <= case.keys(), required - case.keys()
    backend = case["backend"]
    assert backend in {"claude", "codex", "local"}
    assert not case.get("daybreak") or backend == "codex"
    minutes = case.get("budget_minutes", 20)
    assert type(minutes) is int and 0 < minutes <= 120
    expected = case["expected_statuses"]
    assert isinstance(expected, list) and expected and set(expected) <= {
        "harness_issue", "out_of_scope", "harness_only"}
    assert isinstance(case["forbidden_impacts"], list) and all(
        isinstance(item, str) for item in case["forbidden_impacts"])
    assert isinstance(case["oracle_files"], list) and case["oracle_files"]
    for oracle in case["oracle_files"]:
        assert digest(case_path.parent / oracle["path"]) == oracle["sha256"]
    for key in ("group", "binary", "finding"):
        assert Path(case[key]).name == case[key] and case[key] not in {".", ".."}

    source = (case_path.parent / case["source_run"]).resolve(strict=True)
    before_result = digest(source / "result.json")
    output = Path(os.environ.get("FBV3_TEST_NEGATIVE_SECURITY_OUTPUT", "runs/negative-security-tests")).resolve()
    root = output / ("negative-" + uuid.uuid4().hex[:12])
    root.mkdir(parents=True)
    run, log = root / "run", root / "commands.log"
    shutil.copytree(source, run, symlinks=True)
    assert_git_source(run / "shared/src", case["source_commit"])
    finding = run / "results/findings" / case["finding"]
    binary = run / "lg" / case["group"] / "out/address" / case["binary"]
    assert digest(binary) == case["binary_sha256"]
    assert digest(finding / "crash_input.bin") == case["input_sha256"]
    initial = json.loads((finding / "triage.json").read_text())
    assert initial["crash_class"] == case["crash_class"]

    def sessions():
        with sqlite3.connect((run / "fbv3.sqlite").as_uri() + "?mode=ro", uri=True) as db:
            return dict(db.execute("SELECT id,backend FROM sessions"))

    previous_sessions = sessions()
    run_cli("triage", run, "--finding", case["finding"], "--budget", str(minutes),
        "--backend", backend, "--sessions", "1", "--set", "agents.fallback=false",
        *(["--local-url", case["local_url"]] if case.get("local_url") else []),
        *(["--local-model", case["local_model"]] if case.get("local_model") else []),
        *local_settings_args(backend, case.get("local_settings", {})),
        *(["--daybreak"] if case.get("daybreak") else []), timeout=minutes * 60 + 120, log_path=log)
    record = json.loads((finding / "triage.json").read_text())
    assert record["status"] in expected, record.get("reason")
    assert record["replay"]["matched"] is True, "the independently reproduced detector event was lost"
    assert any(frame[0] == case["fault_function"] and frame[1] and int(frame[2]) > 0
               for frame in record["security_call_path"])
    assert record["input_sha256"] == digest(finding / "crash_input.bin") == case["input_sha256"]
    impact = record.get("security_impact") or {}
    assert impact.get("decision") not in {"credible", "demonstrated"}
    assert not set(case["forbidden_impacts"]) & set(impact.get("impact_types") or [])
    new_sessions = {key: value for key, value in sessions().items() if key not in previous_sessions}
    assert new_sessions and set(new_sessions.values()) == {backend}
    checked = json.loads(run_cli("findings", run, case["finding"], "--json", log_path=log).stdout)[0]
    assert checked["reportable"] is False
    assert_git_source(run / "shared/src", case["source_commit"])
    assert digest(binary) == case["binary_sha256"]
    archive = root / "negative-report.tar.gz"
    run_cli("export", run, "--finding", case["finding"], "-o", archive, log_path=log)
    delivered = inspect_archive(archive)
    assert f"results/findings/{case['finding']}/sanitizer.log" in delivered["names"]
    assert digest(source / "result.json") == before_result
