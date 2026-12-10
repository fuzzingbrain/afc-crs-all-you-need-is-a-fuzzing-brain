"""Opt-in continuation of an independently reviewed, completed real hunt."""

import hashlib
import json
import os
import sqlite3
import uuid
from pathlib import Path

import pytest

from business_helpers import assert_git_source, inspect_archive, run_cli

pytestmark = pytest.mark.agent


def test_unchanged_real_hunt_continues_without_repeating_model_setup():
    selected = os.environ.get("FBV3_TEST_CONTINUATION_CASE")
    if not selected:
        pytest.skip("set FBV3_TEST_CONTINUATION_CASE to a reviewed real continuation case")
    case = json.loads(Path(selected).read_text())
    parent = Path(case["parent"]).resolve(strict=True)
    group, binary = case["group"], case["binary"]
    assert Path(group).name == group and Path(binary).name == binary
    assert_git_source(parent / "shared/src", case["source_commit"])
    previous_result = hashlib.sha256((parent / "result.json").read_bytes()).hexdigest()

    def binary_hash(root):
        with (root / "lg" / group / "out/address" / binary).open("rb") as stream:
            return hashlib.file_digest(stream, "sha256").hexdigest()

    assert binary_hash(parent) == case["binary_sha256"]
    with sqlite3.connect((parent / "fbv3.sqlite").as_uri() + "?mode=ro", uri=True) as db:
        original = db.execute("SELECT value FROM run_metadata WHERE key='original_directory'").fetchone()
        original = Path(original[0]) if original else parent
        completed = set()
        for subject, directory in db.execute(
                "SELECT subject,session_dir FROM sessions WHERE scope='directed' AND role='finder' AND status='completed'"):
            if not subject.startswith(group + "/"):
                continue
            try:
                saved = json.loads((parent / Path(directory).relative_to(original) / "out/finder_assessment.json").read_text())
            except (OSError, ValueError):
                continue
            if saved.get("version") == 1 and saved.get("status") == "complete" and saved.get("citations") and saved.get("evidence"):
                completed.add(subject.removeprefix(group + "/"))
    assert completed, "the external case has no completed function analysis to preserve"
    backend = case["backend"]
    assert backend in {"claude", "codex", "local"}
    duration = case.get("duration_seconds", 900)
    assert type(duration) is int and 0 < duration <= 900
    assert not case.get("daybreak") or backend == "codex"
    prefix = case.get("cli")
    assert prefix is None or isinstance(prefix, list) and prefix and all(isinstance(arg, str) for arg in prefix)
    output = Path(case["output"]).resolve() / ("continuation-" + uuid.uuid4().hex[:12])
    output.mkdir(parents=True)
    run, log = output / "run", output / "commands.log"

    def invoke(*args, **kwargs):
        return run_cli(*args, prefix=prefix, log_path=log, **kwargs)

    process = invoke("resume", parent, "--budget", "20", "--duration", str(duration), "--mode", "directed",
        "--profile", "small", "--backend", backend, "--set", "agents.fallback=false",
        "--set", "agents.max_sessions=1", "--set", "directed.planning_mode=auto",
        "--set", "directed.reuse_completed_analysis=true",
        *(["--local-url", case["local_url"]] if case.get("local_url") else []),
        *(["--local-model", case["local_model"]] if case.get("local_model") else []),
        *(["--daybreak"] if case.get("daybreak") else []), "-o", run, timeout=1320, expected=None)
    assert (run / "result.json").is_file(), (
        f"continuation did not start (exit {process.returncode}); see {log}\n{process.stderr[-3000:]}")
    summary = json.loads((run / "result.json").read_text())
    assert not summary.get("provider_refusal"), "the real provider refused; preserve this run and stop"
    assert summary["status"] == "completed" or (
        summary["status"] == "incomplete" and
        summary["end_reason"] == "one or more report triages did not finish"), process.stderr[-3000:]
    assert process.returncode == (0 if summary["status"] == "completed" else 1)
    assert_git_source(run / "shared/src", case["source_commit"])
    assert binary_hash(run) == case["binary_sha256"]
    roles = summary["sessions"]["by_role"]
    assert not roles.get("seed") and not roles.get("mapper"), "the preserved hunt repeated initial model setup"
    assert roles.get("finder", 0) > 0 and set(summary["sessions"]["by_backend"]) == {backend}
    target = next(item for item in summary["logic_groups"] if item["lg"] == group)
    assert target["functions_reused"] >= len(completed) and target["functions_analysed"] > 0
    assert target["coverage_final"]["functions_covered"] > 0 and not target.get("fuzzer_errors")
    assert hashlib.sha256((parent / "result.json").read_bytes()).hexdigest() == previous_result
    archive = output / "report.tar.gz"
    invoke("export", run, "-o", archive)
    delivered = inspect_archive(archive)
    assert delivered["documents"]["results/source.json"]["source_commit"] == case["source_commit"]
