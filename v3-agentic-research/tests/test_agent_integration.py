"""Opt-in source-to-report regression using a real subscription and upstream."""

from __future__ import annotations

import json
import math
import os
import uuid
from pathlib import Path

import pytest

from business_helpers import assert_git_source, inspect_archive, run_cli

pytestmark = pytest.mark.agent

CASES = {
    "jsmn": ("zserge/jsmn", "25647e692c7906b96ffd2b05ca54c097948e879c", {"jsmn_parse"}, "c"),
    "tinyexpr": ("codeplea/tinyexpr", "ba2e32bbcc2d1e644a7e132d24c2f542821cabe0",
                 {"te_compile", "te_interp"}, "c"),
    # Public document loaders and XPath query construction are documented
    # untrusted-text entry points in pugixml's upstream manual.
    "pugixml": ("zeux/pugixml", "ee86beb30e4973f5feffe3ce63bfa4fbadf72f38",
                {"load_buffer", "load_buffer_inplace", "load_buffer_inplace_own",
                 "load_string", "load_file", "load", "xpath_query"}, "c++"),
}


def test_real_source_to_verified_report():
    backend = os.environ.get("FBV3_TEST_AGENT_BACKEND", "")
    if not backend:
        pytest.skip("set FBV3_TEST_AGENT_BACKEND=claude or codex to spend subscription quota")
    assert backend in {"claude", "codex"}, "unsupported FBV3_TEST_AGENT_BACKEND"
    project = os.environ.get("FBV3_TEST_AGENT_PROJECT", "jsmn")
    assert project in CASES, "unsupported FBV3_TEST_AGENT_PROJECT"
    repository, revision, public_entries, language = CASES[project]
    daybreak = os.environ.get("FBV3_TEST_AGENT_DAYBREAK", "0")
    assert daybreak in {"0", "1"}, "FBV3_TEST_AGENT_DAYBREAK must be 0 or 1"
    assert daybreak != "1" or backend == "codex", "Daybreak requires the Codex backend"
    budget = os.environ.get("FBV3_TEST_AGENT_BUDGET", "20")
    minutes = float(budget)
    assert math.isfinite(minutes) and minutes > 0, "agent budget must be positive and finite"

    # Keep the entire real run on failure, including prompts, build diagnostics,
    # crash inputs, and reports. Nothing belongs in pytest's disposable tmpdir.
    root = Path(os.environ.get("FBV3_TEST_AGENT_OUTPUT", "runs/agent-tests")).resolve()
    root.mkdir(parents=True, exist_ok=True)
    run = root / (project + "-" + uuid.uuid4().hex[:12])
    archive = root / (run.name + ".tar.gz")
    log_path = root / (run.name + ".log")

    def invoke(*args):
        return run_cli(*args, timeout=max(180, int(minutes * 60) + 120), log_path=log_path)

    invoke("scan", "https://github.com/" + repository + ".git", "--revision", revision,
           "--profile", "small", "--budget", budget, "--duration", "180",
           "--sessions", "1", "--backend", backend, "--set", "agents.fallback=false",
           *(["--daybreak"] if daybreak == "1" else []), "-o", run)
    summary = json.loads((run / "result.json").read_text(encoding="utf-8"))
    assert summary["status"] == "completed", f"incomplete run: {run}"
    assert summary["source"]["source_commit"] == revision
    assert summary["source"]["source_dirty"] is False
    assert_git_source(run / "shared/src", revision)
    assert summary["language"] == language
    assert set(summary["stages"]) >= {"analysis", "integrate", "harness", "directed", "triage"}
    assert summary["program_analysis"]["status"] == "completed"
    assert summary["program_analysis"]["source_version"]["source_content_sha256"] == summary["source"]["source_content_sha256"]
    selection = summary["program_analysis"]["selection"]
    assert selection["source"] == "ranked_analysis"
    assert any(item["function"].split("::")[-1] in public_entries for item in selection["targets"])
    assert any(h["status"] == "accepted" and set(h["builds"]) >= {"address", "coverage"}
               for h in summary["harnesses"]), f"no independently accepted harness: {run}"
    assert summary["sessions"]["by_role"].get("reviewer", 0) > 0
    assert set(summary["sessions"]["by_backend"]) == {backend}
    assert any(group["functions_analysed"] > 0 and group["coverage_final"]["functions_covered"] > 0
               for group in summary["logic_groups"]), f"no measured directed analysis: {run}"
    for name in ("report.md", "report.html", "summary.html", "results.sarif"):
        assert (run / name).is_file(), f"missing report {name}: {run}"

    # Finding a vulnerability is not a pass criterion. Delivering verifiable
    # evidence, whether the run finds zero or more crashes, is.
    invoke("summary", run, "--json")
    invoke("findings", run, "--json")
    invoke("export", run, "-o", archive)
    invoke("verify-bundle", archive, "--json")
    delivered = inspect_archive(archive)
    assert delivered["documents"]["results/source.json"]["source_commit"] == revision
    assert delivered["documents"]["result.json"]["run_id"] == summary["run_id"]
    assert {"report.html", "summary.html", "results.sarif", "results/program/program.md"} <= delivered["names"]
