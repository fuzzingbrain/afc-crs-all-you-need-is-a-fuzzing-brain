"""Opt-in source-to-report regression using a real model and pinned upstream."""

from __future__ import annotations

import json
import hashlib
import math
import os
import re
import uuid
from pathlib import Path

import pytest
import yaml

from business_helpers import assert_git_source, inspect_archive, local_settings_args, run_cli

pytestmark = pytest.mark.agent

CASES = {
    "jsmn": ("zserge/jsmn", "25647e692c7906b96ffd2b05ca54c097948e879c", {"jsmn_parse"}, "c"),
    # yyjson 0.13.0 documents both complete-buffer and incremental JSON
    # readers, including the public number parser, in src/yyjson.h.
    "yyjson": ("ibireme/yyjson", "6447536015f3d600f3d65323b10976103b337ca7",
               {"yyjson_read", "yyjson_read_opts", "yyjson_read_file", "yyjson_read_fp",
                "yyjson_incr_read", "yyjson_read_number", "yyjson_mut_read_number"}, "c"),
    "inih": ("benhoyt/inih", "611ab51f8dd7ec583543815b0de693495045fbf8",
             {"ini_parse_string_length", "ini_parse_string", "ini_parse_stream", "ini_parse_file", "ini_parse"}, "c"),
    "tinyexpr": ("codeplea/tinyexpr", "ba2e32bbcc2d1e644a7e132d24c2f542821cabe0",
                 {"te_compile", "te_interp"}, "c"),
    # LibYAML's public stream scanner, event parser, and document loader
    # consume bytes from caller-selected input sources.
    "libyaml": ("yaml/libyaml", "2c891fc7a770e8ba2fec34fc6b545c672beb37e6",
                {"yaml_parser_scan", "yaml_parser_parse", "yaml_parser_load"}, "c"),
    # Public document loaders and XPath query construction are documented
    # untrusted-text entry points in pugixml's upstream manual.
    "pugixml": ("zeux/pugixml", "ee86beb30e4973f5feffe3ce63bfa4fbadf72f38",
                {"load_buffer", "load_buffer_inplace", "load_buffer_inplace_own",
                 "load_string", "load_file", "load", "xpath_query"}, "c++"),
}


def test_real_yyjson_entry_analysis_uses_the_documented_public_api():
    backend = os.environ.get("FBV3_TEST_AGENT_BACKEND", "")
    if not backend or os.environ.get("FBV3_TEST_AGENT_PROJECT") != "yyjson":
        pytest.skip("select the real yyjson project and agent backend for entry-contract acceptance")
    assert backend in {"claude", "codex", "local"}
    repository, revision, _, _ = CASES["yyjson"]
    root = Path(os.environ.get("FBV3_TEST_AGENT_OUTPUT", "runs/agent-tests")).resolve()
    root.mkdir(parents=True, exist_ok=True)
    run = root / ("yyjson-entries-" + uuid.uuid4().hex[:12])
    log_path = root / (run.name + ".log")
    minutes = "20" if backend == "local" else "5"
    run_cli("scan", "https://github.com/" + repository + ".git", "--revision", revision,
            "--stage", "analysis", "--profile", "small", "--budget", minutes, "--sessions", "1",
            "--backend", backend, "--set", "agents.fallback=false", *local_settings_args(backend), "-o", run,
            timeout=int(minutes) * 60 + 120, log_path=log_path)
    summary = json.loads((run / "result.json").read_text())
    assert summary["status"] == "completed" and summary["source"]["source_commit"] == revision
    assert_git_source(run / "shared/src", revision)
    header = (run / "shared/src/src/yyjson.h").read_text()
    # This pinned upstream header explicitly separates documented public
    # declarations from the later implementation and its unchecked helpers.
    marker = "MARK: - JSON Structure (Implementation)"
    assert header.count(marker) == 1
    public = header.split(marker)[0]
    candidates = summary["program_analysis"]["analysis"]["candidates"]
    assert candidates
    for candidate in candidates:
        function = candidate["function"]
        assert re.search(r"\b" + re.escape(function) + r"\s*\(", public), function
        contract = candidate["public_contract"]
        assert contract["description"].strip() and contract["citations"]
    assert "Public API contract:" in (run / "results/program/program.md").read_text()


def test_real_source_to_verified_report():
    backend = os.environ.get("FBV3_TEST_AGENT_BACKEND", "")
    if not backend:
        pytest.skip("set FBV3_TEST_AGENT_BACKEND=claude, codex, or local to run a real model")
    assert backend in {"claude", "codex", "local"}, "unsupported FBV3_TEST_AGENT_BACKEND"
    project = os.environ.get("FBV3_TEST_AGENT_PROJECT", "jsmn")
    assert project in CASES, "unsupported FBV3_TEST_AGENT_PROJECT"
    repository, revision, public_entries, language = CASES[project]
    requested_function = os.environ.get("FBV3_TEST_AGENT_FUNCTION", "")
    assert not requested_function or requested_function in public_entries, "select a documented fixture entry"
    daybreak = os.environ.get("FBV3_TEST_AGENT_DAYBREAK", "0")
    assert daybreak in {"0", "1"}, "FBV3_TEST_AGENT_DAYBREAK must be 0 or 1"
    assert daybreak != "1" or backend == "codex", "Daybreak requires the Codex backend"
    prepare_policy = os.environ.get("FBV3_TEST_AGENT_PREPARE_POLICY", "0")
    assert prepare_policy in {"0", "1"}, "FBV3_TEST_AGENT_PREPARE_POLICY must be 0 or 1"
    budget = os.environ.get("FBV3_TEST_AGENT_BUDGET", "20")
    minutes = float(budget)
    assert math.isfinite(minutes) and minutes > 0, "agent budget must be positive and finite"
    duration = int(os.environ.get("FBV3_TEST_AGENT_DURATION", "600" if backend == "local" else "180"))
    assert 0 < duration <= 1800, "invalid real-test fuzzing duration"
    sanitizers = os.environ.get("FBV3_TEST_AGENT_SANITIZERS", "address").split(",")
    assert "address" in sanitizers and set(sanitizers) <= {"address", "undefined", "memory"}

    # Keep the entire real run on failure, including prompts, build diagnostics,
    # crash inputs, and reports. Nothing belongs in pytest's disposable tmpdir.
    root = Path(os.environ.get("FBV3_TEST_AGENT_OUTPUT", "runs/agent-tests")).resolve()
    root.mkdir(parents=True, exist_ok=True)
    run = root / (project + "-" + uuid.uuid4().hex[:12])
    archive = root / (run.name + ".tar.gz")
    log_path = root / (run.name + ".log")
    policies = root / (run.name + "-policies")

    def invoke(*args):
        return run_cli(*args, timeout=max(180, int(minutes * 60) + 120), log_path=log_path)

    invoke("scan", "https://github.com/" + repository + ".git", "--revision", revision,
           *(["--function", requested_function] if requested_function else []),
           "--profile", "small", "--budget", budget, "--duration", str(duration),
           "--sessions", "1", "--backend", backend, "--set", "agents.fallback=false",
           *local_settings_args(backend),
           "--set", "harness.sanitizers=" + json.dumps(sanitizers),
           *(["--prepare-policy", "--set", "triage.policy_dir=" + json.dumps(str(policies))]
             if prepare_policy == "1" else []),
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
    assert selection["source"] == ("user_requested" if requested_function else "ranked_analysis")
    assert any(item["function"].split("::")[-1] in public_entries for item in selection["targets"])
    if requested_function:
        assert [item["function"] for item in selection["targets"]] == [requested_function]
    assert any(h["status"] == "accepted" and set(h["builds"]) >= {"coverage", *sanitizers}
               for h in summary["harnesses"]), f"no independently accepted harness: {run}"
    assert summary["sessions"]["by_role"].get("reviewer", 0) > 0
    assert set(summary["sessions"]["by_backend"]) == {backend}
    if prepare_policy == "1":
        assert "policy" in summary["stages"] and summary["sessions"]["by_role"].get("policy_analyst", 0) > 0
        derivation = json.loads((run / "results/policy/derivation.json").read_text())
        assert derivation["status"] == "completed" and derivation["source_version"]["source_commit"] == revision
        assert all(item["status"] == "pending_review" for item in derivation["proposals"])
        proxy = Path(derivation["proxy"])
        rules = yaml.safe_load(proxy.read_text())["rules"] if proxy.is_file() else []
        assert {rule["id"] for rule in rules} == {item["id"] for item in derivation["proposals"]}
        for rule in rules:
            assert rule["reviewed"] is False
            citation = re.fullmatch(r"DOC:([^#]+)#L([1-9][0-9]*)(?:-L?([1-9][0-9]*))?", rule["source"])
            assert citation, "the isolated source-only policy needs a source-file citation"
            relative, begin, end = citation.groups()
            document = (run / "shared/src" / relative).resolve(strict=True)
            assert document.is_relative_to((run / "shared/src").resolve())
            contents = document.read_bytes()
            assert hashlib.sha256(contents).hexdigest() == rule["source_sha256"]
            excerpt = "\n".join(contents.decode("utf-8", "replace").splitlines()[int(begin)-1:int(end or begin)])
            assert rule["quote"].strip() and rule["quote"].strip() in excerpt
        checked = json.loads(run_cli("policy", "check", "--project", project,
            "--src", run / "shared/src", "--policy-dir", policies,
            expected=1 if rules else 0, log_path=log_path).stdout)
        assert checked["active_rules"] == []
    assert any(group["functions_analysed"] > 0 and group["coverage_final"]["functions_covered"] > 0
               for group in summary["logic_groups"]), f"no measured directed analysis: {run}"
    if requested_function:
        assert any(name.split("(", 1)[0].split("::")[-1] == requested_function
                   for group in summary["logic_groups"]
                   for name in group["coverage_final"]["covered_names"]), (
                       f"requested public entry never executed: {requested_function}")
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
