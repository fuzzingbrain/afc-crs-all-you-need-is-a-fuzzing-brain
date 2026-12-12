"""Quality decisions from retained experiment evidence, without model inference."""

import json
import hashlib
import os
import sqlite3
from pathlib import Path

import pytest

from fbv3 import quality
from fbv3.config import ConfigError
from fbv3.provenance import source_fingerprint
from report_contract import verification_evidence


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value), encoding="utf-8")


def saved_runs(tmp_path):
    """Recorded experiment metadata only; these are not benchmark results."""
    specs = {}
    for backend in ("claude", "codex", "local"):
        root = tmp_path / backend
        source = root / "shared/src"
        source.mkdir(parents=True)
        (source / "README").write_text("A source identity fixture.\n")
        source_hash = source_fingerprint(source)
        session = root / "sessions/one"
        write(session / "model.json", {"model": "test-local", "server": {"build_info": "pinned"}})
        task = {"limits": {"wall_time_seconds": 1200}, "agents": {"max_sessions": 1,
            "fallback": False, "alternate": [], "roles": {}, "local": {"model": "test-local"}},
            "directed": {"corpus_dirs": []}}
        summary = {"run_id": backend, "run_dir": str(root), "status": "completed",
            "tool": {"code_sha256": "a" * 64}, "source": {"source_commit": "b" * 40,
                "source_content_sha256": source_hash, "source_dirty": False,
                "source_repository": "example/parser"},
            "stages": ["analysis", "integrate", "harness", "directed", "triage"],
            "program_analysis": {"selection": {"targets": [{"function": "parse_document"}]}},
            "harnesses": [{"status": "accepted", "builds": ["address", "coverage"]}],
            "logic_groups": [{"functions_analysed": 1, "coverage_final": {"functions_covered": 2}}]}
        write(root / "result.json", summary)
        for name in ("report.md", "report.html", "summary.html", "results.sarif"):
            (root / name).write_text("Retained report fixture.\n")
        with sqlite3.connect(root / "fbv3.sqlite") as db:
            db.execute("CREATE TABLE runs (id TEXT, task TEXT)")
            db.execute("CREATE TABLE sessions (backend TEXT, session_dir TEXT, created_at REAL)")
            db.execute("INSERT INTO runs VALUES (?,?)", (backend, json.dumps(task)))
            db.execute("INSERT INTO sessions VALUES (?,?,?)", (backend, str(session), 10.0))
        specs[backend] = {"run": backend}
    manifest = {"format": "fbv3-quality-suite-v1", "reviewed_by": "Independent test reviewer",
        "cases": [{"id": "clean-parser", "kind": "discovery", "source_commit": "b" * 40,
            "source_content_sha256": source_hash, "public_entries": ["parse_document"],
            "runs": specs, "expectations": []}]}
    path = tmp_path / "suite.json"
    write(path, manifest)
    return path, manifest


def test_clean_completed_scans_cannot_manufacture_a_quality_percentage(tmp_path):
    path, _ = saved_runs(tmp_path)
    result = quality.evaluate(path)
    assert not result["qualified_on_manifest"]
    assert all(result["cases"][0]["checks"].values())
    assert result["comparisons"]["discovery"]["claude"]["relative_recall"] is None
    assert result["totals"]["discovery"]["positive"] == 0
    assert any("10 discovery defects" in item for item in result["blocked_by"])


def test_retained_source_edits_invalidate_an_otherwise_matching_run(tmp_path):
    path, _ = saved_runs(tmp_path)
    (tmp_path / "local/shared/src/README").write_text("Changed after the scan.\n")
    result = quality.evaluate(path)
    assert "clean-parser: local:retained_source_integrity" in result["blocked_by"]


def test_jvm_quality_uses_the_frozen_source_but_requires_real_runtime_evidence(tmp_path):
    path, _ = saved_runs(tmp_path)
    for backend in quality.BACKENDS:
        root = tmp_path / backend
        (root / "shared/src").rename(root / "source")
        with sqlite3.connect(root / "fbv3.sqlite") as db:
            task = json.loads(db.execute("SELECT task FROM runs").fetchone()[0])
            task["language"] = "jvm"
            db.execute("UPDATE runs SET task=?", (json.dumps(task),))
        summary = quality.read(root / "result.json")
        summary["harnesses"][0]["builds"] = ["address"]
        write(root / "result.json", summary)
    checks = quality.evaluate(path)["cases"][0]["checks"]
    assert all(checks[backend + ":retained_source_integrity"] for backend in quality.BACKENDS)
    assert all(not checks[backend + ":accepted_harness"] for backend in quality.BACKENDS)


@pytest.mark.parametrize("section,key", [("analysis", "initial_analysis"), ("integrate", "initial_build"),
    ("jvm", "initial_build"), ("jvm", "initial_runtime")])
def test_supplied_analysis_or_build_is_not_fresh_discovery(tmp_path, section, key):
    path, _ = saved_runs(tmp_path)
    with sqlite3.connect(tmp_path / "local/fbv3.sqlite") as db:
        task = json.loads(db.execute("SELECT task FROM runs").fetchone()[0])
        task.setdefault(section, {})[key] = "/retained/earlier-work"
        db.execute("UPDATE runs SET task=?", (json.dumps(task),))
    assert "clean-parser: local:fresh_discovery" in quality.evaluate(path)["blocked_by"]


def test_real_jvm_quality_recognizes_unchanged_source_runtime_and_coverage(tmp_path):
    location = os.environ.get("FBV3_TEST_QUALITY_JVM_RUN")
    if not location:
        pytest.skip("set a retained real completed JVM discovery run")
    root = Path(location).resolve()
    run = quality._run({"run": str(root)}, root.parent, "discovery")
    source = run["summary"]["source"]
    assert source["source_commit"] == "f7503adfbad8b44eb079d564f2784aeaa034647c" and not source["source_dirty"]
    actual = source_fingerprint(quality._retained_source(root, run["task"]))
    previous = source_fingerprint(root / "shared/src")
    assert actual == source["source_content_sha256"] and previous != actual
    assert quality._accepted_harness(run)
    write(tmp_path / "control.json", {"source_run": str(root), "source": source,
        "previous_source_sha256": previous, "checked_source_sha256": actual,
        "accepted_harness": True, "jvm_result_sha256": hashlib.sha256((root / "results/jvm.json").read_bytes()).hexdigest(),
        "scope": "Actual JVM evidence compatibility only; this is not a model-parity qualification."})


def test_copied_seeds_and_a_larger_budget_do_not_count_as_matched_discovery(tmp_path):
    path, _ = saved_runs(tmp_path)
    with sqlite3.connect(tmp_path / "local/fbv3.sqlite") as db:
        task = json.loads(db.execute("SELECT task FROM runs").fetchone()[0])
        task["directed"]["corpus_dirs"] = ["/private/known-crashes"]
        task["limits"]["wall_time_seconds"] = 2400
        db.execute("UPDATE runs SET task=?", (json.dumps(task),))
    result = quality.evaluate(path)
    assert "clean-parser: identical_budget_and_settings" in result["blocked_by"]
    assert "clean-parser: local:fresh_discovery" in result["blocked_by"]


def test_unadjudicated_extra_finding_is_neither_a_true_nor_false_positive(tmp_path):
    path, _ = saved_runs(tmp_path)
    write(tmp_path / "local/results/findings/extra/triage.json", {"id": "extra", "status": "confirmed"})
    result = quality.evaluate(path)
    assert result["cases"][0]["runs"]["local"]["unreviewed_positive_claims"] == ["extra"]
    assert "clean-parser: local:all_positive_claims_adjudicated" in result["blocked_by"]
    assert result["counts"]["discovery"]["local"]["positive"] == 0


def test_one_finding_cannot_inflate_the_defect_count(tmp_path):
    path, manifest = saved_runs(tmp_path)
    for backend in quality.BACKENDS:
        write(tmp_path / backend / "results/findings/rejected/triage.json",
              {"id": "rejected", "status": "harness_issue"})
    manifest["cases"][0]["expectations"] = [{"id": str(i), "outcome": "rejected",
        "findings": {backend: "rejected" for backend in quality.BACKENDS}} for i in range(2)]
    write(path, manifest)
    with pytest.raises(ConfigError, match="multiple defects"):
        quality.evaluate(path)


@pytest.mark.parametrize("candidate,reference,ratio,passed", [(0, 0, None, False),
    (4, 0, None, False), (9, 10, .9, True), (8, 10, .8, False), (10, 10, 1, True)])
def test_recall_uses_actual_reviewed_defect_counts(candidate, reference, ratio, passed):
    assert quality.relative_recall(candidate, reference) == {"candidate": candidate,
        "reference": reference, "relative_recall": ratio, "passed": passed}


def test_a_known_issue_needs_current_production_evidence_and_the_right_link(tmp_path, monkeypatch):
    from fbv3 import evidence
    monkeypatch.setattr(evidence, "inspect_evidence", lambda *a, **k: {"ok": True})
    url = "https://github.com/example/parser/issues/7"
    record = {**verification_evidence(), "id": "one", "status": "confirmed", "upstream_status": "known_issue",
              "tracked_upstream": [url]}
    run = {"root": tmp_path, "findings": {"one": record}}
    expected = {"outcome": "known_issue", "upstream_url": url, "required_impacts": ["memory_corruption"]}
    result = quality._finding(run, "one", expected, cache={})
    assert result["correct"], result
    record["verification_version"] = 4
    assert not quality._finding(run, "one", expected, cache={})["correct"]
    record["verification_version"] = 5
    expected["forbidden_impacts"] = ["memory_corruption"]
    assert "forbidden_impacts" in quality._finding(run, "one", expected, cache={})["failed"]


def test_a_rejected_finding_cannot_bypass_reviewed_impact_limits(tmp_path):
    path, manifest = saved_runs(tmp_path)
    for backend in quality.BACKENDS:
        write(tmp_path / backend / "results/findings/rejected/triage.json", {
            "id": "rejected", "status": "out_of_scope", "security_impact": {
                "impact_types": ["invalid_memory_read"]}})
    manifest["cases"][0]["expectations"] = [{"id": "outside-policy", "outcome": "rejected",
        "required_impacts": ["invalid_memory_read"], "forbidden_impacts": ["code_execution"],
        "findings": {backend: "rejected" for backend in quality.BACKENDS}}]
    write(path, manifest)
    result = quality.evaluate(path)
    assert result["counts"]["discovery"]["local"]["negative"] == 1

    # A rejection can be correct on policy while making an unsupported impact
    # claim. The independently reviewed expectation must still reject it.
    write(tmp_path / "local/results/findings/rejected/triage.json", {
        "id": "rejected", "status": "out_of_scope", "security_impact": {
            "impact_types": ["code_execution"]}})
    result = quality.evaluate(path)
    checked = result["cases"][0]["expectations"][0]["runs"]["local"]
    assert set(checked["failed"]) == {"required_impacts", "forbidden_impacts"}
    assert result["counts"]["discovery"]["local"]["negative"] == 0
    assert "clean-parser/outside-policy/local: incorrect adjudication or evidence" in result["blocked_by"]


def test_retriage_provenance_records_the_actual_workflow_and_budget(tmp_path):
    from fbv3 import operations
    from fbv3.store import Store
    store = Store(tmp_path)
    try:
        store.start_run("fixture", {"limits": {"wall_time_seconds": 60}})
        task = {"limits": {"wall_time_seconds": 1200}, "agents": {"max_sessions": 1}}
        operation = operations.start(store, "triage", seconds=1200, task=task)
        saved = Path(tmp_path / operation["provenance"])
        assert quality.read(saved)["task"] == task
        assert len(quality.read(saved)["tool"]["code_sha256"]) == 64
        operations.finish(store, operation, "completed")
        result = quality.read(saved)["operation"]
        assert result["status"] == "completed" and result["budget_seconds"] == 1200
        assert result["ended_at"] >= result["started_at"]
    finally:
        store.close()
