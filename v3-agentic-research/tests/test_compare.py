import json

import pytest

from fbv3 import cli, compare, triage
from fbv3.config import ConfigError


def saved(root, findings, *, project="lib", covered=1):
    triage._json(root / "result.json", {"run_id": root.name, "status": "completed",
        "harness_runs": [{"harness": "parse", "coverage_final": {"functions_covered": covered}}]})
    triage._json(root / "results/environment/manifest.json", {"project": project, "source_commit": root.name})
    for item in findings:
        triage._json(root / "results/findings" / item["id"] / "triage.json", {"project": project, **item})
    return root


def test_comparison_retains_split_groups_and_never_calls_absence_a_fix(tmp_path):
    before = saved(tmp_path / "old", [
        {"id": "recursive", "status": "needs_review", "signatures": ["stack-overflow|walk@parser.c:8"], "recursion_cycle": ["walk", "parse"]},
        {"id": "gone", "status": "confirmed", "signatures": ["heap-buffer-overflow|copy@parser.c:12"]}])
    after = saved(tmp_path / "new", [
        {"id": "recursive-a", "status": "unstable", "recursion_cycle": ["walk"]},
        {"id": "recursive-b", "status": "out_of_scope", "recursion_cycle": ["parse"]},
        {"id": "new-fault", "status": "needs_review", "signatures": ["heap-buffer-overflow|copy@parser.c:99"]}], covered=4)
    result = compare.compare(before, after)
    assert len(result["seen_in_both"]) == 1
    assert {item["id"] for item in result["seen_in_both"][0]["after"]} == {"recursive-a", "recursive-b"}
    assert result["only_before"][0]["id"] == "gone"
    assert result["only_after"][0]["id"] == "new-fault"
    assert result["coverage"]["parse"]["delta"]["covered"] == 3
    assert "not evidence" in result["note"]


def test_same_located_fault_matches_different_callers_but_not_other_projects(tmp_path):
    before = saved(tmp_path / "old", [{"id": "a", "signatures": ["heap-use-after-free|parse@parse.c:42|caller_a"]}])
    after = saved(tmp_path / "new", [{"id": "b", "signatures": ["heap-use-after-free|parse@parse.c:42|caller_b"]}])
    result = compare.compare(before, after)
    assert result["seen_in_both"][0]["matched_by"] == ["location:heap-use-after-free|parse@parse.c:42"]
    other = saved(tmp_path / "other", [], project="different")
    with pytest.raises(ConfigError, match="same project"):
        compare.compare(before, other)


def test_clean_runs_compare_their_saved_source_identity(tmp_path):
    before, after = tmp_path / "before", tmp_path / "after"
    for root, commit in ((before, "a" * 40), (after, "b" * 40)):
        triage._json(root / "result.json", {"run_id": root.name, "project": "lib", "status": "completed",
            "source": {"source_repository": "owner/lib", "source_commit": commit, "source_dirty": False}})
    result = compare.compare(before, after)
    assert result["before"]["source_commit"] == "a" * 40
    assert result["after"]["source_commit"] == "b" * 40
    assert not result["seen_in_both"] and not result["only_after"]
    data = json.loads((after / "result.json").read_text())
    data["source"]["source_repository"] = "another/lib"
    triage._json(after / "result.json", data)
    with pytest.raises(ConfigError, match="same upstream repository"):
        compare.compare(before, after)


def test_non_github_repositories_compare_across_transport_spellings(tmp_path):
    before, after = tmp_path / "before", tmp_path / "after"
    for root, url in ((before, "https://gitlab.example/team/library.git"),
                      (after, "ssh://gitlab.example:22/team/library.git")):
        triage._json(root / "result.json", {"run_id": root.name, "project": "lib", "status": "completed",
            "source": {"source_repository_url": url, "source_commit": "a" * 40}})
    result = compare.compare(before, after)
    assert result["before"]["source_repository"] == result["after"]["source_repository"] == "gitlab.example/team/library"
    data = json.loads((after / "result.json").read_text())
    data["source"]["source_repository_url"] = "https://gitlab.example/team/another.git"
    triage._json(after / "result.json", data)
    with pytest.raises(ConfigError, match="same upstream repository"):
        compare.compare(before, after)


def test_exported_comparison_is_offline_and_cleans_temporary_paths(tmp_path, capsys):
    from fbv3.bundles import export_bundle
    root = saved(tmp_path / "old", [{"id": "a", "signatures": ["heap-buffer-overflow|parse@parse.c:42"]}])
    (root / "report.md").write_text("# report\n")
    archive = export_bundle(root)
    assert cli.main(["compare", str(root), str(archive), "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["after"]["path"] == str(archive)
    assert len(result["seen_in_both"]) == 1
    assert "fbv3-compare-" not in json.dumps(result)


def test_unlocated_classes_do_not_match_but_reviewed_upstream_identity_can(tmp_path):
    match = {"url": "https://github.com/owner/lib/issues/7", "body_sha256": "a" * 64,
             "evidence": "Same bounded-copy operation."}
    before = saved(tmp_path / "old", [{"id": "a", "signatures": ["stack-buffer-overflow"],
        "existing_issue_gate": {"matched": [match]}}])
    after = saved(tmp_path / "new", [{"id": "b", "signatures": ["stack-buffer-overflow"]},
        {"id": "c", "signatures": ["heap-buffer-overflow|copy@parse.c:3"],
         "existing_issue_gate": {"matched": [match]}}])
    result = compare.compare(before, after)
    assert result["seen_in_both"][0]["after"][0]["id"] == "c"
    assert result["only_after"][0]["id"] == "b"
    assert result["seen_in_both"][0]["matched_by"][0].startswith("upstream:")


def test_existing_duplicate_relationship_follows_its_matched_canonical_finding(tmp_path):
    signature = "heap-buffer-overflow|copy@parse.c:3"
    before = saved(tmp_path / "old", [{"id": "canonical", "status": "confirmed", "signatures": [signature]},
        {"id": "duplicate", "status": "duplicate", "duplicate_of": "canonical", "signatures": []}])
    after = saved(tmp_path / "new", [{"id": "current", "status": "needs_review", "signatures": [signature]}])
    result = compare.compare(before, after)
    assert not result["only_before"]
    assert {item["id"] for item in result["seen_in_both"][0]["before"]} == {"canonical", "duplicate"}
    assert "duplicate_of:canonical" in result["seen_in_both"][0]["matched_by"]


def test_growth_table_compares_each_run_with_its_own_baseline(tmp_path):
    from fbv3.directed.coverage_compare import growth
    for label, count in (("Qwen4", 20), ("Claude Code", 30)):
        base = growth(count, 24, 100)
        base["branches"] = growth(0, 2, 100)
        triage._json(tmp_path / label / "result.json", {"name": label, "run_id": label,
            "harness_runs": [{"harness": "BlobToImage", "coverage_comparison": {
                "baseline": base, "control": {"seconds": count}}}, {"harness": "DrawImage"}]})
    table = compare.growth_table(compare.compare(tmp_path / "Qwen4", tmp_path / "Claude Code"))
    assert "A  Qwen4" in table and "B  Claude Code" in table
    assert "20→24" in table and "+20.00%" in table and "-20.00%" in table
    assert "DrawImage" in table and "n/a" in table
