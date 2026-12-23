import copy
import json
import os
import time
import urllib.parse

import pytest

from fbv3.discovery import policy
from fbv3.triage import upstream_gitlab as gitlab, upstream_repositories as repositories
from fbv3.common.config import ConfigError

REPO = "https://gitlab.com/team/sub/lib"
BASE = "https://gitlab.com/api/v4/projects/123"
REFS = {"base_sha": "a" * 40, "head_sha": "b" * 40, "start_sha": "c" * 40}


def responses(monkeypatch, *, extra=False, moving=False):
    calls, snapshots = [], 0
    def fetch(address, deadline=None, *, text=False):
        nonlocal snapshots
        calls.append(address)
        parsed = urllib.parse.urlsplit(address)
        if parsed.path.endswith("/projects/team%2Fsub%2Flib"):
            return {"id": 123, "path_with_namespace": "team/sub/lib", "web_url": REPO}
        if parsed.path == "/api/v4/projects/123/issues":
            rows = [{"iid": 8, "project_id": 123, "web_url": REPO + "/-/issues/8", "title": "Parser.parse rejection",
                     "description": "The source checks the wrong bound.", "state": "closed", "author": {"username": "reader"}}]
            return rows * 100 if extra else rows
        if parsed.path == "/api/v4/projects/123/merge_requests":
            return [{"iid": 9, "target_project_id": 123, "web_url": REPO + "/-/merge_requests/9",
                     "title": "Fix Parser.parse", "description": "Validate the input bound.", "state": "merged"}]
        if parsed.path.endswith("/notes"):
            return [{"id": 4, "body": "The fixed release contains the check.", "author": {"username": "reviewer"}}]
        if parsed.path.endswith("/merge_requests/9"):
            snapshots += 1
            return {"iid": 9, "web_url": REPO + "/-/merge_requests/9", "state": "merged", "changes_count": "1",
                    "diff_refs": {**REFS, **({"head_sha": "d" * 40} if moving and snapshots > 1 else {})}}
        if parsed.path.endswith("/repository/compare"):
            assert urllib.parse.parse_qs(parsed.query) == {"from": [REFS["base_sha"]], "to": [REFS["head_sha"]], "straight": ["true"]}
            return {"commit": {"id": REFS["head_sha"]}, "compare_timeout": False,
                    "diffs": [{"new_path": "src/Parser.java", "old_path": "src/Parser.java", "diff": "+ validate(input);\n"}]}
        raise AssertionError(address)
    monkeypatch.setattr(repositories, "_read", fetch)
    return calls


def lookup(tmp_path):
    return policy.find_existing_issues(tmp_path / "proxy.yaml", REPO,
        {"top_frames": [["p.Parser.parse", "Parser.java", 10]]}, cache_seconds=0)


def test_gitlab_lookup_keeps_paired_searches_notes_and_immutable_diff(tmp_path, monkeypatch):
    calls = responses(monkeypatch)
    result = lookup(tmp_path)
    assert not result["error"] and policy.existing_issue_lookup_completed(result)
    assert len(result["candidates"]) == 2
    pull = next(row for row in result["candidates"] if row["kind"] == "pull_request")
    assert pull["pull_request"]["head_sha"] == REFS["head_sha"]
    assert pull["pull_request"]["files"][0]["patch_sha256"] == policy._hash(b"+ validate(input);\n")
    assert pull["comments"][0]["url"].endswith("#note_4")
    assert sum(address.endswith("/merge_requests/9") for address in calls) == 2
    damaged = copy.deepcopy(result)
    damaged["candidates"][0]["body"] += " changed"
    assert not policy.existing_issue_lookup_completed(damaged)
    damaged = copy.deepcopy(result)
    damaged["queries"].pop()
    assert not policy.existing_issue_lookup_completed(damaged)


def test_gitlab_moving_merge_request_retains_pending_state(tmp_path, monkeypatch):
    responses(monkeypatch, moving=True)
    result = lookup(tmp_path)
    assert "base/head changed" in result["error"]
    assert not policy.existing_issue_lookup_completed(result)


def test_gitlab_bounded_search_cannot_clear_upstream_gate(tmp_path, monkeypatch):
    responses(monkeypatch, extra=True)
    result = lookup(tmp_path)
    assert result["candidates"] and result["incomplete_queries"]
    assert not policy.existing_issue_lookup_completed(result)


def test_gitlab_project_identity_rejects_other_project(monkeypatch):
    monkeypatch.setattr(repositories, "_read", lambda *args, **kwargs:
        {"id": 456, "path_with_namespace": "other/lib", "web_url": "https://gitlab.com/other/lib"})
    with pytest.raises(ConfigError, match="does not match"):
        gitlab.project(REPO)


@pytest.mark.parametrize("declared", [None, "1000+", "2"])
def test_gitlab_incomplete_changed_file_count_keeps_review_pending(tmp_path, monkeypatch, declared):
    responses(monkeypatch)
    original = repositories._read
    def fetch(address, *args, **kwargs):
        result = original(address, *args, **kwargs)
        if address.endswith("/merge_requests/9"):
            result["changes_count"] = declared
        return result
    monkeypatch.setattr(repositories, "_read", fetch)
    result = lookup(tmp_path)
    assert "diff evidence is incomplete" in result["error"]
    assert result["incomplete_contexts"] == [REPO + "/-/merge_requests/9"]
    assert not policy.existing_issue_lookup_completed(result)


@pytest.mark.skipif(os.environ.get("FBV3_TEST_PUBLIC_FORGE") != "1", reason="explicit public-network acceptance")
def test_real_gitlab_public_project_records_both_searches(tmp_path):
    result = policy.find_existing_issues(tmp_path / "proxy.yaml", "https://gitlab.com/fdroid/fdroidclient",
        {"top_frames": [["Fbv3ExactRegressionNoSuchFunction", "Fbv3ExactRegressionNoSuchFunction.java", 1]]},
        cache_seconds=0, deadline=time.monotonic() + 90)
    (tmp_path / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    assert not result["error"] and not result["candidates"]
    assert policy.existing_issue_lookup_completed(result)


@pytest.mark.skipif(os.environ.get("FBV3_TEST_PUBLIC_FORGE") != "1", reason="explicit public-network acceptance")
def test_real_gitlab_merged_request_retains_public_immutable_comparison(tmp_path):
    repository, base, _ = gitlab.project("https://gitlab.com/fdroid/fdroidclient")
    result = gitlab._pull_context(base, repository, 1828, time.monotonic() + 60)
    (tmp_path / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    assert result["base_sha"] == "4bce35bc035a6859a82bdc9e9eea14b88d62452d"
    assert result["head_sha"] == "eb6da2bb84295c4dfdeeefeb82d60aedd8f472f2"
    assert result["comparison_source"] == "gitlab_repository_compare"
    assert result["files_retained"] == 3 and not result["files_truncated"]
    assert all(row["patch_sha256"] == policy._hash(row["patch"].encode()) for row in result["files"])
