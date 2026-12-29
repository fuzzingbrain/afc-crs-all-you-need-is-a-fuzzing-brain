import copy
import json
import os
import time
import urllib.error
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
            return [{**rows[0], "iid": n, "web_url": f"{REPO}/-/issues/{n}"} for n in range(1, 101)] if extra else rows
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


def test_a_merge_request_that_changes_while_read_keeps_its_error(tmp_path, monkeypatch):
    responses(monkeypatch, moving=True)
    result = lookup(tmp_path)
    pull = next(row for row in result["candidates"] if row["kind"] == "pull_request")
    assert "base/head changed" in pull["pull_request"]["error"]
    assert policy.existing_issue_lookup_completed(result)


def test_many_reports_leave_the_best_ones_and_a_fix_to_compare(tmp_path, monkeypatch):
    calls = responses(monkeypatch, extra=True)
    result = lookup(tmp_path)
    assert not result["error"] and policy.existing_issue_lookup_completed(result)
    assert len(result["candidates"]) == 5 and sum(address.partition("?")[0].endswith("/notes") for address in calls) == 5
    assert [row["kind"] for row in result["candidates"]].count("pull_request") == 1
    damaged = copy.deepcopy(result)
    damaged["candidates"].pop()
    assert not policy.existing_issue_lookup_completed(damaged)


@pytest.mark.parametrize("code,complete", [(401, True), (403, True), (500, False)])
def test_comments_for_signed_in_users_only_do_not_stop_the_lookup(tmp_path, monkeypatch, code, complete):
    responses(monkeypatch)
    original = repositories._read
    def fetch(address, *args, **kwargs):
        if address.partition("?")[0].endswith("/notes"):
            raise urllib.error.HTTPError(address, code, "refused", {}, None)
        return original(address, *args, **kwargs)
    monkeypatch.setattr(repositories, "_read", fetch)
    result = lookup(tmp_path)
    assert policy.existing_issue_lookup_completed(result) == complete == (not result["error"])
    if complete:
        assert all("signed-in" in row["context_error"] and row["comments_truncated"] for row in result["candidates"])


@pytest.mark.parametrize("host", repositories.GITLAB_HOSTS)
def test_every_listed_gitlab_site_is_searched_by_its_own_api(tmp_path, monkeypatch, host):
    calls, base = [], f"https://{host}/Team/Lib"
    def fetch(address, deadline=None, *, text=False):
        calls.append(address)
        path = urllib.parse.urlsplit(address).path
        if path.endswith("/projects/team%2Flib"):
            return {"id": 7, "path_with_namespace": "Team/Lib", "web_url": base}
        if path.endswith("/projects/7/issues"):
            return [{"iid": 8, "project_id": 7, "web_url": base + "/-/work_items/8", "title": "t", "description": "d"}]
        return []
    monkeypatch.setattr(repositories, "_read", fetch)
    result = policy.find_existing_issues(tmp_path / "proxy.yaml", base + ".git", {"top_frames": [["parse", "p.c", 1]]}, cache_seconds=0)
    assert policy.existing_issue_lookup_completed(result) and not result["error"]
    assert [row["url"] for row in result["candidates"]] == [base + "/-/work_items/8"]
    assert {urllib.parse.urlsplit(address).netloc for address in calls} == {host}


def test_an_unlisted_host_is_never_contacted(tmp_path, monkeypatch):
    monkeypatch.setattr(repositories, "_read", lambda *a, **k: pytest.fail("network"))
    result = policy.find_existing_issues(tmp_path / "proxy.yaml", "https://gitlab.example/team/lib", {"top_frames": [["parse", "p.c", 1]]})
    assert "cannot be searched" in result["error"]
    with pytest.raises(ConfigError, match="public GitLab site"):
        gitlab.project("https://gitlab.example/team/lib")


def test_gitlab_project_identity_rejects_other_project(monkeypatch):
    monkeypatch.setattr(repositories, "_read", lambda *args, **kwargs:
        {"id": 456, "path_with_namespace": "other/lib", "web_url": "https://gitlab.com/other/lib"})
    with pytest.raises(ConfigError, match="does not match"):
        gitlab.project(REPO)


@pytest.mark.parametrize("declared", [None, "1000+", "2"])
def test_an_incomplete_diff_is_marked_for_the_triager(tmp_path, monkeypatch, declared):
    responses(monkeypatch)
    original = repositories._read
    def fetch(address, *args, **kwargs):
        result = original(address, *args, **kwargs)
        if address.endswith("/merge_requests/9"):
            result["changes_count"] = declared
        return result
    monkeypatch.setattr(repositories, "_read", fetch)
    result = lookup(tmp_path)
    pull = next(row for row in result["candidates"] if row["kind"] == "pull_request")
    assert pull["pull_request"]["files_truncated"] and policy.existing_issue_lookup_completed(result)


@pytest.mark.skipif(os.environ.get("FBV3_TEST_PUBLIC_FORGE") != "1", reason="explicit public-network acceptance")
def test_real_gitlab_public_project_records_both_searches(tmp_path):
    result = policy.find_existing_issues(tmp_path / "proxy.yaml", "https://gitlab.com/fdroid/fdroidclient",
        {"top_frames": [["Fbv3ExactRegressionNoSuchFunction", "Fbv3ExactRegressionNoSuchFunction.java", 1]]},
        cache_seconds=0, deadline=time.monotonic() + 90)
    (tmp_path / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    assert not result["error"] and not result["candidates"]
    assert policy.existing_issue_lookup_completed(result)


@pytest.mark.skipif(os.environ.get("FBV3_TEST_PUBLIC_FORGE") != "1", reason="explicit public-network acceptance")
def test_real_self_hosted_gitlab_finds_a_known_report(tmp_path):
    result = policy.find_existing_issues(tmp_path / "proxy.yaml", "https://gitlab.freedesktop.org/poppler/poppler.git",
        {"crash_class": "heap-buffer-overflow", "top_frames": [["GfxImageColorMap::getDeviceNLine(unsigned char*, unsigned char*, int)", "GfxState.cc", 6032]]},
        cache_seconds=0, deadline=time.monotonic() + 90)
    assert not result["error"] and policy.existing_issue_lookup_completed(result)
    assert any(row["url"].endswith("/1829") for row in result["candidates"])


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


@pytest.mark.parametrize("remote,expected", [
    ("https://gitlab.freedesktop.org/team/lib.git", "https://gitlab.freedesktop.org/team/lib"),
    ("git@gitlab.gnome.org:Team/Lib.git", "https://gitlab.gnome.org/team/lib"),
    ("https://github.com/Team/Lib.git", "team/lib")])
def test_the_checked_out_source_names_the_repository_to_search(tmp_path, monkeypatch, remote, expected):
    import subprocess
    for command in (["init", "-q"], ["remote", "add", "origin", remote]):
        subprocess.run(["git", "-C", str(tmp_path), *command], check=True)
    assert policy.repository_name(tmp_path) == expected
    if expected.startswith("https://"):
        asked = []
        monkeypatch.setattr(repositories, "_read", lambda address, *a, **k: asked.append(address) or {})
        policy.find_existing_issues(tmp_path / "proxy.yaml", policy.repository_name(tmp_path), {"top_frames": [["parse", "p.c", 1]]})
        assert asked and asked[0].startswith(expected.rsplit("/", 2)[0] + "/api/v4/projects/team%2F")
