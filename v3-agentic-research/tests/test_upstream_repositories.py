import json
import os
import time
import urllib.parse
from pathlib import Path

import pytest

from fbv3.discovery import policy
from fbv3.triage import upstream_advisories as advisory, upstream_repositories as repositories
from fbv3.common.config import ConfigError
from test_upstream_advisories import URL, published, pom

SHA = "acc44099f5f4af26ff86b4e4e4cc1c874e2dc5c4"
BITBUCKET = "https://bitbucket.org/owner/lib"
FIX = BITBUCKET + "/commits/" + SHA


@pytest.mark.parametrize("value,expected", [
    ("owner/lib", "owner/lib"), ("https://GitHub.com/Owner/Lib.git", "owner/lib"),
    ("git@bitbucket.org:Owner/Lib.git", BITBUCKET),
    ("bitbucket.org/owner/lib", BITBUCKET),
    ("https://gitlab.com/team/sub/lib.git", "https://gitlab.com/team/sub/lib"),
    ("https://name:secret@gitlab.example/team/lib.git?token=secret", "https://gitlab.example/team/lib"),
    ("https://git.example/lib.git", "https://git.example/lib"),
    ("file:///tmp/project", ""), ("/tmp/project", ""), ("https://bitbucket.org/../lib", "")])
def test_selected_repository_identity(value, expected):
    assert repositories.identity(value) == expected


def test_references_and_commits_cannot_cross_repository_boundaries():
    assert repositories.reference(BITBUCKET + "/issues/12/name#comment-1", BITBUCKET)
    assert repositories.commit_sha(FIX, BITBUCKET) == SHA
    assert repositories.commit_sha("https://gitlab.com/team/sub/lib/-/commit/" + SHA,
                                   "https://gitlab.com/team/sub/lib") == SHA
    for value in ("https://bitbucket.org/owner/library/commits/" + SHA,
                  "https://bitbucket.org.attacker.invalid/owner/lib/commits/" + SHA,
                  FIX + "?raw=true", FIX + "#fragment", BITBUCKET + "/commits/main"):
        assert not repositories.commit_sha(value, BITBUCKET)


def test_public_bitbucket_fix_retains_exact_commit_and_patch(monkeypatch):
    calls = []
    def read(address, deadline, *, text=False):
        calls.append(address)
        if "/commit/" in address:
            return {"hash": SHA, "message": "fix parser", "repository": {"full_name": "owner/lib"},
                    "links": {"html": {"href": FIX}}}
        if "/diffstat/" in address:
            return {"values": [{"status": "modified", "new": {"path": "src/Parser.java"},
                                 "old": {"path": "src/Parser.java"}}]}
        assert text and urllib.parse.parse_qs(urllib.parse.urlsplit(address).query) == {"path": ["src/Parser.java"]}
        return "+ rejectUnsafeTag();\n"
    monkeypatch.setattr(repositories, "_read", read)
    result = repositories.commit(BITBUCKET, FIX)
    assert result["sha"] == SHA and not result["files_truncated"]
    assert result["files"][0]["patch_sha256"] == policy._hash(b"+ rejectUnsafeTag();\n")
    assert len(calls) == 3


def test_public_gitlab_fix_keeps_unavailable_diff_explicit(monkeypatch):
    repository = "https://gitlab.com/team/sub/lib"
    fix = repository + "/-/commit/" + SHA
    def read(address, deadline, *, text=False):
        assert "/projects/team%2Fsub%2Flib/repository/commits/" + SHA in address
        if address.endswith(SHA):
            return {"id": SHA, "web_url": fix, "message": "fix parser"}
        return [{"new_path": "src/Large.java", "old_path": "src/Large.java", "diff": "", "too_large": True}]
    monkeypatch.setattr(repositories, "_read", read)
    result = repositories.commit(repository, fix)
    assert not result["files"][0]["patch_available"]
    assert result["files"][0]["patch_sha256"] == policy._hash(b"")


def test_foreign_commit_rejects_wrong_identity(monkeypatch):
    monkeypatch.setattr(repositories, "_read", lambda *args, **kwargs:
        {"hash": "a" * 40, "repository": {"full_name": "owner/lib"}, "links": {"html": {"href": FIX}}})
    with pytest.raises(ConfigError, match="does not match"):
        repositories.commit(BITBUCKET, FIX)
    with pytest.raises(ConfigError, match="redirected"):
        repositories._NoRedirect().redirect_request(None, None, 302, "Found", {}, "https://other.invalid/")


def test_non_github_maven_advisory_does_not_clear_missing_issue_search(tmp_path, monkeypatch):
    source = tmp_path / "source"
    pom(source)
    row = published(source_code_location=BITBUCKET, references=[FIX])
    monkeypatch.setattr(policy, "_fetch_github", lambda endpoint, deadline=None: [row])
    monkeypatch.setattr(repositories, "commit", lambda repository, address, deadline:
        {"url": address, "sha": SHA, "files": [], "files_retained": 0, "files_truncated": False})
    from fbv3.common import source as source_module
    monkeypatch.setattr(source_module, "git_metadata", lambda *args, **kwargs:
        {"source_repository_url": BITBUCKET + ".git"})
    result = policy.find_existing_issues(tmp_path / "policy/proxy.yaml", "", {}, source=source)
    assert result["repository"] == BITBUCKET
    assert result["candidates"][0]["url"] == URL
    assert result["candidates"][0]["commits"][0]["sha"] == SHA
    assert result["advisory_lookup"]["complete"] and result["error"]
    assert not policy.existing_issue_lookup_completed(result)
    assert advisory._candidate(published(source_code_location="https://bitbucket.org/other/lib", references=[]),
                               BITBUCKET, [{"name": "org.example:lib"}]) is None


@pytest.mark.skipif(os.environ.get("FBV3_TEST_PUBLIC_FORGE") != "1", reason="explicit public-network acceptance")
def test_real_snakeyaml_advisory_matches_bitbucket_source_and_immutable_fixes(tmp_path):
    from fbv3.common.source import git_metadata
    source = Path(os.environ["FBV3_TEST_SNAKEYAML_SOURCE"]).resolve()
    metadata = git_metadata(source)
    assert metadata["source_commit"] == "7f5106920d7754ecab734725ba577083e55c7204" and not metadata["source_dirty"]
    result = policy.find_existing_issues(tmp_path / "proxy.yaml", "", {}, source=source,
                                         limit=5, deadline=time.monotonic() + 150)
    (tmp_path / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    rows = [row for row in result["candidates"] if row.get("advisory", {}).get("cve_id") == "CVE-2022-1471"]
    assert len(rows) == 1
    assert {row["sha"] for row in rows[0]["commits"]} == {
        "5014df1a36f50aca54405bb8433bc99a8847f758", "acc44099f5f4af26ff86b4e4e4cc1c874e2dc5c4"}
    assert all(row.get("files") and not row.get("error") for row in rows[0]["commits"])
    assert result["advisory_lookup"]["complete"]
    assert not policy.existing_issue_lookup_completed(result)


@pytest.mark.skipif(os.environ.get("FBV3_TEST_PUBLIC_FORGE") != "1", reason="explicit public-network acceptance")
def test_real_gitlab_fdroid_immutable_commit_keeps_file_patches(tmp_path):
    sha = "bad280d9b8ae5fabfc20ff9631bc47a25b309bf7"
    repository = "https://gitlab.com/fdroid/fdroidclient"
    result = repositories.commit(repository, repository + "/-/commit/" + sha, time.monotonic() + 45)
    (tmp_path / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    assert result["sha"] == sha and result["files"] and not result["files_truncated"]
    assert all(row["patch_available"] and row["patch_sha256"] == policy._hash(row["patch"].encode())
               for row in result["files"])
