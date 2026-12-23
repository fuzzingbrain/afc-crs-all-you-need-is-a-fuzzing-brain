import json

import pytest

from fbv3.discovery import policy
from fbv3.agent import prompts
from fbv3.common.config import ConfigError


URL = "https://github.com/owner/lib/pull/9"
ENDPOINT = "repos/owner/lib/pulls/9"


def metadata(count=1, head="b" * 40):
    return {"html_url": URL, "base": {"sha": "a" * 40, "repo": {"full_name": "owner/lib"}},
            "head": {"sha": head}, "changed_files": count, "merged": True}


def changed_file(number, patch="@@ -1 +1 @@\n-old\n+new"):
    return {"filename": f"src/file{number}.c", "sha": "c" * 40, "status": "modified", "patch": patch}


def test_pull_changes_are_bounded_and_bound_to_exact_commits(monkeypatch):
    calls = []
    def fetch(endpoint):
        calls.append(endpoint)
        if endpoint == ENDPOINT:
            return metadata(301)
        page = int(endpoint.rsplit("=", 1)[-1])
        return [changed_file(i) for i in range((page - 1) * 100, page * 100)]
    monkeypatch.setattr(policy, "_github_json", fetch)
    result = policy._pull_request_context(URL, "owner/lib")
    assert calls == [ENDPOINT, *[ENDPOINT + f"/files?per_page=100&page={page}" for page in (1, 2, 3)], ENDPOINT]
    assert result["files_retained"] == 300 and result["files_truncated"]
    assert result["base_sha"] == "a" * 40 and result["head_sha"] == "b" * 40
    assert all(item["patch_sha256"] == policy._hash(item["patch"].encode()) for item in result["files"])
    digest = result.pop("content_sha256")
    assert digest == policy._hash(json.dumps(result, sort_keys=True, ensure_ascii=False).encode())


def test_pull_changes_reject_a_branch_moving_during_collection(monkeypatch):
    reads = 0
    def fetch(endpoint):
        nonlocal reads
        if endpoint != ENDPOINT:
            return [changed_file(0)]
        reads += 1
        return metadata(head=("b" if reads == 1 else "d") * 40)
    monkeypatch.setattr(policy, "_github_json", fetch)
    with pytest.raises(ConfigError, match="changed while"):
        policy._pull_request_context(URL, "owner/lib")


@pytest.mark.parametrize("bad", [None, {"base": []}, {**metadata(), "head": {"sha": "main"}},
    {**metadata(), "base": {"sha": "a" * 40, "repo": {"full_name": "other/lib"}}}])
def test_pull_changes_reject_malformed_or_foreign_metadata(monkeypatch, bad):
    monkeypatch.setattr(policy, "_github_json", lambda endpoint: bad)
    with pytest.raises(ConfigError):
        policy._pull_request_context(URL, "owner/lib")


def test_pull_lookup_failure_preserves_issue_and_does_not_poison_cache(tmp_path, monkeypatch):
    proxy = tmp_path / "policy/security_proxy.yaml"
    calls = []
    def fetch(endpoint):
        calls.append(endpoint)
        if endpoint.startswith("search/issues?"):
            return {"items": [{"html_url": URL, "title": "Parser repair"}]}
        if endpoint == ENDPOINT:
            raise OSError("PR files unavailable")
        return {"html_url": URL, "body": "Saved upstream explanation"}
    monkeypatch.setattr(policy, "_github_json", fetch)
    crash = {"top_frames": [["parse", "src/lib.c", 1]]}
    result = policy.find_existing_issues(proxy, "owner/lib", crash)
    candidate = result["candidates"][0]
    assert not result["error"] and candidate["body"] == "Saved upstream explanation"
    assert candidate["pull_request"]["error"] == "PR files unavailable"
    assert not list((proxy.parent / "search-cache").glob("*.json"))
    assert not policy.find_existing_issues(proxy, "owner/lib", crash).get("cache_hit")


def test_cached_pull_changes_detect_tampering_and_missing_patch(tmp_path, monkeypatch):
    proxy = tmp_path / "policy/security_proxy.yaml"
    calls = []
    def fetch(endpoint):
        calls.append(endpoint)
        if endpoint.startswith("search/issues?"):
            return {"items": [{"html_url": URL}]}
        if endpoint == ENDPOINT:
            return metadata()
        if endpoint.startswith(ENDPOINT + "/files?"):
            return [{key: value for key, value in changed_file(0).items() if key != "patch"}]
        return {"html_url": URL, "body": "Saved upstream explanation"}
    monkeypatch.setattr(policy, "_github_json", fetch)
    crash = {"top_frames": [["parse", "src/lib.c", 1]]}
    result = policy.find_existing_issues(proxy, "owner/lib", crash)
    assert not result["candidates"][0]["pull_request"]["files"][0]["patch_available"]
    before = len(calls)
    assert policy.find_existing_issues(proxy, "owner/lib", crash)["cache_hit"] and len(calls) == before
    cache = next((proxy.parent / "search-cache").glob("*.json"))
    altered = json.loads(cache.read_text())
    altered["result"]["candidates"][0]["pull_request"]["files"][0]["patch"] = "fabricated patch"
    cache.write_text(json.dumps(altered))
    assert not policy.find_existing_issues(proxy, "owner/lib", crash).get("cache_hit")
    assert len(calls) > before


def test_triager_prioritizes_stack_files_and_preserves_full_saved_patches():
    files = [changed_file(i, "unrelated" * 3000) for i in range(20)]
    files.append({**changed_file(99, "parse_record" * 2000), "filename": "src/parser.c"})
    lookup = {"candidates": [{"url": URL, "pull_request": {"files": files, "head_sha": "b" * 40}}]}
    evidence = {"crash": {"top_frames": [["parse_record", "/src/parser.c", 42]]}, "upstream_lookup": lookup,
                "upstream_evidence_path": "/ws/state/upstream.json"}
    selected = prompts._triager_upstream_context(lookup, evidence["crash"])["candidates"][0]["pull_request"]
    assert selected["files"][0]["filename"] == "src/parser.c"
    assert len(selected["files"]) == 12 and selected["context_truncated"]
    assert sum(len(item["patch"]) for item in selected["files"]) <= 48000
    assert len(files[-1]["patch"]) == 24000
    system, task = prompts.triager(project="p", binary="fuzz", evidence=evidence)
    assert "upstream_evidence_path" in system and "/ws/state/upstream.json" in task


def test_multiple_pull_requests_share_a_bounded_prompt_budget():
    candidates = [{"url": URL + str(i), "pull_request": {"files": [changed_file(i, "x" * 100000)]}}
                  for i in range(5)]
    context = prompts._triager_upstream_context({"candidates": candidates}, {})
    sizes = [len(item["pull_request"]["files"][0]["patch"]) for item in context["candidates"]]
    assert all(size > 0 for size in sizes) and sum(sizes) <= 48000


def test_large_issue_bodies_and_comments_are_bounded_without_editing_evidence():
    candidates = [{"url": URL + str(i), "body": "x" * 100000,
                   "comments": [{"body": "y" * 6000, "full_body": "z" * 100000} for _ in range(6)]}
                  for i in range(20)]
    context = prompts._triager_upstream_context({"candidates": candidates}, {})["candidates"]
    assert sum(len(item["body"]) for item in context) <= 32000
    assert sum(len(comment["body"]) for item in context for comment in item["comments"]) <= 24000
    assert all(item["context_body_truncated"] for item in context)
    assert all(comment["body_truncated"] and "full_body" not in comment for item in context for comment in item["comments"])
    assert len(candidates[0]["body"]) == len(candidates[0]["comments"][0]["full_body"]) == 100000


def test_different_crash_searches_share_fresh_pr_snapshots(tmp_path, monkeypatch):
    proxy = tmp_path / "policy/security_proxy.yaml"
    clock, calls = [1000], []
    monkeypatch.setattr(policy.time, "time", lambda: clock[0])
    def fetch(endpoint):
        calls.append(endpoint)
        if endpoint.startswith("search/issues?"):
            return {"items": [{"html_url": URL}]}
        if endpoint == ENDPOINT:
            return metadata()
        if endpoint.startswith(ENDPOINT + "/files?"):
            return [changed_file(0)]
        return {"html_url": URL, "body": "Saved upstream explanation"}
    monkeypatch.setattr(policy, "_github_json", fetch)
    def lookup(function, **kwargs):
        return policy.find_existing_issues(proxy, "owner/lib", {"top_frames": [[function, "src/lib.c", 1]]}, **kwargs)
    first = lookup("parse")
    assert calls.count(ENDPOINT) == 2
    second = lookup("release")
    assert not second.get("cache_hit") and calls.count(ENDPOINT) == 2
    assert first["candidates"][0]["pull_request"] == second["candidates"][0]["pull_request"]
    lookup("release", refresh=True)
    assert calls.count(ENDPOINT) == 4
    clock[0] += 301
    lookup("parse")
    assert calls.count(ENDPOINT) == 6
    lookup("parse", cache_seconds=0)
    assert calls.count(ENDPOINT) == 8


def test_bad_pr_snapshot_is_refetched_without_losing_old_success(tmp_path, monkeypatch):
    proxy = tmp_path / "policy/security_proxy.yaml"
    calls = []
    def fetch(endpoint):
        calls.append(endpoint)
        return metadata() if endpoint == ENDPOINT else [changed_file(0)]
    monkeypatch.setattr(policy, "_github_json", fetch)
    def lookup(**kwargs):
        return policy._cached_pull_context(proxy, URL, "owner/lib", cache_seconds=300, deadline=None, **kwargs)
    original = lookup(refresh=False)
    cache = next((proxy.parent / "pull-request-cache").glob("*.json"))
    altered = json.loads(cache.read_text())
    altered["result"]["files"][0]["patch"] = "fabricated patch"
    cache.write_text(json.dumps(altered))
    repaired = lookup(refresh=False)
    assert repaired["files"] == original["files"] and len(calls) == 6
    previous = cache.read_bytes()
    monkeypatch.setattr(policy, "_github_json", lambda endpoint: (_ for _ in ()).throw(OSError("offline")))
    with pytest.raises(OSError, match="offline"):
        lookup(refresh=True)
    assert cache.read_bytes() == previous
    assert lookup(refresh=False) == repaired
