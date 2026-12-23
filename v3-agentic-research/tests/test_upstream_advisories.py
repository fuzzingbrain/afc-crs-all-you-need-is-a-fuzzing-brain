import json
import urllib.parse

import pytest

from fbv3.discovery import policy
from fbv3.agent import prompts
from fbv3.triage import upstream_advisories as advisory
from fbv3.core.jvm.packages import maven_packages

GHSA = "GHSA-qcf3-9vmh-xw4r"
URL = "https://github.com/advisories/" + GHSA
SHA = "759b72f33bc8f4d69f84f09fcb7f010ad45d6fff"
FIX = "https://github.com/owner/lib/commit/" + SHA


def pom(root, relative="pom.xml", body="<groupId>org.example</groupId><artifactId>lib</artifactId><version>1.2</version>"):
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text('<project xmlns="http://maven.apache.org/POM/4.0.0">' + body + "</project>")
    return path


def published(**changes):
    return {"ghsa_id": GHSA, "cve_id": "CVE-2018-1002201", "html_url": URL, "type": "reviewed",
        "summary": "Path traversal", "description": "The vulnerable extraction operation accepts parent components.",
        "references": [FIX], "source_code_location": "", "withdrawn_at": None,
        "vulnerabilities": [{"package": {"ecosystem": "maven", "name": "org.example:lib"},
            "vulnerable_version_range": "< 1.3", "first_patched_version": "1.3"}], **changes}


def lookup():
    return {"repository": "owner/lib", "queries": ['repo:owner/lib is:issue "parse"', 'repo:owner/lib is:pr "parse"'],
            "candidates": [], "error": ""}


def augment(tmp_path, monkeypatch, rows=None, *, limit=5):
    source = tmp_path / "source"
    pom(source)
    calls = []
    def fetch(endpoint, deadline=None):
        calls.append(endpoint)
        if endpoint.startswith("advisories?"):
            assert urllib.parse.parse_qs(endpoint.split("?", 1)[1])["affects"] == ["org.example:lib@1.2"]
            return [published()] if rows is None else rows
        assert endpoint == f"repos/owner/lib/commits/{SHA}?per_page=100"
        return {"sha": SHA, "html_url": FIX, "commit": {"message": "Fix extraction"},
                "files": [{"filename": "src/Zip.java", "patch": "+ checkCanonicalDestination();"}]}
    monkeypatch.setattr(policy, "_fetch_github", fetch)
    def run(**changes):
        return advisory.augment(tmp_path / "policy/security_proxy.yaml", "owner/lib", source, lookup(),
            **{"limit": limit, "cache_seconds": 300, "refresh": False, "deadline": None, **changes})
    return run, calls


def test_maven_reactor_inheritance_properties_and_profile_modules(tmp_path):
    pom(tmp_path, body="""<groupId>org.example</groupId><artifactId>parent</artifactId>
      <version>${revision}</version><packaging>pom</packaging><properties><revision>1.2.3</revision></properties>
      <modules><module>api</module></modules><profiles><profile><modules><module>impl</module></modules></profile></profiles>""")
    for name in ("api", "impl"):
        pom(tmp_path, name + "/pom.xml", """<parent><groupId>org.example</groupId><artifactId>parent</artifactId>
          <version>${revision}</version></parent><artifactId>""" + name + "</artifactId>")
    pom(tmp_path, "src/test/resources/unrelated/pom.xml")
    result = maven_packages(tmp_path)
    assert [row["coordinate"] for row in result["packages"]] == ["org.example:api@1.2.3", "org.example:impl@1.2.3"]
    assert all(len(row["manifest_sha256"]) == 64 for row in result["packages"])
    assert not result["errors"]


def test_maven_external_parents_cycles_entities_and_unresolved_values(tmp_path):
    root = tmp_path / "src"
    pom(tmp_path, body="<groupId>outside</groupId><artifactId>parent</artifactId><version>9</version>")
    pom(root, body="""<parent><groupId>declared</groupId><artifactId>parent</artifactId><version>2</version></parent>
      <artifactId>lib</artifactId><modules><module>../</module><module>loop</module><module>bad</module></modules>""")
    pom(root, "loop/pom.xml", "<artifactId>unknown</artifactId><version>${missing}</version><modules><module>..</module></modules>")
    bad = pom(root, "bad/pom.xml")
    bad.write_text('<!DOCTYPE project [<!ENTITY value "unsafe">]><project><artifactId>&value;</artifactId></project>')
    assert [row["coordinate"] for row in maven_packages(root)["packages"]] == ["declared:lib@2"]


def test_recursive_maven_properties_remain_bounded(tmp_path):
    pom(tmp_path, body="""<groupId>org.example</groupId><artifactId>lib</artifactId><version>${grow}</version>
        <properties><grow>${grow}${grow}</grow></properties>""")
    assert maven_packages(tmp_path)["packages"] == []


def test_public_advisory_binds_package_repository_and_exact_fix(tmp_path, monkeypatch):
    run, calls = augment(tmp_path, monkeypatch)
    result = run()
    item = result["candidates"][0]
    assert item["url"] == URL and item["advisory"]["cve_id"] == "CVE-2018-1002201"
    assert item["commits"][0]["sha"] == SHA
    assert item["commits"][0]["files"][0]["patch_sha256"] == policy._hash(b"+ checkCanonicalDestination();")
    assert policy.existing_issue_lookup_completed(result)
    assert not policy.evaluate_existing_issues(result, [])["matched"]
    assert policy.evaluate_existing_issues(result, [])["unresolved"] == [URL]
    assert len(calls) == 2
    assert run() == result and len(calls) == 2
    assert run(refresh=True) == result and len(calls) == 4


@pytest.mark.parametrize("row", [published(type="unreviewed"), published(withdrawn_at="2025-01-01"),
    published(references=["https://github.com/owner/library/commit/" + SHA]),
    published(references=[], source_code_location="https://github.com/other/lib"),
    published(vulnerabilities=[{"package": {"ecosystem": "maven", "name": "org.other:lib"}}])])
def test_unrelated_or_unpublished_candidates_are_not_imported(tmp_path, monkeypatch, row):
    run, calls = augment(tmp_path, monkeypatch, [row])
    result = run()
    assert not result["candidates"] and policy.existing_issue_lookup_completed(result)
    assert len(calls) == 1


def test_incomplete_advisory_queries_cannot_clear_gate(tmp_path, monkeypatch):
    run, _ = augment(tmp_path, monkeypatch, [published()] * 100)
    result = run()
    assert result["candidates"] and "100-result bound" in result["error"]
    assert not policy.existing_issue_lookup_completed(result)


def test_failed_refresh_retains_checked_expired_public_evidence(tmp_path, monkeypatch):
    run, _ = augment(tmp_path, monkeypatch)
    original = run()
    cache = next((tmp_path / "policy/advisory-query-cache").glob("*.json"))
    saved = json.loads(cache.read_text())
    saved["fetched_at"] -= 301
    cache.write_text(json.dumps(saved))
    def unavailable(*args, **kwargs):
        raise OSError("GitHub core API rate limit")
    monkeypatch.setattr(policy, "_fetch_github", unavailable)
    result = run(refresh=True)
    assert result["candidates"][0]["url"] == original["candidates"][0]["url"]
    assert result["candidates"][0]["advisory"] == original["candidates"][0]["advisory"]
    assert result["advisory_lookup"]["retained_queries"] == [{
        "selectors": ["org.example:lib@1.2"], "fetched_at": saved["fetched_at"],
        "response_sha256": saved["sha256"], "refresh_error": "GitHub core API rate limit"}]
    assert not policy.existing_issue_lookup_completed(result)
    assert policy.evaluate_existing_issues(result, [])["unresolved"] == [URL]
    assert not run(cache_seconds=0)["candidates"]
    saved["result"][0]["description"] = "changed without a matching hash"
    cache.write_text(json.dumps(saved))
    assert not run()["candidates"]


def test_commit_identity_mismatch_is_retained_as_missing_patch(tmp_path, monkeypatch):
    run, _ = augment(tmp_path, monkeypatch)
    real = policy._fetch_github
    monkeypatch.setattr(policy, "_fetch_github", lambda endpoint, deadline=None:
        {"sha": "a" * 40, "html_url": FIX, "files": []} if endpoint.startswith("repos/") else real(endpoint, deadline))
    result = run()
    assert "does not match" in result["candidates"][0]["commits"][0]["error"]
    assert policy.existing_issue_lookup_completed(result)


def test_lookup_wrapper_includes_public_advisories(tmp_path, monkeypatch):
    run, _ = augment(tmp_path, monkeypatch)
    monkeypatch.setattr(policy, "_find_existing_issues", lambda *args, **kwargs: lookup())
    result = policy.find_existing_issues(tmp_path / "other/proxy.yaml", "owner/lib", {}, source=tmp_path / "source")
    assert result["candidates"][0]["url"] == URL


def test_old_advisory_binds_exact_package_to_declared_project_page(tmp_path, monkeypatch):
    source = tmp_path / "source"
    manifest = pom(source, body="""<groupId>org.example</groupId><artifactId>lib</artifactId><version>1.2</version>
        <properties><site>https://projects.example.org/proper/lib/</site></properties><url>${site}</url>""")
    reference = "https://projects.example.org/proper/lib/security.html#old-issue"
    row = published(references=[reference])
    monkeypatch.setattr(policy, "_fetch_github", lambda *args: [row])
    result = advisory.augment(tmp_path / "policy/security_proxy.yaml", "owner/lib", source, lookup(),
                              limit=5, cache_seconds=0, refresh=True, deadline=None)
    binding = result["candidates"][0]["advisory"]["repository_binding"]
    assert binding == {"kind": "declared_maven_project", "repository": "owner/lib",
        "coordinate": "org.example:lib@1.2", "manifest": "pom.xml",
        "manifest_sha256": policy._hash(manifest.read_bytes()),
        "project_url": "https://projects.example.org/proper/lib/", "reference": reference}
    assert policy.existing_issue_lookup_completed(result)
    assert policy.evaluate_existing_issues(result, [])["unresolved"] == [URL]
    row["source_code_location"] = "https://github.com/other/lib"
    assert advisory._candidate(row, "owner/lib", maven_packages(source)["packages"]) is None


@pytest.mark.parametrize("project,reference", [
    ("https://projects.example.org/", "https://projects.example.org/security.html"),
    ("https://projects.example.org/lib", "https://projects.example.org/library/security.html"),
    ("https://projects.example.org/lib/", "https://other.example.org/lib/security.html"),
    ("https://projects.example.org/lib/", "https://projects.example.org/lib/../other/security.html"),
    ("https://projects.example.org/lib/", "https://projects.example.org/lib/%2e%2e/other/security.html"),
    ("https://projects.example.org/lib/", "https://projects.example.org:444/lib/security.html"),
    ("https://projects.example.org/lib/", "https://user@projects.example.org/lib/security.html"),
    ("https://projects.example.org/lib/?project=one", "https://projects.example.org/lib/security.html"),
])
def test_project_reference_requires_the_exact_safe_subtree(project, reference):
    assert not advisory._project_reference(reference, project)


def test_compact_prompt_keeps_advisory_and_fix_identity(tmp_path, monkeypatch):
    run, _ = augment(tmp_path, monkeypatch)
    result = run()
    result["candidates"][0]["commits"][0]["files"][0]["patch"] = "x" * 50000
    shown = prompts._triager_upstream_context(result, {"top_frames": [["p.Zip.unpack", "src/Zip.java", 1]]}, compact=True)
    assert len(json.dumps(shown)) < 5000
    candidate = shown["candidates"][0]
    assert candidate["advisory"]["ghsa_id"] == GHSA and candidate["commits"][0]["sha"] == SHA
    assert candidate["commits"][0]["files"][0]["patch_truncated"]
