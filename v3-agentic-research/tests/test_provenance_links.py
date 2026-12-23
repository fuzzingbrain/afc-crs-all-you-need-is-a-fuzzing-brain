import pytest

from fbv3.common.provenance import source_web_links
from fbv3.triage.triage import write_finding


@pytest.mark.parametrize("remote,base,route", [
    ("https://github.com/Owner/Library.git", "https://github.com/owner/library", "/commit/"),
    ("ssh://git@ssh.github.com:443/Owner/Library.git", "https://github.com/owner/library", "/commit/"),
    ("git@gitlab.com:group/subgroup/library.git", "https://gitlab.com/group/subgroup/library", "/-/commit/"),
])
def test_source_links_use_recorded_host_and_exact_commit(remote, base, route):
    assert source_web_links({"source_repository_url": remote, "source_commit": "a" * 40}) == {
        "repository": base, "commit": base + route + "a" * 40}


@pytest.mark.parametrize("remote", ["https://github.com.evil.invalid/o/r", "https://github.com@evil.invalid/o/r",
    "https://gitlab.com:8443/group/repo", "https://gitlab.com/group/../repo", "file:///tmp/repo", 42])
def test_source_links_never_invent_a_forge_from_an_unrecognized_remote(remote):
    assert source_web_links({"source_repository_url": remote, "source_repository": "owner/library", "source_commit": "a" * 40}) == {}


def test_short_or_missing_source_revision_has_no_commit_permalink():
    assert source_web_links({"source_repository_url": "https://github.com/owner/library.git", "source_commit": "main"}) == {
        "repository": "https://github.com/owner/library"}


def test_finding_report_identifies_a_modified_source_snapshot(tmp_path):
    write_finding(tmp_path, {"id": "f-one", "project": "p", "status": "needs_review"}, {},
                  {"source_repository_url": "https://github.com/owner/library.git",
                   "source_commit": "a" * 40, "source_dirty": True})
    text = (tmp_path / "report.md").read_text()
    assert "https://github.com/owner/library/commit/" + "a" * 40 in text
    assert "preserved source includes local changes" in text
    draft = (tmp_path / "issue.md").read_text()
    assert "https://github.com/owner/library/commit/" + "a" * 40 in draft
    assert "preserved source includes local changes" in draft
    assert "## Steps to reproduce" in draft and "No runnable reproducer" in draft
    assert "## Upstream verification" not in draft
