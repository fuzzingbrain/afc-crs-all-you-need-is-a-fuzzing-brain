from pathlib import Path
import subprocess

import pytest

from fbv3.common.config import ConfigError
from fbv3.common.source import git_metadata, snapshot_source


@pytest.mark.parametrize("url,revision", [("file:///tmp/project", ""),
    ("https://name:secret@example.com/repo", ""), ("https://example.com/repo?token=secret", ""),
    ("https://example.com/repo", "--upload-pack=bad"), ("https://example.com/repo", "main:other"),
    ("https://example.com/repo", "HEAD~1")])
def test_repository_selection_rejects_credentials_and_ambiguous_refspecs(url, revision):
    from fbv3.common.source import validate_repository
    with pytest.raises(ConfigError):
        validate_repository(url, revision)


def test_failed_fetch_does_not_publish_partial_source(tmp_path, monkeypatch):
    from fbv3.common import source
    calls = []
    def git(*args, **kwargs):
        calls.append(args)
        return subprocess.CompletedProcess(args, 1 if "fetch" in args else 0, "", "remote unavailable")
    monkeypatch.setattr(source, "_repository_git", git)
    with pytest.raises(ConfigError, match="selected Git revision"):
        source.checkout_repository("https://example.com/repo.git", "v1.2", tmp_path / "src")
    assert not (tmp_path / "src").exists() and not list(tmp_path.glob(".fbv3-checkout-*"))
    assert any(args[-3:] == ("--", "origin", "v1.2") for args in calls)


def test_repository_preflight_checks_named_refs_but_allows_pinned_commits(monkeypatch):
    from fbv3.common import source
    calls = []
    def git(*args, **kwargs):
        calls.append(args)
        return subprocess.CompletedProcess(args, 2 if "missing" in args else 0, "", "")
    monkeypatch.setattr(source, "_repository_git", git)
    url = "https://example.com/repo.git"
    with pytest.raises(ConfigError, match="branch or tag is not advertised: missing"):
        source.check_repository(url, "missing")
    assert calls[-1][-3:] == ("missing", "refs/heads/missing", "refs/tags/missing")
    assert source.check_repository(url, "a" * 40).endswith(" at " + "a" * 40)
    assert calls[-1][-2:] == (url, "HEAD")
    assert source.check_repository(url, "v1.2").endswith(" at v1.2")


def test_snapshot_is_independent_of_later_checkout_edits(tmp_path):
    source = tmp_path / "checkout"
    source.mkdir()
    original = source / "library.c"
    original.write_text("original source\n")
    saved = snapshot_source(source, tmp_path / "snapshot")
    original.write_text("later edit\n")
    assert (saved / "library.c").read_text() == "original source\n"
    (saved / "library.c").write_text("saved edit\n")
    assert original.read_text() == "later edit\n"


def test_cancelled_snapshot_never_publishes_a_partial_tree(tmp_path, monkeypatch):
    import threading
    from fbv3.common import source as source_module
    from fbv3.common.time_limit import TimeLimitReached
    source = tmp_path / "checkout"
    source.mkdir()
    (source / "one.c").write_text("one")
    (source / "two.c").write_text("two")
    destination = tmp_path / "saved"
    destination.mkdir()
    stopped = threading.Event()
    real_copy = source_module._copy_file
    def copy_and_stop(*args, **kwargs):
        value = real_copy(*args, **kwargs)
        stopped.set()
        return value
    monkeypatch.setattr(source_module, "_copy_file", copy_and_stop)
    with pytest.raises(TimeLimitReached):
        snapshot_source(source, destination, stopped=stopped)
    assert destination.is_dir() and not list(destination.iterdir())
    assert not list(tmp_path.glob(".fbv3-source-*"))
    assert (source / "one.c").read_text() == "one"


def test_scanning_current_directory_excludes_current_and_previous_runs(tmp_path):
    source = tmp_path / "checkout"
    current = source / "runs/current"
    previous = source / "runs/previous"
    for path in (current, previous):
        path.mkdir(parents=True)
        (path / ".fbv3-run").touch()
        (path / "fbv3.sqlite").write_bytes(b"not source")
    (source / "library.c").write_text("source\n")
    saved = snapshot_source(source, current / "shared/src", exclude=(current,))
    assert (saved / "library.c").is_file()
    assert not list(saved.rglob("fbv3.sqlite"))


def test_internal_absolute_links_become_portable_relative_links(tmp_path):
    source = tmp_path / "checkout"
    source.mkdir()
    (source / "real.c").write_text("source\n")
    (source / "alias.c").symlink_to(source / "real.c")
    saved = snapshot_source(source, tmp_path / "snapshot")
    assert (saved / "alias.c").readlink() == Path("real.c")
    assert (saved / "alias.c").read_text() == "source\n"


def test_external_links_are_rejected_before_copying(tmp_path):
    source = tmp_path / "checkout"
    source.mkdir()
    (tmp_path / "outside").write_text("outside scope")
    (source / "escape").symlink_to(tmp_path / "outside")
    with pytest.raises(ConfigError, match="leaves the selected tree"):
        snapshot_source(source, tmp_path / "snapshot")
    assert not (tmp_path / "snapshot").exists()


def git(root, *args):
    result = subprocess.run(["git", "-c", "core.hooksPath=" + str(root / "no-hooks"),
        "-c", "user.name=OwenSanzas", "-c", "user.email=zesheng@tamu.edu", "-C", str(root), *args],
        capture_output=True, text=True, timeout=30, check=True)
    return result.stdout.strip()


def repository(root, ref_format="files"):
    root.mkdir()
    git(root, "-c", "init.defaultRefFormat=" + ref_format, "init", "-b", "main")
    if ref_format == "reftable" and git(root, "rev-parse", "--show-ref-format") != "reftable":
        pytest.skip("this Git version does not support reftable")
    (root / "library.c").write_text("original source\n")
    git(root, "add", "library.c")
    git(root, "commit", "-m", "Test source snapshot")
    git(root, "tag", "v1")
    git(root, "config", "remote.origin.url", "https://user:token@example.invalid/owner/lib.git?secret=token")
    git(root, "config", "filter.example.clean", "untrusted-command")
    return root


def test_copied_git_modes_follow_filesystem_capabilities_without_hiding_content(tmp_path, monkeypatch):
    from fbv3.common import source
    tree = tmp_path / "image"
    tree.mkdir()
    repo = repository(tree / "project")
    git(repo, "config", "core.filemode", "true")
    (repo / "library.c").chmod(0o755)
    assert git(repo, "status", "--porcelain")
    monkeypatch.setattr(source, "_preserves_executable_bits", lambda path: True)
    assert source.adapt_copied_git_file_modes(tree) == []
    assert git(repo, "config", "core.filemode") == "true"
    assert git(repo, "status", "--porcelain")
    monkeypatch.setattr(source, "_preserves_executable_bits", lambda path: False)
    assert source.adapt_copied_git_file_modes(tree) == ["project"]
    assert not git(repo, "status", "--porcelain")
    (repo / "library.c").write_text("changed source\n")
    assert "library.c" in git(repo, "status", "--porcelain")
    assert git(repo, "show", "HEAD:library.c") == "original source"


def test_image_mode_adaptation_never_changes_external_worktree_metadata(tmp_path, monkeypatch):
    from fbv3.common import source
    external = repository(tmp_path / "external")
    tree = tmp_path / "image"
    tree.mkdir()
    git(external, "worktree", "add", "--detach", str(tree / "project"), "HEAD")
    before = (external / ".git/config").read_bytes()
    monkeypatch.setattr(source, "_preserves_executable_bits", lambda path: False)
    with pytest.raises(ConfigError, match="leaves its owned tree"):
        source.adapt_copied_git_file_modes(tree)
    assert (external / ".git/config").read_bytes() == before


def test_linked_worktree_keeps_commit_tags_and_local_edits_without_host_configuration(tmp_path):
    repo = repository(tmp_path / "repo")
    worktree = tmp_path / "worktree"
    git(repo, "worktree", "add", "--detach", str(worktree), "HEAD")
    (worktree / "library.c").write_text("uncommitted source\n")
    saved = snapshot_source(worktree, tmp_path / "saved")
    assert (saved / ".git").is_dir()
    assert git(saved, "rev-parse", "HEAD") == git(repo, "rev-parse", "HEAD")
    assert git(saved, "describe", "--tags", "--always") == "v1"
    assert "library.c" in git(saved, "status", "--porcelain")
    assert git(saved, "config", "remote.origin.url") == "https://example.invalid/owner/lib.git"
    config = (saved / ".git/config").read_text()
    assert "token" not in config and "untrusted-command" not in config
    assert not (saved / ".git/commondir").exists()
    assert not (saved / ".git/worktrees").exists()


@pytest.mark.parametrize("ref_format", ["files", "reftable"])
def test_worktree_refs_are_flattened_without_losing_shared_or_private_refs(tmp_path, ref_format):
    repo = repository(tmp_path / "repo", ref_format)
    first = git(repo, "rev-parse", "HEAD")
    git(repo, "tag", "-a", "annotated", "-m", "Source version")
    git(repo, "update-ref", "refs/remotes/origin/main", first)
    git(repo, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main")
    git(repo, "update-ref", "refs/worktree/private", first)
    worktree = tmp_path / "worktree"
    git(repo, "worktree", "add", "--detach", str(worktree), "HEAD")
    (worktree / "library.c").write_text("selected commit\n")
    git(worktree, "commit", "-am", "Selected worktree commit")
    selected = git(worktree, "rev-parse", "HEAD")
    git(worktree, "update-ref", "refs/worktree/private", selected)
    git(repo, "pack-refs", "--all")
    expected = git(worktree, "for-each-ref", "--format=%(objectname) %(refname) %(symref)")
    saved = snapshot_source(worktree, tmp_path / "saved")
    assert git(saved, "rev-parse", "HEAD") == selected
    assert git(saved, "rev-parse", "refs/worktree/private") == selected
    assert git(saved, "rev-parse", "annotated^{commit}") == first
    assert git(saved, "for-each-ref", "--format=%(objectname) %(refname) %(symref)") == expected
    assert git(saved, "symbolic-ref", "refs/remotes/origin/HEAD") == "refs/remotes/origin/main"
    assert not (saved / ".git/reftable").exists()
    assert "refstorage" not in (saved / ".git/config").read_text().lower()


def test_unborn_repository_keeps_its_selected_branch(tmp_path):
    root = tmp_path / "empty"
    root.mkdir()
    git(root, "init", "-b", "new-source")
    saved = snapshot_source(root, tmp_path / "saved")
    assert git(saved, "symbolic-ref", "HEAD") == "refs/heads/new-source"
    assert git_metadata(saved)["source_commit"] == ""


def test_shared_clone_object_store_becomes_self_contained(tmp_path):
    repo = repository(tmp_path / "repo")
    clone = tmp_path / "clone"
    git(repo, "clone", "--shared", str(repo), str(clone))
    assert (clone / ".git/objects/info/alternates").is_file()
    saved = snapshot_source(clone, tmp_path / "saved")
    assert not (saved / ".git/objects/info/alternates").exists()
    # Moving the original storage proves the saved checkout no longer relies on it.
    repo.rename(tmp_path / "moved-repo")
    assert git(saved, "show", "HEAD:library.c") == "original source"


def test_reading_version_metadata_does_not_execute_repository_filters(tmp_path):
    repo = repository(tmp_path / "repo")
    marker = tmp_path / "filter-was-executed"
    git(repo, "config", "filter.example.clean", f"touch '{marker}'; cat")
    (repo / ".gitattributes").write_text("*.c filter=example\n")
    (repo / "library.c").write_text("modified source\n")
    data = git_metadata(repo)
    assert data["source_commit"] == git(repo, "rev-parse", "HEAD")
    assert data["source_dirty"] is True
    assert not marker.exists()


def test_unversioned_source_never_inherits_enclosing_repository_identity(tmp_path, monkeypatch):
    from fbv3.discovery.policy import repository_name
    outer = repository(tmp_path / "outer")
    git(outer, "remote", "set-url", "origin", "https://github.com/example/enclosing.git")
    source = outer / "downloaded-source"
    source.mkdir()
    (source / "target.c").write_text("int target(void) { return 0; }\n")
    monkeypatch.setenv("GIT_DIR", str(outer / ".git"))
    assert git_metadata(source) == {"source_commit": "", "source_dirty": None, "source_repository": "", "source_repository_url": ""}
    assert repository_name(source) == ""
    saved = snapshot_source(source, outer / "saved-source")
    assert git_metadata(saved)["source_repository"] == ""
    assert repository_name(saved) == ""


def test_linked_worktree_identity_belongs_to_selected_repository(tmp_path):
    from fbv3.discovery.policy import repository_name
    repo = repository(tmp_path / "repo")
    git(repo, "remote", "set-url", "origin", "https://github.com/example/selected.git")
    worktree = tmp_path / "worktree"
    git(repo, "worktree", "add", "--detach", str(worktree), "HEAD")
    assert git_metadata(worktree) == {"source_commit": git(repo, "rev-parse", "HEAD"),
        "source_dirty": False, "source_repository": "example/selected",
        "source_repository_url": "https://github.com/example/selected.git"}
    assert repository_name(worktree) == "example/selected"


def test_source_fingerprint_detects_content_and_ignores_git_administration(tmp_path):
    from fbv3.common.provenance import source_fingerprint
    root = tmp_path / "source"
    root.mkdir()
    (root / "file.c").write_text("first")
    before = source_fingerprint(root)
    (root / ".git").mkdir()
    (root / ".git/config").write_text("administrative metadata")
    assert source_fingerprint(root) == before
    (root / "file.c").write_text("second")
    assert source_fingerprint(root) != before


def test_portable_source_identity_retains_bytes_and_paths_but_not_execute_bits(tmp_path):
    from fbv3.common.provenance import source_fingerprint, source_fingerprints
    root = tmp_path / "source"
    root.mkdir()
    source = root / "file.c"
    source.write_text("first")
    source.chmod(0o644)
    initial = source_fingerprints(root)
    assert initial["source_content_sha256"] == source_fingerprint(root)
    assert initial["source_portable_content_format"] == "fbv3-source-bytes-v1"
    source.chmod(0o755)
    executable = source_fingerprints(root)
    if initial["source_content_sha256"] == executable["source_content_sha256"]:
        pytest.skip("filesystem does not preserve executable bits")
    assert executable["source_content_sha256"] == source_fingerprint(root)
    assert initial["source_portable_content_sha256"] == executable["source_portable_content_sha256"]
    source.write_text("second")
    changed = source_fingerprints(root)
    assert changed["source_portable_content_sha256"] != executable["source_portable_content_sha256"]
    source.rename(root / "renamed.c")
    assert source_fingerprints(root)["source_portable_content_sha256"] != changed["source_portable_content_sha256"]


def test_portable_source_identity_records_symlink_targets_and_ignores_git(tmp_path):
    from fbv3.common.provenance import source_fingerprints
    root = tmp_path / "source"
    root.mkdir()
    (root / "link").symlink_to("first.c")
    initial = source_fingerprints(root)
    (root / ".git").mkdir()
    (root / ".git/config").write_text("administrative metadata")
    assert source_fingerprints(root) == initial
    (root / "link").unlink()
    (root / "link").symlink_to("second.c")
    changed = source_fingerprints(root)
    assert changed["source_content_sha256"] != initial["source_content_sha256"]
    assert changed["source_portable_content_sha256"] != initial["source_portable_content_sha256"]


@pytest.mark.parametrize("remote,public,identity", [
    ("https://name:secret@gitlab.example/team/library.git?token=secret#fragment",
     "https://gitlab.example/team/library.git", "gitlab.example/team/library"),
    ("git@gitlab.example:team/library.git", "ssh://gitlab.example/team/library.git", "gitlab.example/team/library"),
    ("/home/user/private-checkout", "", ""), ("file:///home/user/private-checkout", "", "")])
def test_generic_remote_identity_removes_credentials_and_local_paths(remote, public, identity):
    from fbv3.common.source import public_repository_url, repository_identity
    assert public_repository_url(remote) == public
    assert repository_identity(remote) == identity


def test_non_github_source_identity_reaches_reports_and_sarif(tmp_path):
    import json
    from fbv3.report import report
    from fbv3.common.provenance import record_source
    from fbv3.common.store import Store
    repo = repository(tmp_path / "repo")
    git(repo, "remote", "set-url", "origin", "https://user:secret@gitlab.example/team/library.git?token=secret")
    root = tmp_path / "run"
    info = record_source(root, repo)
    expected = "https://gitlab.example/team/library.git"
    assert info["source_repository"] == "" and info["source_repository_url"] == expected
    store = Store(root)
    try:
        store.start_run("test", {})
        store.end_run("completed")
        summary = report.summarize(store)
        report.write_markdown(store, summary, root)
        report.write_result(summary, root)
    finally:
        store.close()
    assert expected in (root / "report.md").read_text()
    assert expected in (root / "report.html").read_text()
    sarif = json.loads((root / "results.sarif").read_text())
    assert sarif["runs"][0]["versionControlProvenance"][0]["repositoryUri"] == expected
    assert "secret" not in (root / "results/source.json").read_text()


def test_clean_run_export_retains_initial_source_identity(tmp_path):
    import json
    import tarfile
    from fbv3.report import report
    from fbv3.report.bundles import export_bundle, verify_bundle
    from fbv3.common.provenance import record_source
    from fbv3.common.store import Store

    repo = repository(tmp_path / "repo")
    git(repo, "remote", "set-url", "origin", "https://github.com/example/project.git")
    root = tmp_path / "run"
    info = record_source(root, repo, requested_revision="main")
    assert info["source_repository"] == "example/project"
    assert info["source_commit"] == git(repo, "rev-parse", "HEAD")
    assert info["source_dirty"] is False
    (repo / "library.c").write_text("later edits\n")
    assert record_source(root, repo) == info
    store = Store(root)
    try:
        store.start_run("clean", {})
        store.end_run("completed")
        summary = report.summarize(store)
        assert summary["source"] == info
        report.write_markdown(store, summary, root)
        report.write_result(summary, root)
        assert info["source_commit"] in (root / "report.html").read_text()
        sarif = json.loads((root / "results.sarif").read_text())
        assert sarif["runs"][0]["versionControlProvenance"][0]["revisionId"] == info["source_commit"]
    finally:
        store.close()
    archive = export_bundle(root, tmp_path / "clean.tar.gz")
    assert verify_bundle(archive)["ok"]
    with tarfile.open(archive) as tar:
        assert json.load(tar.extractfile("results/source.json")) == info
        assert json.load(tar.extractfile("result.json"))["source"] == info
        assert info["source_commit"].encode() in tar.extractfile("report.md").read()


def test_checked_out_submodule_keeps_independent_sanitized_metadata(tmp_path):
    from fbv3.report import report
    from fbv3.triage import triage
    from fbv3.common.config import Task
    from fbv3.common.provenance import record_source
    from fbv3.common.store import Store
    dependency = repository(tmp_path / "dependency")
    parent = repository(tmp_path / "parent")
    git(parent, "-c", "protocol.file.allow=always", "submodule", "add", str(dependency), "deps/lib")
    git(parent, "commit", "-m", "Add test dependency")
    module = parent / "deps/lib"
    git(module, "config", "remote.origin.url", "https://token@example.invalid/dependency.git")
    saved = snapshot_source(parent, tmp_path / "saved")
    assert (saved / "deps/lib/.git").is_dir()
    assert not (saved / ".git/modules").exists()
    assert git(saved / "deps/lib", "rev-parse", "HEAD") == git(dependency, "rev-parse", "HEAD")
    assert git(saved / "deps/lib", "config", "remote.origin.url") == "https://example.invalid/dependency.git"
    assert not git(saved, "status", "--porcelain")
    git(saved / "deps/lib", "remote", "set-url", "origin", "https://github.com/example/dependency.git")
    (saved / "deps/lib/library.c").write_text("local dependency modification\n")
    root = tmp_path / "run"
    info = record_source(root, saved)
    item = info["source_dependencies"][0]
    assert item == {"path": "deps/lib", "source_commit": git(dependency, "rev-parse", "HEAD"),
                    "source_dirty": True, "source_repository": "example/dependency",
                    "source_repository_url": "https://github.com/example/dependency.git"}
    store = Store(root)
    try:
        store.start_run("test", {})
        store.end_run("completed")
        report.write_markdown(store, report.summarize(store), root)
        assert item["source_commit"] in (root / "report.md").read_text()
        assert "example/dependency" in (root / "report.md").read_text()
    finally:
        store.close()
    finding = root / "finding"
    finding.mkdir()
    triage.write_finding(finding, {"project": "p", "status": "needs_review", "id": "test"}, {}, info)
    text = (finding / "report.md").read_text()
    assert "Dependency `deps/lib`" in text and item["source_commit"] in text
    task = Task.from_dict({"name": "p", "project": "p", "language": "c", "backend": "claude,codex", "source_dir": str(saved), "stages": ["harness"], "lgs": [{"entry_functions": ["f"]}]})
    from unittest.mock import patch
    with patch.object(triage, "_image_ref", return_value={}):
        assert triage.preserve_environment(task, root, saved)["source_dependencies"] == [item]


@pytest.mark.parametrize("path", ["../escape", "/absolute", "a//b", "a/./b", "a/../b", "a\\b",
    "C:/path", ".git/config", "a/.GIT", "a/b.", "a/b ", "CON", "aux.txt", "a\nname"])
def test_repository_submodule_paths_are_portable_and_contained(path):
    from fbv3.common.source import validate_submodules
    with pytest.raises(ConfigError, match="relative Git paths"):
        validate_submodules({path: "https://example.com/library.git"})


def test_selected_submodules_fetch_only_explicit_urls_and_pinned_commits(tmp_path, monkeypatch):
    from fbv3.common import source
    leaf = repository(tmp_path / "leaf")
    child = repository(tmp_path / "child")
    parent = repository(tmp_path / "parent")
    leaf_oid, child_old = git(leaf, "rev-parse", "HEAD"), git(child, "rev-parse", "HEAD")
    git(child, "update-index", "--add", "--cacheinfo", "160000," + leaf_oid + ",nested/leaf")
    (child / ".gitmodules").write_text('[submodule "leaf"]\npath = nested/leaf\nurl = ../leaf.git\n')
    git(child, "add", ".gitmodules")
    git(child, "commit", "-m", "Pin nested dependency")
    child_oid = git(child, "rev-parse", "HEAD")
    git(parent, "update-index", "--add", "--cacheinfo", "160000," + child_oid + ",deps/selected")
    git(parent, "update-index", "--add", "--cacheinfo", "160000," + child_old + ",deps/ignored")
    (parent / ".gitmodules").write_text('[submodule "ignored"]\npath = deps/ignored\nurl = https://never-fetch.invalid/repo\n')
    git(parent, "add", ".gitmodules")
    git(parent, "commit", "-m", "Pin selected dependencies")
    locations = {"https://example.com/parent.git": parent, "https://example.com/child.git": child,
                 "https://example.com/leaf.git": leaf}
    original, remotes, fetched = source._repository_git, {}, []

    def local_transport(*args, **kwargs):
        if "remote" in args and "add" in args:
            remotes[args[1]] = args[-1]
        if "fetch" in args:
            url = remotes[args[1]]
            fetched.append((url, args[-1]))
            args = ("-c", "protocol.file.allow=always", *args[:-2], str(locations[url]), args[-1])
        return original(*args, **kwargs)

    monkeypatch.setattr(source, "_repository_git", local_transport)
    selected = {"deps/selected/nested/leaf": "https://example.com/leaf.git",
                "deps/selected": "https://example.com/child.git"}
    saved = source.checkout_repository("https://example.com/parent.git", "main", tmp_path / "saved", submodules=selected)
    assert fetched == [("https://example.com/parent.git", "main"),
                       ("https://example.com/child.git", child_oid), ("https://example.com/leaf.git", leaf_oid)]
    assert git(saved / "deps/selected", "rev-parse", "HEAD") == child_oid
    assert git(saved / "deps/selected/nested/leaf", "rev-parse", "HEAD") == leaf_oid
    assert not (saved / "deps/ignored/.git").exists()
    assert not git(saved, "status", "--porcelain")
    assert source.missing_submodules(saved) == [{"path": "deps/ignored", "pinned_commit": child_old,
                                                "repository_url": "https://never-fetch.invalid/repo"}]
    partial = source.checkout_repository("https://example.com/parent.git", "main", tmp_path / "partial",
                                         submodules={"deps/selected": "https://example.com/child.git"})
    assert source.missing_submodules(partial) == [
        {"path": "deps/ignored", "pinned_commit": child_old, "repository_url": "https://never-fetch.invalid/repo"},
        {"path": "deps/selected/nested/leaf", "pinned_commit": leaf_oid, "repository_url": "https://example.com/leaf.git"}]
    fetched.clear()
    with pytest.raises(ConfigError, match="not a pinned Git submodule"):
        source.checkout_repository("https://example.com/parent.git", "main", tmp_path / "invalid",
                                   submodules={"library.c": "https://example.com/child.git"})
    assert fetched == [("https://example.com/parent.git", "main")]
    assert not (tmp_path / "invalid").exists()
    assert not list(tmp_path.glob(".fbv3-checkout-*")) and not list(tmp_path.glob(".fbv3-source-*"))
