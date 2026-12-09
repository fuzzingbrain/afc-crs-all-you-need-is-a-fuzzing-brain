import os

import pytest

from fbv3 import files


def test_failed_publication_preserves_previous_complete_file(tmp_path, monkeypatch):
    target = tmp_path / "report.json"
    target.write_text('{"complete":true}\n')
    def fail(source, destination):
        assert target.read_text() == '{"complete":true}\n'
        raise OSError("interrupted replacement")
    monkeypatch.setattr(files.os, "replace", fail)
    with pytest.raises(OSError, match="interrupted"):
        files.atomic_text(target, '{"new":true}\n')
    assert target.read_text() == '{"complete":true}\n'
    assert list(tmp_path.iterdir()) == [target]


def test_storage_failure_is_reported_when_the_platform_has_no_quota_errno(tmp_path, monkeypatch):
    import errno

    def full(*args, **kwargs):
        raise OSError(errno.ENOSPC, "No space left on device")
    monkeypatch.delattr(files.errno, "EDQUOT", raising=False)
    monkeypatch.setattr(files.tempfile, "mkstemp", full)
    reasons = []
    guard = files.RunStorageGuard(tmp_path, reasons.append)
    try:
        guard.start()
        assert reasons == [guard.reason]
        assert "workspace disk space exhausted" in guard.reason
        assert str(tmp_path.resolve()) in guard.reason
    finally:
        guard.close()


def test_atomic_metadata_replaces_a_link_without_touching_its_target(tmp_path):
    if os.name == "nt":
        pytest.skip("Windows symlink privileges vary")
    outside = tmp_path / "outside"
    outside.write_text("original")
    target = tmp_path / "report.json"
    target.symlink_to(outside)
    files.atomic_text(target, "new 中文\n")
    assert outside.read_text() == "original"
    assert not target.is_symlink() and target.read_text() == "new 中文\n"


def test_immutable_publication_is_exclusive_and_never_exposes_partial_text(tmp_path, monkeypatch):
    target = tmp_path / "feedback.json"
    original_link = files.os.link
    def publish(source, destination):
        assert not target.exists()
        assert open(source, encoding="utf-8").read() == "complete 中文\n"
        original_link(source, destination)
    monkeypatch.setattr(files.os, "link", publish)
    files.atomic_create_text(target, "complete 中文\n")
    monkeypatch.setattr(files.os, "link", original_link)
    with pytest.raises(FileExistsError):
        files.atomic_create_text(target, "replacement")
    assert target.read_text(encoding="utf-8") == "complete 中文\n"
    assert list(tmp_path.iterdir()) == [target]
