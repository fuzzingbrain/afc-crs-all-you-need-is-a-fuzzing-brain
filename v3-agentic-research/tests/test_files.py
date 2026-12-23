import os
import errno
import stat

import pytest

from fbv3.common import files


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


def test_binary_publication_stages_outside_the_live_corpus(tmp_path, monkeypatch):
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    target = corpus / "input"
    payload = b"\x00\xffcomplete\r\n"
    original = files.os.link
    def publish(source, destination):
        assert list(corpus.iterdir()) == []
        assert os.path.dirname(source) == str(tmp_path)
        assert open(source, "rb").read() == payload
        original(source, destination)
    monkeypatch.setattr(files.os, "link", publish)
    files.atomic_create_bytes(target, payload, staging_dir=tmp_path)
    monkeypatch.setattr(files.os, "link", original)
    with pytest.raises(FileExistsError):
        files.atomic_create_bytes(target, b"different", staging_dir=tmp_path)
    assert target.read_bytes() == payload
    assert list(tmp_path.iterdir()) == [corpus]


def test_failed_binary_replacement_preserves_the_previous_input(tmp_path, monkeypatch):
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    target = corpus / "input"
    target.write_bytes(b"original\x00")
    def fail(source, destination):
        assert target.read_bytes() == b"original\x00"
        raise OSError("interrupted binary publication")
    monkeypatch.setattr(files.os, "replace", fail)
    with pytest.raises(OSError, match="interrupted"):
        files.atomic_bytes(target, b"replacement\xff", staging_dir=tmp_path)
    assert target.read_bytes() == b"original\x00"
    assert list(tmp_path.iterdir()) == [corpus]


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


@pytest.mark.skipif(os.name != "posix", reason="directory fsync is a POSIX operation")
@pytest.mark.parametrize("create", [False, True])
def test_atomic_publication_syncs_the_published_name_before_returning(tmp_path, monkeypatch, create):
    target = tmp_path / "checkpoint.json"
    if not create:
        target.write_text("previous")
    sync = files.os.fsync
    observed = []
    def fsync(descriptor):
        directory = stat.S_ISDIR(os.fstat(descriptor).st_mode)
        observed.append("directory" if directory else "file")
        if directory:
            assert target.read_text() == "complete"
        sync(descriptor)
    monkeypatch.setattr(files.os, "fsync", fsync)
    (files.atomic_create_text if create else files.atomic_text)(target, "complete")
    assert observed == ["file", "directory"]


@pytest.mark.skipif(os.name != "posix", reason="directory fsync is a POSIX operation")
@pytest.mark.parametrize("failure", [errno.EINVAL, errno.ENOTSUP, errno.EIO])
def test_directory_sync_distinguishes_unsupported_filesystems_from_io_failure(tmp_path, monkeypatch, failure):
    target = tmp_path / "checkpoint.json"
    sync = files.os.fsync
    def fsync(descriptor):
        if stat.S_ISDIR(os.fstat(descriptor).st_mode):
            raise OSError(failure, "controlled directory sync result")
        sync(descriptor)
    monkeypatch.setattr(files.os, "fsync", fsync)
    if failure == errno.EIO:
        with pytest.raises(OSError) as error:
            files.atomic_text(target, "complete")
        assert error.value.errno == errno.EIO
    else:
        files.atomic_text(target, "complete")
    assert target.read_text() == "complete"
    assert list(tmp_path.iterdir()) == [target]


@pytest.mark.skipif(os.name != "posix", reason="directory fsync is a POSIX operation")
def test_publication_still_works_in_a_writable_but_unreadable_directory(tmp_path, monkeypatch):
    target = tmp_path / "checkpoint.json"
    original = files.os.open
    def open_directory(path, flags, *args, **kwargs):
        if os.fspath(path) == os.fspath(tmp_path):
            raise PermissionError(errno.EACCES, "directory has write/search access only")
        return original(path, flags, *args, **kwargs)
    monkeypatch.setattr(files.os, "open", open_directory)
    files.atomic_text(target, "complete")
    assert target.read_text() == "complete"
