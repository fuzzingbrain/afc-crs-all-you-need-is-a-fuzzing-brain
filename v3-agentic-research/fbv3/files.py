"""Publish complete UTF-8 metadata files even if the process is interrupted."""

from __future__ import annotations

import os
import shutil
import stat
import tempfile
from pathlib import Path


def remove_tree(path: Path, *, ignore_errors: bool = False) -> None:
    """Remove an owned temporary tree, including read-only Git objects on Windows."""
    root = Path(path).resolve()

    def retry_readonly(function, failed, excinfo):
        target = Path(failed)
        error = excinfo[1]
        if (not isinstance(error, PermissionError) or function not in (os.unlink, os.remove, os.rmdir)
                or target.is_symlink() or not target.resolve().is_relative_to(root)):
            raise error
        target.chmod(stat.S_IMODE(target.stat().st_mode) | stat.S_IWUSR)
        function(failed)

    try:
        shutil.rmtree(path, onerror=retry_readonly)
    except OSError:
        if not ignore_errors:
            raise


def atomic_text(path: Path, text: str) -> None:
    _publish(path, text, overwrite=True)


def atomic_create_text(path: Path, text: str) -> None:
    """Publish a new immutable file, raising FileExistsError on a collision."""
    _publish(path, text, overwrite=False)


def _publish(path: Path, text: str, *, overwrite: bool) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix=".fbv3-write-", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="") as stream:
            try:
                previous = path.lstat()
                if overwrite and stat.S_ISREG(previous.st_mode):
                    os.fchmod(stream.fileno(), stat.S_IMODE(previous.st_mode))
            except (FileNotFoundError, AttributeError):
                pass
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        if overwrite:
            os.replace(temporary, path)
        else:
            os.link(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)
