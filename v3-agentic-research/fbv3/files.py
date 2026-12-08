"""Publish complete UTF-8 metadata files even if the process is interrupted."""

from __future__ import annotations

import os
import stat
import tempfile
from pathlib import Path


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
