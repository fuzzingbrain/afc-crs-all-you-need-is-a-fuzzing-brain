"""Keep exact debugger inputs outside the target's writable workspace."""

from __future__ import annotations

import hashlib
import os
import stat
import uuid
from pathlib import Path

from fbv3.budget import remaining_timeout
from fbv3.triage import sha256


def stage_input(workspace: Path, source: Path, *, deadline=None) -> tuple[Path, str, int]:
    root = workspace.resolve()
    directory = root / "state/reach-probes/inputs"
    if (not source.resolve().is_relative_to(root) or source.is_symlink()
            or any(path.is_symlink() for path in (root / "state", directory.parent, directory))):
        raise ValueError("debugger input leaves its protected workspace")
    directory.mkdir(parents=True, exist_ok=True)
    temporary = directory / (".input-" + uuid.uuid4().hex)
    try:
        descriptor = os.open(source, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        digest, size = hashlib.sha256(), 0
        with os.fdopen(descriptor, "rb") as stream, temporary.open("xb") as output:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise ValueError("debugger input must be a regular file")
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                remaining_timeout(1, deadline)
                output.write(block)
                digest.update(block)
                size += len(block)
        identity = digest.hexdigest()
        saved = directory / identity
        remaining_timeout(1, deadline)
        try:
            os.link(temporary, saved)
        except FileExistsError:
            if saved.is_symlink() or not saved.is_file() or sha256(saved, deadline=deadline) != identity:
                raise ValueError("retained debugger input no longer matches its content hash") from None
        return saved, identity, size
    finally:
        temporary.unlink(missing_ok=True)
