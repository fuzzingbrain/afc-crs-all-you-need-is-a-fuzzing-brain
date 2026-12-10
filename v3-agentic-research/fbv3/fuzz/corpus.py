"""Import user-selected seed corpora without modifying their source files."""

from __future__ import annotations

import hashlib
import os
import tempfile
from pathlib import Path
from typing import Callable

from fbv3.config import ConfigError


def import_directories(directories: list[Path], destination: Path, *,
                       observed: Callable[[Path, Path, list[int] | None], None] | None = None) -> int:
    from fbv3.fuzz.corpus_selection import file_stamp
    destination.mkdir(parents=True, exist_ok=True)
    added = 0
    for directory in directories:
        root = directory.resolve()
        if not root.is_dir():
            raise ConfigError(f"seed corpus directory does not exist: {directory}")
        for path in sorted(root.iterdir()):
            if not path.is_file():
                continue
            if not path.resolve().is_relative_to(root):
                raise ConfigError(f"seed corpus link leaves the selected directory: {path.name}")
            # Keep incomplete copies outside the corpus: a killed importer
            # must not leave a partial input for fuzzers or a later resume.
            descriptor, temporary = tempfile.mkstemp(prefix=".fbv3-seed-", dir=destination.parent)
            try:
                digest = hashlib.sha256()
                with os.fdopen(descriptor, "wb") as output, path.open("rb") as stream:
                    before = file_stamp(os.fstat(stream.fileno()))
                    for block in iter(lambda: stream.read(1024 * 1024), b""):
                        output.write(block)
                        digest.update(block)
                    after = file_stamp(os.fstat(stream.fileno()))
                target = destination / ("import-" + digest.hexdigest())
                matches = False
                if target.is_file() and not target.is_symlink():
                    with target.open("rb") as existing:
                        matches = hashlib.file_digest(existing, "sha256").hexdigest() == digest.hexdigest()
                if not matches:
                    os.chmod(temporary, 0o644)
                    os.replace(temporary, target)
                    added += 1
                if observed is not None:
                    observed(path, target, before if before == after else None)
            finally:
                Path(temporary).unlink(missing_ok=True)
    return added
