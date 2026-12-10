"""Import user-selected seed corpora without modifying their source files."""

from __future__ import annotations

import hashlib
import os
import tempfile
from pathlib import Path

from fbv3.config import ConfigError


def import_directories(directories: list[Path], destination: Path) -> int:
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
                    for block in iter(lambda: stream.read(1024 * 1024), b""):
                        output.write(block)
                        digest.update(block)
                target = destination / ("import-" + digest.hexdigest())
                if target.is_file() and not target.is_symlink():
                    with target.open("rb") as existing:
                        if hashlib.file_digest(existing, "sha256").hexdigest() == digest.hexdigest():
                            continue
                os.chmod(temporary, 0o644)
                os.replace(temporary, target)
                added += 1
            finally:
                Path(temporary).unlink(missing_ok=True)
    return added
