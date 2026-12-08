"""Import user-selected seed corpora without modifying their source files."""

from __future__ import annotations

import hashlib
import shutil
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
            with path.open("rb") as stream:
                digest = hashlib.file_digest(stream, "sha256").hexdigest()
            target = destination / ("import-" + digest)
            if not target.exists():
                shutil.copyfile(path, target)
                added += 1
    return added
