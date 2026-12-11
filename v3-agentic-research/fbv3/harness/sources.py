"""Preserve selected harness source paths through runs and evidence packages."""

from __future__ import annotations

import os
import shutil
from pathlib import Path


def source_layout(sources, root: Path | None = None) -> dict[str, Path]:
    paths = list(dict.fromkeys(Path(os.path.abspath(path)) for path in sources))
    if not paths:
        return {}
    base = Path(os.path.abspath(root)) if root is not None else Path(os.path.commonpath([p.parent for p in paths]))
    result = {}
    for path in paths:
        if not path.is_relative_to(base) or path == base:
            raise ValueError(f"harness source {path} is outside harness_root {base}")
        result[path.relative_to(base).as_posix()] = path
    return result


def saved_sources(root: Path) -> list[Path]:
    return sorted(path for path in root.rglob("*") if path.is_file())


def copy_sources(sources, destination: Path, root: Path | None = None) -> dict[str, Path]:
    layout = source_layout(sources, root)
    destination.mkdir(parents=True, exist_ok=True)
    for relative, source in layout.items():
        if not source.is_file():
            continue
        target = destination / relative
        if not target.resolve().is_relative_to(destination.resolve()):
            raise ValueError("harness destination leaves its source directory")
        target.parent.mkdir(parents=True, exist_ok=True)
        if source.resolve() != target.resolve():
            shutil.copy2(source, target)
    return layout
