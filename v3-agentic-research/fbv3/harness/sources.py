"""Preserve selected harness source paths through runs and evidence packages."""

from __future__ import annotations

import os
import re
import shutil
from pathlib import Path


PART_SUFFIXES = (".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".inc", ".java")


def is_part(name: str, main: str) -> bool:
    """A further file of the harness ``main``: its name keeps it apart from the project and other harnesses."""
    return Path(name).suffix in PART_SUFFIXES and re.fullmatch(
        re.escape(Path(main).stem) + r"_part_\w+\.\w+", name, re.ASCII) is not None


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
