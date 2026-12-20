"""The concrete harness language for a task that asked for ``auto``."""

from __future__ import annotations

import os
from pathlib import Path

from fbv3.budget import remaining_timeout


def resolve_language(source: Path, *, deadline=None) -> dict:
    """``language: auto`` becomes c or c++ from the saved source tree."""
    primary, all_sources = {"c": [], "c++": []}, {"c": [], "c++": []}
    optional = {"test", "tests", "testing", "example", "examples", "fuzz", "fuzzing", "vendor", "third_party",
                "third-party", "deps", "dependencies", "external", "benchmark", "benchmarks"}
    for parent, directories, files in os.walk(source, followlinks=False):
        remaining_timeout(1, deadline)
        directories[:] = sorted(name for name in directories if name != ".git")
        for name in sorted(files):
            suffix = Path(name).suffix
            language = "c++" if suffix == ".C" or suffix.lower() in (".cc", ".cpp", ".cxx", ".hpp", ".hxx", ".hh") else "c" if suffix == ".c" else ""
            if not language:
                continue
            relative = (Path(parent) / name).relative_to(source)
            if len(all_sources[language]) < 8:
                all_sources[language].append(relative.as_posix())
            if not any(part.lower() in optional for part in relative.parts[:-1]) and len(primary[language]) < 8:
                primary[language].append(relative.as_posix())
    considered = primary if any(primary.values()) else all_sources
    language = "c++" if considered["c++"] else "c"
    return {"language": language, "reason": "source_files", "evidence": considered[language]}
