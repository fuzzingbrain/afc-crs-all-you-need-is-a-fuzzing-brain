"""Check that a ``file:line`` or ``file:start-end`` citation names real lines of the source snapshot."""

from __future__ import annotations

import re
from pathlib import Path


def source_citation(source: Path, value: str, *, encoding: str = "utf-8") -> tuple[str, str]:
    match = re.fullmatch(r"(?:/src/)?(.+?):([1-9][0-9]*)(?:-([1-9][0-9]*))?", str(value))
    if not match:
        raise ValueError(f"expected a source path and line number: {value}")
    name, start, end = match.group(1), int(match.group(2)), int(match.group(3) or match.group(2))
    root = source.resolve()
    path = (root / name).resolve()
    if end < start or end - start > 100:
        raise ValueError(f"citation has an invalid range: {value}; split it into ranges of at most 101 lines")
    if not path.is_relative_to(root) or not path.is_file():
        raise ValueError(f"citation leaves the source snapshot or names a missing file: {value}")
    # Read a bounded neighborhood for checking multiline declarations.
    lines, number = [], 0
    with path.open(encoding=encoding, errors="replace") as stream:
        for number, line in enumerate(stream, 1):
            if number >= max(1, start - 4):
                lines.append(line)
            if number >= end + 4:
                break
    if number < end:
        raise ValueError(f"citation line does not exist: {value}")
    relative = path.relative_to(root).as_posix()
    return f"{relative}:{start}" + (f"-{end}" if end != start else ""), ''.join(lines)
