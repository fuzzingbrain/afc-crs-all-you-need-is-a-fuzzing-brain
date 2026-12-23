"""Bounded Kotlin JSR-45 mappings from generated lines to caller source."""
from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass
import re

MAX_TEXT = 4 * 1024 * 1024
MAX_ROWS = 65536
MAX_NUMBER = 2 ** 31 - 1
_LINE = re.compile(r"([0-9]+)(?:#([0-9]+))?(?:,([0-9]+))?:([0-9]+)(?:,([0-9]+))?")
_FILE = re.compile(r"(\+ )?([0-9]+) (.+)")


def _number(text, *, zero=False):
    if len(text) > 10:
        raise ValueError("SMAP number is too large")
    value = int(text)
    if not (0 if zero else 1) <= value <= MAX_NUMBER:
        raise ValueError("SMAP number is out of range")
    return value


@dataclass(frozen=True)
class _Range:
    start: int
    end: int
    first: int
    increment: int
    file: tuple[str, str]
    flat: bool = False

    def source_line(self, line):
        return self.first if self.flat else self.first + (line - self.start) // self.increment


class _Ranges:
    def __init__(self, rows):
        self.rows = sorted(rows, key=lambda row: (row.start, row.end))
        if any(left.end > right.start for left, right in zip(self.rows, self.rows[1:])):
            raise ValueError("overlapping SMAP output ranges")
        self.starts = [row.start for row in self.rows]

    def at(self, line):
        index = bisect_right(self.starts, line) - 1
        if index >= 0 and line < self.rows[index].end:
            return self.rows[index]
        return None


class KotlinSourceMap:
    def __init__(self, owner, filename, primary, debug, *, legacy=False, error=""):
        self.owner, self.filename = owner, filename
        self.primary, self.debug = primary, debug
        self.legacy, self.error = legacy, error

    def _same_source(self, row):
        filename, path = row.file
        return (filename == self.filename and bool(path)
                and path.rpartition("/")[0] == self.owner.rpartition("/")[0])

    def caller_line(self, line):
        """None means that no unambiguous location in the caller is known."""
        if self.error:
            return None
        row = self.debug.at(line) or self.primary.at(line)
        return row.source_line(line) if row is not None and self._same_source(row) else None


def kotlin_source_map(text: str, owner: str, filename: str) -> KotlinSourceMap | None:
    """Read Kotlin and KotlinDebug strata; retain malformed-map uncertainty."""
    header = text[:8192].replace("\r\n", "\n").replace("\r", "\n").split("\n", 3)
    if len(header) < 3 or header[0] != "SMAP" or header[2] != "Kotlin":
        return None
    empty = _Ranges([])
    try:
        if len(text) > MAX_TEXT:
            raise ValueError("SMAP size limit")
        lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n", MAX_ROWS)
        if len(lines) > MAX_ROWS:
            raise ValueError("SMAP row limit")
        if lines[1] != filename:
            raise ValueError("SMAP output filename differs from SourceFile")
        sections, current, mode, file_id, ended, legacy = {}, None, "", 0, False, False
        pos = 3
        while pos < len(lines):
            line = lines[pos]
            pos += 1
            if line.startswith("*S "):
                name = line[3:]
                if name in sections:
                    raise ValueError("duplicate SMAP stratum")
                if ended:
                    if name != "KotlinDebug" or "Kotlin" not in sections:
                        raise ValueError("unexpected data after SMAP end")
                    legacy = True
                current = {"files": {}, "rows": []} if name in ("Kotlin", "KotlinDebug") else None
                sections[name] = current
                mode, file_id = "", 0
            elif line == "*E":
                ended, mode, current = True, "", None
            elif line in ("*F", "*L"):
                mode = line
            elif line.startswith("*"):
                mode = ""
            elif current is None or not line:
                continue
            elif mode == "*F":
                match = _FILE.fullmatch(line)
                if not match:
                    raise ValueError("invalid SMAP file record")
                extended, number, name = match.groups()
                number = _number(number, zero=True)
                path = ""
                if extended:
                    if pos >= len(lines) or not lines[pos] or lines[pos].startswith("*"):
                        raise ValueError("missing SMAP file path")
                    path, pos = lines[pos], pos + 1
                if number in current["files"]:
                    raise ValueError("duplicate SMAP file identity")
                current["files"][number] = (name, path)
            elif mode == "*L":
                match = _LINE.fullmatch(line)
                if not match:
                    raise ValueError("invalid SMAP line record")
                first, selected_file, count, start, increment = match.groups()
                if selected_file is not None:
                    file_id = _number(selected_file, zero=True)
                first, count, start, increment = (_number(first), _number(count or "1"),
                                                   _number(start), _number(increment or "1"))
                if file_id not in current["files"] or first + count - 1 > MAX_NUMBER or start + count * increment > MAX_NUMBER + 1:
                    raise ValueError("unresolved or oversized SMAP line record")
                current["rows"].append(_Range(start, start + count * increment, first, increment,
                    current["files"][file_id], flat=legacy and current is sections.get("KotlinDebug")))
        if not ended or not sections.get("Kotlin"):
            raise ValueError("incomplete Kotlin SMAP")
        primary = _Ranges(sections["Kotlin"]["rows"])
        debug = _Ranges((sections.get("KotlinDebug") or {}).get("rows", []))
        return KotlinSourceMap(owner, filename, primary, debug, legacy=legacy)
    except (ValueError, OverflowError) as exc:
        return KotlinSourceMap(owner, filename, empty, empty, error=str(exc))
