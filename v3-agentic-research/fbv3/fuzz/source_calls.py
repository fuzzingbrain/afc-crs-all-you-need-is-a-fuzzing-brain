"""Bounded, source-cited call candidates; this is not a reachability proof."""

from __future__ import annotations

import re
from collections import defaultdict

from fbv3.fuzz.coverage import function_aliases

MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_SOURCE_BYTES = 16 * 1024 * 1024
MAX_FUNCTIONS = 4096
MAX_EDGES = 32768
CALL = re.compile(r"\b([A-Za-z_]\w*(?:::[A-Za-z_]\w*)*)\s*\(")
# Preserve line positions while ignoring calls written in comments or strings.
# C++ raw strings need their own rule because quotes inside them are ordinary.
NON_CODE = re.compile(
    r'\b(?:u8|u|U|L)?R"(?P<raw_delim>[^\s()\\]{0,16})\([\s\S]*?\)(?P=raw_delim)"'
    r'|//(?:\\\r?\n|[^\r\n])*|/\*[\s\S]*?\*/'
    r'|"(?:\\[\s\S]|[^"\\])*"|\'(?:\\[\s\S]|[^\'\\])*\'')


def identity(row) -> tuple[str, str, int]:
    return row.name, row.file, row.start_line


class SourceCalls:
    def __init__(self, rows, read_source):
        self.rows = {identity(row): row for row in rows}
        self.aliases = defaultdict(list)
        for key, row in self.rows.items():
            for alias in function_aliases(row.name):
                self.aliases[alias].append(key)
        self.read_source = read_source
        self.sources = {}
        self.scanned = set()
        self.forward, self.reverse = defaultdict(list), defaultdict(list)
        self.edges = set()
        self.bytes_read = 0
        self.truncated = False
        self.unavailable_files = set()

    def _source(self, filename):
        if filename not in self.sources:
            limit = min(MAX_FILE_BYTES, MAX_SOURCE_BYTES - self.bytes_read)
            if limit <= 0:
                self.truncated = True
                self.sources[filename] = []
                return []
            try:
                data = self.read_source(filename, limit + 1)
            except (OSError, ValueError):
                self.unavailable_files.add(filename)
                self.truncated = True
                data = b""
            self.truncated |= len(data) > limit
            data = data[:limit]
            self.bytes_read += len(data)
            text = data.decode("utf-8", errors="replace")
            text = NON_CODE.sub(lambda m: re.sub(r"[^\n]", " ", m.group()), text)
            self.sources[filename] = text.splitlines()
        return self.sources[filename]

    def body(self, key):
        row = self.rows[key]
        lines = self._source(row.file)
        end = min(row.end_line, row.start_line + 4095)
        self.truncated |= end < row.end_line or row.end_line > len(lines)
        body = "\n".join(lines[max(0, row.start_line - 1):end])
        self.truncated |= len(body) > 262144
        return body[:262144]

    def scan(self, key):
        if key in self.scanned:
            return
        if len(self.scanned) >= MAX_FUNCTIONS or len(self.edges) >= MAX_EDGES:
            self.truncated = True
            return
        self.scanned.add(key)
        row = self.rows[key]
        body = self.body(key)
        opening = body.find("{")
        own = function_aliases(row.name)
        line, previous = row.start_line, 0
        for match in CALL.finditer(body):
            line += body.count("\n", previous, match.start())
            previous = match.start()
            # An indexed definition is not a call to an overload/static namesake.
            if match.group(1) in own and (opening < 0 or match.start() < opening):
                continue
            for target in self.aliases.get(match.group(1), ()):
                edge = key, target, line
                if target == key or edge in self.edges:
                    continue
                if len(self.edges) >= MAX_EDGES:
                    self.truncated = True
                    return
                self.edges.add(edge)
                self.forward[key].append(edge)
                self.reverse[target].append(edge)

    def scan_all(self):
        for key in self.rows:
            self.scan(key)

    def neighbors(self, key, direction):
        if direction in ("callees", "both"):
            self.scan(key)
            yield from ((edge, edge[1]) for edge in self.forward[key])
        if direction in ("callers", "both"):
            yield from ((edge, edge[0]) for edge in self.reverse[key])
