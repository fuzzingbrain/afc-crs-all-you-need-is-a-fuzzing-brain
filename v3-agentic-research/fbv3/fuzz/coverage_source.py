"""Bounded source expressions for measured LLVM branch coordinates."""

from __future__ import annotations

from collections import OrderedDict
from pathlib import Path

MAX_SOURCE_BYTES = 4 * 1024 * 1024
MAX_EXPRESSION_BYTES = 400


class SourceExpressions:
    def __init__(self, source: Path):
        self.source = source.resolve()
        self._files: OrderedDict[str, list[bytes] | None] = OrderedDict()

    def _lines(self, filename: str) -> list[bytes] | None:
        name = filename.replace("\\", "/").removeprefix("/ws/src/").removeprefix("/src/")
        if name in self._files:
            self._files.move_to_end(name)
            return self._files[name]
        lines = None
        try:
            path = (self.source / name).resolve()
            if path.is_relative_to(self.source) and path.is_file():
                with path.open("rb") as stream:
                    data = stream.read(MAX_SOURCE_BYTES + 1)
                if len(data) <= MAX_SOURCE_BYTES:
                    # LLVM columns are byte offsets; split only at source newlines.
                    lines = data.splitlines(keepends=True)
        except (OSError, ValueError):
            pass
        self._files[name] = lines
        if len(self._files) > 8:
            self._files.popitem(last=False)
        return lines

    def expression(self, filename: str, start, end) -> dict:
        if (not isinstance(start, (list, tuple)) or not isinstance(end, (list, tuple))
                or len(start) != 2 or len(end) != 2
                or any(type(value) is not int or value < 1 for value in (*start, *end))
                or tuple(end) < tuple(start)):
            return {}
        lines = self._lines(filename)
        if lines is None or end[0] > len(lines):
            return {}
        first, last = lines[start[0]-1], lines[end[0]-1]
        if start[1] > len(first.rstrip(b"\r\n")) + 1 or end[1] > len(last.rstrip(b"\r\n")) + 1:
            return {}
        if start[0] == end[0]:
            data = first[start[1]-1:end[1]-1]
        else:
            data = first[start[1]-1:] + b"".join(lines[start[0]:end[0]-1]) + last[:end[1]-1]
        if not data:
            return {}
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            return {}
        complete = len(data) <= MAX_EXPRESSION_BYTES
        if not complete:
            text = data[:MAX_EXPRESSION_BYTES].decode("utf-8", "ignore")
        return {"source_expression":text, "source_expression_complete":complete}

    def annotate(self, evidence: dict, filename: str) -> dict:
        """Add source text without changing a measured count or branch identity."""
        def branches(items):
            return [{**item, **self.expression(item.get("file", filename),
                                              item.get("start"), item.get("end"))} for item in items]
        result = dict(evidence)
        if "records" in result:
            result["records"] = branches(result["records"])
        if "uncovered_branches" in result:
            result["uncovered_branches"] = branches(result["uncovered_branches"])
        if "expanded_coverage" in result:
            expanded = result["expanded_coverage"]
            result["expanded_coverage"] = {**expanded,
                "uncovered_branches":branches(expanded.get("uncovered_branches", []))}
        return result
