"""The name a function has in the source, when the build compiled it under another one.

Projects rename their API with macros (``#define png_image_free OSS_FUZZ_png_image_free``).
Coverage and symbols then know only the compiled name, while LGs, agents and call sites
use the written one.
"""

from __future__ import annotations

import re
from pathlib import Path

HEADER_LINES = 12  # a definition's name is at most this far above its opening brace
MAX_FILE_BYTES = 8 * 1024 * 1024


def written_name(compiled: str, lines: list[str], start_line: int) -> str:
    """The name in the definition whose body opens on ``start_line``; empty when it is the compiled one."""
    from fbv3.core.fuzz.source_calls import CALL
    header = []
    for line in reversed(lines[max(0, start_line - HEADER_LINES):start_line]):
        if line.lstrip().startswith("#"):
            break
        text = line if header else line.partition("{")[0]
        header.append(re.split(r"[;{}]", text)[-1])
        if header[-1] != text:
            break  # the end of whatever comes before this definition
    text = "\n".join(reversed(header))
    words = re.findall(r"[A-Za-z_]\w*", text)
    if not words or compiled in words:
        return ""
    # The written name may be an argument: PNG_FUNCTION(void, PNGAPI png_error, (...)).
    parts = [w for w in words if compiled.endswith("_" + w) or compiled.startswith(w + "_")]
    called = CALL.search(text)
    return max(parts, key=len) if parts else called.group(1) if called else ""


def add_written_names(rows, source: Path) -> None:
    from fbv3.core.fuzz.source_calls import NON_CODE
    files: dict[str, list[str]] = {}
    for row in rows:
        if not re.fullmatch(r"[A-Za-z_]\w*", row.name):
            continue  # C++ names are never renamed this way
        if row.file not in files:
            path = source / row.file.replace("\\", "/").removeprefix("/src/").removeprefix("./")
            text = ""
            if path.resolve().is_relative_to(source.resolve()) and path.is_file() and path.stat().st_size <= MAX_FILE_BYTES:
                text = path.read_text(errors="replace")
            files[row.file] = NON_CODE.sub(lambda m: re.sub(r"[^\n]", " ", m.group()), text).splitlines()
        row.written_name = written_name(row.name, files[row.file], row.start_line)
