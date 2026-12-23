"""The function index from a binary's symbols, when there is no coverage build.

The coverage build is the better source (it also says which functions ran), but
a prebuilt fuzz target -- a CyberGym / ARVO case, or any binary handed to us --
often comes alone. ``nm`` lists what is linked into it and ``llvm-symbolizer``
maps each symbol to file:line from the debug info, which is enough for the
mapper's name check and for the finder to read the right lines.

``execution_count`` is 0 for every row: linked is not executed. Without a
coverage build the directed loop has no A set, so the mapper's ranked list
drives the queue.
"""

from __future__ import annotations

import logging
import re
import shlex
from pathlib import Path

from fbv3.core.fuzz.coverage import NON_PROJECT, FunctionRow

logger = logging.getLogger(__name__)

SCRIPT = """
set -e
nm --defined-only -t x "{binary}" 2>/dev/null | awk '$2 ~ /^[TtWw]$/ && NF >= 3 {{print "0x"$1"\\t"$3}}' \
  | sort -u -k2,2 > /tmp/fbv3_syms
cut -f1 /tmp/fbv3_syms | llvm-symbolizer --obj="{binary}" --functions=linkage --output-style=LLVM \
  --demangle --no-inlines 2>/dev/null > /tmp/fbv3_locs || true
cat /tmp/fbv3_syms
echo '==FBV3-SPLIT=='
cat /tmp/fbv3_locs
"""

# Only absolute paths: a relative one in the debug info comes from a stdlib or
# toolchain build, not from the project tree the agents read.
_LOC = re.compile(r"^((?:/|[A-Za-z]:[\\/]).+):(\d+):(\d+)$")
# Compiler-generated entry points, not code anyone wrote.
_GENERATED = re.compile(r"^(_GLOBAL__|__cxx_global_var_init|_sub_I_|GCC_except|\.)")


def _end_line(path: Path, start: int, limit: int = 2000) -> int:
    """Where the function body ends, by the first closing brace in column 0."""
    try:
        lines = path.read_text(errors="replace").splitlines()
    except OSError:
        return start
    for i in range(start, min(len(lines), start + limit)):
        if lines[i].startswith("}"):
            return i + 1
    return min(len(lines), start + 80)


def linked_functions(ws, *, binary: str, timeout_s: int = 600) -> tuple[list[FunctionRow], str]:
    """(rows, error) for the functions linked into ``binary`` (a container path)."""
    timeout_s = max(1, int(timeout_s))
    script = SCRIPT.format(binary="__FBV3_BINARY__").replace('"__FBV3_BINARY__"', shlex.quote(binary))
    res = ws.exec(["timeout", "-k", "5", str(timeout_s), "bash", "-lc", script], timeout=timeout_s + 10)
    text = res.stdout.decode("utf-8", "replace")
    if "==FBV3-SPLIT==" not in text:
        return [], (f"symbol listing failed (exit {res.returncode}): "
                    f"{res.stderr.decode('utf-8', 'replace')[-800:]}")
    syms_part, locs_part = text.split("==FBV3-SPLIT==", 1)
    names = [line.split("\t")[1] for line in syms_part.splitlines() if "\t" in line]
    # llvm-symbolizer prints one record per address: a function line, a location
    # line, then a blank line.
    records: list[tuple[str, str, int]] = []
    for index, text in enumerate(re.split(r"\n\s*\n", locs_part.strip())):
        block = text.splitlines()
        if len(block) < 2 or not (match := _LOC.fullmatch(block[-1].strip())):
            continue
        # Preserve the input-symbol position even when an earlier address has
        # no location. Pair the outermost name and location if an older tool
        # still emits an inline chain despite --no-inlines.
        name = block[-2].strip()
        if not name or name == "??":
            name = names[index] if index < len(names) else ""
        records.append((name, match.group(1).replace("\\", "/"), int(match.group(2))))
    rows: dict[tuple[str, str], FunctionRow] = {}
    for name, file, line in records:
        if not name or name == "??" or not file or file == "??" or line <= 0:
            continue
        if _GENERATED.match(name):
            continue
        if any(m in file for m in NON_PROJECT):
            continue
        key = (name, file)
        if key in rows:
            rows[key].start_line = min(rows[key].start_line, line)
            continue
        host = None
        try:
            host = ws.to_host(file) if file.startswith(("/ws/", "/src/")) else None
        except ValueError:
            host = None
        end = _end_line(host, line) if host is not None and host.is_file() else line + 80
        rows[key] = FunctionRow(name, file, line, end, 0)
    if not rows:
        return [], "no project functions with debug info were found in the binary"
    from fbv3.core.fuzz.written_names import add_written_names
    add_written_names(rows.values(), ws.path("src"))
    return list(rows.values()), ""
