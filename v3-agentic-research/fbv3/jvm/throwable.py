"""Read bounded, class-safe Throwable evidence from the pinned Jazzer logger."""
from __future__ import annotations

import base64
import re

_START = re.compile(r"^FBV3_THROWABLE_CHAIN\t1\r?\n", re.M)
_END = re.compile(r"^FBV3_THROWABLE_END\t([0-9]+)\t(complete|truncated)\r?$", re.M)
MAX_BLOCK = 4 * 1024 * 1024


def _field(value: str, *, empty=False) -> str:
    text = base64.b64decode(value, validate=True).decode("utf-8")
    if len(text) > 4096 or not empty and not text or any(ord(c) < 32 for c in text):
        raise ValueError("invalid throwable field")
    return text


def parse(output: str) -> dict | None:
    """Only a complete, internally consistent record can supply a class name."""
    starts = list(_START.finditer(output))
    if not starts:
        return None
    # Inspect only the final record and cap the scanned body. An unfinished
    # later finding must not borrow an older finding's valid class evidence.
    tail = output[starts[-1].end():starts[-1].end() + MAX_BLOCK + 128]
    end = _END.search(tail)
    if end:
        try:
            body, count = tail[:end.start()], int(end.group(1))
            if len(body) > MAX_BLOCK or not 1 <= count <= 32:
                return None
            chain, frame_count = [], 0
            for line in body.splitlines():
                fields = line.split("\t")
                if len(fields) == 3 and fields[0] == "T" and fields[1] == str(len(chain)):
                    chain.append({"class": _field(fields[2]), "frames": []})
                    frame_count = 0
                elif len(fields) == 4 and fields[0] == "F" and chain and frame_count < 512:
                    method, file, number = _field(fields[1]), _field(fields[2], empty=True), int(fields[3])
                    if number > 0 and file.endswith((".java", ".kt", ".kts")):
                        chain[-1]["frames"].append([method, file, number])
                    frame_count += 1
                else:
                    raise ValueError("invalid throwable row")
            if len(chain) != count:
                return None
            return {**chain[-1], "chain": [row["class"] for row in chain],
                    "complete": end.group(2) == "complete"}
        except (ValueError, UnicodeError):
            return None
    return None
