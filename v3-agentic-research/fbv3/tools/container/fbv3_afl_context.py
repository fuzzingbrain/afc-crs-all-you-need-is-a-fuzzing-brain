"""AFL++ Python custom mutation stage consuming measured seed weights."""

import hashlib
import os
import random
import sys
import time
from pathlib import Path

_rng = random.Random()
_weights = {}
_checked = 0.0
_announced = False


def init(seed):
    _rng.seed(seed)


def _refresh():
    global _weights, _checked
    now = time.monotonic()
    if now - _checked < 1:
        return
    _checked = now
    try:
        rows = (Path(os.environ["FBV3_CONTEXT_DIR"]) / "seeds.tsv").read_text().splitlines()
        selected = {}
        for row in rows[:128]:
            score, sha = row.split()
            if len(sha) == 64 and all(c in "0123456789abcdef" for c in sha) and 0 < int(score) <= 65536:
                selected[sha] = int(score)
        _weights = selected
    except (OSError, KeyError, ValueError):
        _weights = {}


def fuzz_count(buf):
    _refresh()
    return min(16, _weights.get(hashlib.sha256(buf).hexdigest(), 1))


def fuzz(buf, add_buf, max_size):
    global _announced
    _refresh()
    data = bytes(buf)
    if _weights and _rng.randrange(4) == 0:
        sha = _rng.choices(list(_weights), list(_weights.values()))[0]
        try:
            path = Path(os.environ["FBV3_CONTEXT_DIR"]) / "inputs" / sha
            if path.stat().st_size <= max_size:
                selected = path.read_bytes()
                if len(selected) > max_size or hashlib.sha256(selected).hexdigest() != sha:
                    raise ValueError("context seed content differs from its identity")
                data = selected
                if not _announced:
                    print("FBV3_CONTEXT_AFL active", file=sys.stderr, flush=True)
                    if event := os.environ.get("FBV3_CONTEXT_EVENT"):
                        try:
                            with open(event, "a") as stream:
                                stream.write(sha + "\n")
                        except OSError:
                            pass
                    _announced = True
        except (OSError, ValueError):
            pass
    value = bytearray(data[:max_size])
    if value:
        value[_rng.randrange(len(value))] ^= 1 << _rng.randrange(8)
    elif max_size:
        value.append(_rng.randrange(256))
    return value


def splice_optout():
    pass


def describe(max_description_length):
    return "fbv3-context"[:max_description_length]
