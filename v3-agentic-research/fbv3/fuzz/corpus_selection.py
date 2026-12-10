"""Bounded, fair corpus selection, executable inside a toolchain container.

This module uses only the Python standard library. The coverage runner sends
its source to the container so older builder images need no FBv3 installation.
"""

from __future__ import annotations

import heapq
import json
import os
import stat
import sys
import tempfile
import uuid
from pathlib import Path

REPLAY_FORMAT = "fbv3-corpus-replay-v1"


def file_stamp(info) -> list[int]:
    return [info.st_size, info.st_mtime_ns, info.st_ctime_ns, info.st_ino]


def committed_state(state: dict, identity: str) -> dict:
    """Validate saved replay scheduling and discard unacknowledged work."""
    if (not isinstance(state, dict) or state.get("format") != REPLAY_FORMAT
            or state.get("identity") != identity or type(state.get("generation")) is not int
            or state["generation"] < 0 or not isinstance(state.get("files"), dict)):
        raise ValueError("incompatible corpus replay history")
    _restore_pending(state)
    if any(not isinstance(name, str) or not isinstance(row, list) or len(row) != 5
           or any(type(value) is not int for value in row) or not 0 <= row[4] <= state["generation"]
           for name, row in state["files"].items()):
        raise ValueError("invalid corpus replay history")
    return state


def _write_state(path: Path, state: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix=".selection-", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w") as stream:
            json.dump(state, stream, separators=(",", ":"))
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)


def _restore_pending(state: dict, completed: frozenset[int] | set[int] = frozenset()) -> None:
    """Unacknowledged selections may have been interrupted before replay."""
    state.pop("reservation", None)
    for number, (name, previous) in enumerate(state.pop("pending", [])):
        if number in completed:
            continue
        item = state["files"].get(name)
        if isinstance(item, list) and len(item) == 5 and item[4] == state["generation"]:
            item[4] = previous


def finish(state_path: Path, generation: int, replayed: set[int], *, reservation: str, complete: bool = False) -> None:
    state = json.loads(state_path.read_text())
    if state.get("generation") != generation or state.get("reservation") != reservation:
        return
    _restore_pending(state, set(range(len(state.get("pending", [])))) if complete else replayed)
    _write_state(state_path, state)


def select(corpus: Path, destination: Path, state_path: Path, limit: int, identity: str = "", *,
           track_replay: bool = False) -> dict:
    limit = max(1, int(limit))
    try:
        state = json.loads(state_path.read_text())
        generation = max(0, int(state["generation"])) + 1
        previous = state["files"]
        if not isinstance(previous, dict) or state.get("identity", "") != identity:
            raise ValueError("invalid selection state")
        _restore_pending(state)
    except (OSError, ValueError, TypeError, KeyError):
        generation, previous = 1, {}
    current = {}
    def candidates():
        if not corpus.is_dir():
            return
        with os.scandir(corpus) as entries:
            for entry in entries:
                try:
                    info = entry.stat(follow_symlinks=False)
                except FileNotFoundError:
                    continue
                if not stat.S_ISREG(info.st_mode):
                    continue
                stamp = file_stamp(info)
                old = previous.get(entry.name)
                last = old[4] if isinstance(old, list) and len(old) == 5 and old[:4] == stamp and type(old[4]) is int else 0
                current[entry.name] = [*stamp, last]
                # Changed/new files go first, even when they retain an old
                # mtime. Afterwards replay the least recently selected files.
                yield last, -info.st_ctime_ns, entry.name
    destination.mkdir(parents=True, exist_ok=True)
    selected, largest, pending = 0, 0, []
    for _, _, name in heapq.nsmallest(limit, candidates()):
        source = (corpus / name).absolute()
        try:
            if not source.is_file():
                continue
            (destination / f"{selected:08d}").symlink_to(source)
        except FileNotFoundError:
            continue
        pending.append([name, current[name][4]])
        current[name][4] = generation
        largest = max(largest, current[name][0])
        selected += 1
    reservation = uuid.uuid4().hex if track_replay else ""
    _write_state(state_path, {"generation": generation, "identity": identity, "files": current,
                             **({"format": REPLAY_FORMAT} if track_replay else {}),
                             **({"pending": pending, "reservation": reservation} if track_replay else {})})
    return {"available": len(current), "selected": selected, "max_size": largest,
            "generation": generation, "selection": "new_then_least_recently_" + ("replayed" if track_replay else "selected"),
            **({"reservation": reservation} if track_replay else {})}


if __name__ == "__main__":
    if sys.argv[1] == "finish":
        selection = json.loads(Path(sys.argv[3]).read_text())
        replayed = {int(value) for value in Path(sys.argv[4]).read_text().splitlines()}
        finish(Path(sys.argv[2]), selection["generation"], replayed,
               reservation=selection["reservation"], complete=sys.argv[5] == "true")
    else:
        result = select(Path(sys.argv[2]), Path(sys.argv[3]), Path(sys.argv[4]), int(sys.argv[5]), sys.argv[6],
                        track_replay=True)
        print(json.dumps(result, separators=(",", ":")))
