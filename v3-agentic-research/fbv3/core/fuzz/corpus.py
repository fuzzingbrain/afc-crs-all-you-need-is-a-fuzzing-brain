"""Import user-selected seed corpora without modifying their source files."""

from __future__ import annotations

import hashlib
import os
import tempfile
import threading
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Callable

from fbv3.common.config import ConfigError


def import_directories(directories: list[Path], destination: Path, *,
                       observed: Callable[[Path, Path, list[int] | None], None] | None = None,
                       deadline: float | None = None, stopped=None) -> int:
    from fbv3.common.time_limit import remaining_timeout
    from fbv3.core.fuzz.corpus_selection import file_stamp
    destination.mkdir(parents=True, exist_ok=True)
    added = 0
    # Copies spend most of their time in filesystem calls, especially on
    # mounted host drives. Keep only a small bounded batch in flight. Striped
    # publication locks preserve exact deduplication counts for equal inputs.
    locks = [threading.Lock() for _ in range(32)]
    cancelled = threading.Event()

    def check():
        remaining_timeout(1, deadline, stopped)
        remaining_timeout(1, stopped=cancelled)

    def copy_one(path, root):
        check()
        if not path.is_file():
            return None
        if path.is_symlink() and not path.resolve().is_relative_to(root):
            raise ConfigError(f"seed corpus link leaves the selected directory: {path.name}")
        descriptor, temporary = tempfile.mkstemp(prefix=".fbv3-seed-", dir=destination.parent)
        try:
            digest = hashlib.sha256()
            with os.fdopen(descriptor, "wb") as output, path.open("rb") as stream:
                before = file_stamp(os.fstat(stream.fileno()))
                for block in iter(lambda: stream.read(1024 * 1024), b""):
                    check()
                    output.write(block)
                    digest.update(block)
                after = file_stamp(os.fstat(stream.fileno()))
            identity = digest.hexdigest()
            target = destination / ("import-" + identity)
            with locks[int(identity[:2], 16) % len(locks)]:
                check()
                matches = False
                if target.is_file() and not target.is_symlink():
                    with target.open("rb") as existing:
                        matches = hashlib.file_digest(existing, "sha256").hexdigest() == identity
                if not matches:
                    os.chmod(temporary, 0o644)
                    os.replace(temporary, target)
            return path, target, before if before == after else None, not matches
        finally:
            Path(temporary).unlink(missing_ok=True)

    def collect(future):
        nonlocal added
        result = future.result()
        if result is not None:
            path, target, stamp, published = result
            added += published
            if observed is not None:
                observed(path, target, stamp)

    for directory in directories:
        check()
        root = directory.resolve()
        if not root.is_dir():
            raise ConfigError(f"seed corpus directory does not exist: {directory}")
        with ThreadPoolExecutor(max_workers=4, thread_name_prefix="fbv3-seed") as executor:
            pending = deque()
            try:
                for path in sorted(root.iterdir()):
                    check()
                    pending.append(executor.submit(copy_one, path, root))
                    if len(pending) >= 8:
                        collect(pending.popleft())
                while pending:
                    collect(pending.popleft())
            except BaseException:
                cancelled.set()
                raise
            finally:
                for future in pending:
                    future.cancel()
    return added
