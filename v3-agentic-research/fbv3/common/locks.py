"""Process-scoped locks for edits to a saved run or shared policy."""

from __future__ import annotations

import json
import errno
import os
import time
from contextlib import contextmanager
from pathlib import Path

from fbv3.common.config import ConfigError


def lock_held(path: Path) -> bool | None:
    """Observe an existing lock without changing its owner metadata."""
    if path.is_symlink():
        return None
    try:
        descriptor = os.open(path, os.O_RDWR | getattr(os, "O_NOFOLLOW", 0))
    except FileNotFoundError:
        return False
    except OSError:
        return None
    try:
        try:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(descriptor, msvcrt.LK_NBLCK, 1)
                msvcrt.locking(descriptor, msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                fcntl.flock(descriptor, fcntl.LOCK_UN)
            return False
        except OSError as exc:
            return True if exc.errno in (errno.EACCES, errno.EAGAIN) else None
    finally:
        os.close(descriptor)


@contextmanager
def file_lock(path: Path, operation: str, *, wait_s: float = 0):
    """Fail clearly instead of allowing two processes to replace one report.

    Keep the lock file: unlinking it while another process has the inode open
    would let a third process acquire a different lock with the same name.
    The operating system releases the lock even after an abrupt process exit.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_symlink():
        raise ConfigError(f"lock path must not be a symbolic link: {path}")
    descriptor = os.open(path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
    stream = os.fdopen(descriptor, "r+b")
    locked = False
    try:
        if os.name == "nt":
            import msvcrt
            stream.seek(0, os.SEEK_END)
            if not stream.tell():
                stream.write(b" ")
                stream.flush()
            stream.seek(0)
            def acquire():
                stream.seek(0)
                msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            def acquire():
                fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        deadline = time.monotonic() + max(0, wait_s)
        while True:
            try:
                acquire()
                break
            except OSError as exc:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise ConfigError(f"another operation holds {path}; retry {operation} after it finishes") from exc
                time.sleep(min(0.05, remaining))
        locked = True
        stream.seek(0)
        stream.write((json.dumps({"pid": os.getpid(), "operation": operation}) + "\n").encode())
        stream.truncate()
        stream.flush()
        yield
    finally:
        if locked:
            if os.name == "nt":
                import msvcrt
                stream.seek(0)
                msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(stream, fcntl.LOCK_UN)
        stream.close()


def run_lock(run_dir: Path, operation: str, *, wait_s: float = 0):
    root = Path(run_dir).resolve()
    if not (root / "fbv3.sqlite").is_file():
        raise ConfigError(f"no run found in {root}")
    return file_lock(root / ".fbv3-edit.lock", operation, wait_s=wait_s)
