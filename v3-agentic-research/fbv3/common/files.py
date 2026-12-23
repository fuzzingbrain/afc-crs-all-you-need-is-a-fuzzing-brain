"""Publish complete metadata and input files even if the process is interrupted."""

from __future__ import annotations

import errno
import os
import shutil
import stat
import tempfile
import threading
from pathlib import Path
from typing import Callable


class RunStorageGuard:
    """Stop a hunt before its output filesystem becomes unable to save results."""

    def __init__(self, path: Path, on_low: Callable[[str], None], *, minimum_mb: int = 128,
                 reserve_mb: int = 8, interval: float = 1.0):
        self.path = Path(path).resolve()
        self.on_low = on_low
        self.minimum = minimum_mb * 1024 ** 2
        self.reserve_size = reserve_mb * 1024 ** 2
        self.interval = interval
        self.reason = ""
        self._reserve: Path | None = None
        self._lock = threading.Lock()
        self._closed = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        try:
            descriptor, name = tempfile.mkstemp(prefix=".fbv3-reserve-", dir=self.path)
            self._reserve = Path(name)
            with os.fdopen(descriptor, "wb") as stream:
                # Write real blocks rather than creating a sparse file: this
                # space must be available to finalization after actual ENOSPC.
                chunk = b"\0" * min(self.reserve_size, 1024 * 1024)
                left = self.reserve_size
                while left:
                    written = stream.write(chunk[:left])
                    left -= written
                stream.flush()
                os.fsync(stream.fileno())
        except BaseException as exc:
            self.release()
            if isinstance(exc, OSError) and exc.errno in (errno.ENOSPC, getattr(errno, "EDQUOT", errno.ENOSPC)):
                self._stop(f"could not reserve result space at {self.path}: {exc.strerror}")
                return
            raise
        if self._check():
            self._thread = threading.Thread(target=self._watch, daemon=True, name="fbv3-storage")
            self._thread.start()

    def release(self) -> None:
        with self._lock:
            if self._reserve is not None:
                self._reserve.unlink(missing_ok=True)
                self._reserve = None

    def _check(self) -> bool:
        try:
            free = shutil.disk_usage(self.path).free
        except OSError:
            free = -1
        if free >= self.minimum:
            return True
        self._stop(f"{max(free, 0) / 1024 ** 2:.0f} MiB remain at {self.path}")
        return False

    def _stop(self, detail: str) -> None:
        with self._lock:
            if self.reason:
                return
            self.reason = f"workspace disk space exhausted: {detail}; free space before resuming"
        self.release()
        self.on_low(self.reason)

    def _watch(self) -> None:
        while not self._closed.wait(self.interval):
            if not self._check():
                return

    def close(self) -> None:
        self._closed.set()
        if self._thread is not None and self._thread is not threading.current_thread():
            self._thread.join()
        self.release()



def data_dir() -> Path:
    """What FBv3 keeps for this user between scans."""
    return Path.home() / ".local/share/fbv3"


def release_abandoned_reserves(path: Path) -> None:
    """Release scratch reserves after the caller has verified the run stopped."""
    for candidate in Path(path).glob(".fbv3-reserve-????????"):
        # Never traverse a link or remove a directory/customer artifact.
        try:
            if stat.S_ISREG(candidate.lstat().st_mode):
                candidate.unlink()
        except FileNotFoundError:
            pass


def output_space(path: Path, *, minimum_mb: int = 256) -> str:
    """Check the actual output filesystem without creating a run directory."""
    from fbv3.common.config import ConfigError
    from fbv3.common.display import absolute_path

    destination = Path(path).resolve()
    existing = destination
    while not existing.exists() and existing != existing.parent:
        existing = existing.parent
    free = shutil.disk_usage(existing).free
    detail = f"{free / 1024 ** 2:.0f} MiB available for {absolute_path(destination)}"
    if free < minimum_mb * 1024 ** 2:
        raise ConfigError(f"{detail}; at least {minimum_mb} MiB must remain before starting a scan. "
                          "Free disk space or choose another output directory. "
                          "Source builds normally need several GiB.")
    return detail


def remove_tree(path: Path, *, ignore_errors: bool = False) -> None:
    """Remove an owned temporary tree, including read-only Git objects on Windows."""
    root = Path(path).resolve()

    def retry_readonly(function, failed, excinfo):
        target = Path(failed)
        error = excinfo[1]
        if (not isinstance(error, PermissionError) or function not in (os.unlink, os.remove, os.rmdir)
                or target.is_symlink() or not target.resolve().is_relative_to(root)):
            raise error
        target.chmod(stat.S_IMODE(target.stat().st_mode) | stat.S_IWUSR)
        function(failed)

    try:
        shutil.rmtree(path, onerror=retry_readonly)
    except OSError:
        if not ignore_errors:
            raise


def atomic_text(path: Path, text: str) -> None:
    _publish(path, text, overwrite=True)


def atomic_create_text(path: Path, text: str) -> None:
    """Publish a new immutable file, raising FileExistsError on a collision."""
    _publish(path, text, overwrite=False)


def atomic_bytes(path: Path, data: bytes, *, staging_dir: Path | None = None) -> None:
    """Publish complete bytes, optionally staging outside a live corpus directory."""
    _publish(path, data, overwrite=True, staging_dir=staging_dir)


def atomic_create_bytes(path: Path, data: bytes, *, staging_dir: Path | None = None) -> None:
    """Publish immutable bytes without exposing a partial destination file."""
    _publish(path, data, overwrite=False, staging_dir=staging_dir)


def _sync_directory(path: Path) -> None:
    """Persist a published name on filesystems that support directory fsync."""
    if os.name != "posix":
        return
    try:
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    except OSError as exc:
        # A writable/searchable directory need not grant read access. Do not
        # turn an otherwise permitted atomic publication into a failure.
        if exc.errno in (errno.EACCES, errno.EINVAL, errno.ENOTSUP):
            return
        raise
    try:
        try:
            os.fsync(descriptor)
        except OSError as exc:
            if exc.errno not in (errno.EINVAL, errno.ENOTSUP):
                raise
    finally:
        os.close(descriptor)


def _publish(path: Path, content: str | bytes, *, overwrite: bool,
             staging_dir: Path | None = None) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix=".fbv3-write-", dir=staging_dir or path.parent)
    try:
        options = {"mode": "wb"} if isinstance(content, bytes) else {"mode": "w", "encoding": "utf-8", "newline": ""}
        with os.fdopen(descriptor, **options) as stream:
            try:
                previous = path.lstat()
                if overwrite and stat.S_ISREG(previous.st_mode):
                    os.fchmod(stream.fileno(), stat.S_IMODE(previous.st_mode))
            except (FileNotFoundError, AttributeError):
                pass
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        if overwrite:
            os.replace(temporary, path)
        else:
            os.link(temporary, path)
        _sync_directory(path.parent)
    finally:
        Path(temporary).unlink(missing_ok=True)
