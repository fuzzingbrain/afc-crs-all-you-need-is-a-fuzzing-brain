"""A synchronized engine corpus that preserves excluded inputs as evidence."""
from __future__ import annotations

import errno
import hashlib
import os
import stat
import tempfile
from pathlib import Path

from fbv3.common.time_limit import remaining_timeout
from fbv3.core.fuzz.corpus_selection import file_stamp


class FilteredCorpus:
    def __init__(self, campaign: Path, excluded: set[str], *, deadline=None, stopped=None):
        self.original = campaign / "corpus"
        self.path = campaign / "fuzzer-inputs"
        self.path.mkdir()
        self.excluded = set(excluded)
        self.seen: dict[Path, tuple[list[int], str, bool]] = {}
        self.deadline, self.stopped = deadline, stopped

    def _check(self):
        remaining_timeout(1, self.deadline, self.stopped)

    def _transfer(self, source, destination, excluded):
        for path in source.iterdir():
            self._check()
            try:
                info = path.lstat()
                if not stat.S_ISREG(info.st_mode):
                    continue
                stamp = file_stamp(info)
                previous = self.seen.get(path)
                if previous and previous[0] == stamp and previous[2]:
                    continue
                descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
                with os.fdopen(descriptor, "rb") as stream:
                    before = os.fstat(stream.fileno())
                    if not stat.S_ISREG(before.st_mode):
                        continue
                    fd, temporary = tempfile.mkstemp(prefix=".fbv3-jvm-seed-", dir=self.path.parent)
                    try:
                        sha, sha1 = hashlib.sha256(), hashlib.sha1()
                        with os.fdopen(fd, "wb") as output:
                            for block in iter(lambda: stream.read(1024 * 1024), b""):
                                self._check()
                                sha.update(block)
                                sha1.update(block)
                                output.write(block)
                        identity = sha.hexdigest()
                        if identity not in excluded:
                            target = destination / ("import-" + identity)
                            matches = False
                            if target.is_file() and not target.is_symlink():
                                with target.open("rb") as existing:
                                    matches = hashlib.file_digest(existing, "sha256").hexdigest() == identity
                            if not matches:
                                os.chmod(temporary, 0o644)
                                os.replace(temporary, target)
                            self.seen[target] = (file_stamp(target.stat()), identity, True)
                        after = os.fstat(stream.fileno())
                        if file_stamp(before) == file_stamp(after):
                            addressed = path.name in (sha1.hexdigest(), identity, "import-" + identity)
                            self.seen[path] = (file_stamp(after), identity, addressed)
                    finally:
                        Path(temporary).unlink(missing_ok=True)
            except (FileNotFoundError, IsADirectoryError):
                continue
            except OSError as exc:
                if exc.errno != errno.ELOOP:
                    raise

    def sync(self):
        # Publish newly generated inputs before admitting later model seeds.
        self._transfer(self.path, self.original, set())
        self._transfer(self.original, self.path, self.excluded)

    def exclude(self, identity):
        """Called only after the owned engine has stopped."""
        self.excluded.add(identity)
        self.sync()
        for path in self.path.iterdir():
            self._check()
            try:
                if path.is_file() and not path.is_symlink():
                    with path.open("rb") as stream:
                        sha = hashlib.file_digest(stream, "sha256").hexdigest()
                    if sha in self.excluded:
                        path.unlink()
                        self.seen.pop(path, None)
            except FileNotFoundError:
                pass
