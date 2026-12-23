"""Keep exact debugger inputs outside the target's writable workspace."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import uuid
from pathlib import Path

from fbv3.common.time_limit import remaining_timeout
from fbv3.triage.triage import sha256

FORMAT = "fbv3-reach-witness-v2"
MAX_LOG = 32 * 1024 * 1024


def _regular_bytes(path: Path, maximum: int) -> bytes:
    if path.is_symlink():
        raise ValueError("debugger evidence must be a regular file")
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > maximum:
            raise ValueError("debugger evidence must be a bounded regular file")
        data = stream.read(maximum + 1)
        if len(data) > maximum:
            raise ValueError("debugger evidence exceeds its size limit")
        return data


def _directory(root: Path, category: str) -> Path:
    directory = root / category
    if root.parent.is_symlink() or root.is_symlink() or directory.is_symlink():
        raise ValueError("debugger evidence must not be a symbolic link")
    directory.mkdir(parents=True, exist_ok=True)
    return directory


def retain_text(root: Path, category: str, text: str) -> tuple[Path, str]:
    """Publish immutable debugger metadata before returning it to the model."""
    from fbv3.common.files import atomic_create_text
    if category not in ("records", "logs"):
        raise ValueError("invalid debugger evidence category")
    data = text.encode("utf-8")
    if len(data) > MAX_LOG:
        raise ValueError("debugger evidence exceeds its size limit")
    identity = hashlib.sha256(data).hexdigest()
    saved = _directory(root, category) / (identity + (".json" if category == "records" else ".log"))
    try:
        atomic_create_text(saved, text)
    except FileExistsError:
        if saved.is_symlink() or not saved.is_file() or sha256(saved) != identity:
            raise ValueError("retained debugger evidence no longer matches its content hash") from None
    return saved, identity


def read(root: Path, identity: str, *, input_path: Path, manifest: dict) -> dict:
    """Verify the exact record, log, input, source and target before citation."""
    if not isinstance(identity, str) or not re.fullmatch(r"[0-9a-f]{64}", identity):
        raise ValueError("expected a full debugger witness identity")
    record = root / "records" / (identity + ".json")
    if root.parent.is_symlink() or root.is_symlink() or record.parent.is_symlink():
        raise ValueError("saved debugger witness was modified")
    data = _regular_bytes(record, MAX_LOG)
    if hashlib.sha256(data).hexdigest() != identity:
        raise ValueError("saved debugger witness was modified")
    value = json.loads(data)
    if not isinstance(value, dict):
        raise ValueError("invalid debugger witness")
    log_id = value.get("gdb_log_sha256", "")
    source = value.get("source") or {}
    if (value.get("format") != FORMAT or not isinstance(log_id, str) or not re.fullmatch(r"[0-9a-f]{64}", log_id)
            or value.get("input_sha256") != input_path.name
            or input_path.parent.is_symlink()
            or hashlib.sha256(_regular_bytes(input_path, 8 * 1024 * 1024)).hexdigest() != input_path.name
            or value.get("binary_sha256") != manifest.get("sanitizer_sha256")
            or not manifest.get("sanitizer_runtime_sha256")
            or value.get("runtime_sha256") != manifest["sanitizer_runtime_sha256"]
            or not isinstance(source, dict) or source.get("source_content_sha256") != manifest.get("source")):
        raise ValueError("saved debugger witness belongs to different evidence")
    log = root / "logs" / (log_id + ".log")
    if log.parent.is_symlink() or hashlib.sha256(_regular_bytes(log, MAX_LOG)).hexdigest() != log_id:
        raise ValueError("saved debugger log was modified")
    return value


def copy(source: Path, destination: Path, identity: str, *, input_path: Path, manifest: dict,
         deadline=None, stopped=None) -> dict:
    """Retain a checked witness and its complete log in another evidence store."""
    from fbv3.core.context import copy_regular
    value = read(source, identity, input_path=input_path, manifest=manifest)
    for category, name in (("records", identity + ".json"), ("logs", value["gdb_log_sha256"] + ".log")):
        path = _directory(destination, category) / name
        if not path.exists():
            temporary = path.parent / (".copy-" + uuid.uuid4().hex)
            try:
                copy_regular(source / category / name, temporary, maximum=MAX_LOG, deadline=deadline, stopped=stopped)
                if sha256(temporary, deadline=deadline) != name.rsplit(".", 1)[0]:
                    raise ValueError("copied debugger evidence was modified")
                try:
                    os.link(temporary, path)
                except FileExistsError:
                    pass
            finally:
                temporary.unlink(missing_ok=True)
        if path.is_symlink() or sha256(path, deadline=deadline) != name.rsplit(".", 1)[0]:
            raise ValueError("copied debugger evidence was modified")
    return value


def stage_input(workspace: Path, source: Path, *, deadline=None, category="reach-probes") -> tuple[Path, str, int]:
    if category not in ("reach-probes", "target-runs"):
        raise ValueError("invalid execution evidence category")
    root = workspace.resolve()
    directory = root / "state" / category / "inputs"
    if (not source.resolve().is_relative_to(root) or source.is_symlink()
            or any(path.is_symlink() for path in (root / "state", directory.parent, directory))):
        raise ValueError("debugger input leaves its protected workspace")
    directory.mkdir(parents=True, exist_ok=True)
    temporary = directory / (".input-" + uuid.uuid4().hex)
    try:
        descriptor = os.open(source, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        digest, size = hashlib.sha256(), 0
        with os.fdopen(descriptor, "rb") as stream, temporary.open("xb") as output:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise ValueError("debugger input must be a regular file")
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                remaining_timeout(1, deadline)
                output.write(block)
                digest.update(block)
                size += len(block)
        identity = digest.hexdigest()
        saved = directory / identity
        remaining_timeout(1, deadline)
        try:
            os.link(temporary, saved)
        except FileExistsError:
            if saved.is_symlink() or not saved.is_file() or sha256(saved, deadline=deadline) != identity:
                raise ValueError("retained debugger input no longer matches its content hash") from None
        return saved, identity, size
    finally:
        temporary.unlink(missing_ok=True)
