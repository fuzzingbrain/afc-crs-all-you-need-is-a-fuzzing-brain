"""Compiler evidence kept beside, rather than inside, runtime bundles."""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import tempfile
from pathlib import Path

from fbv3.common.time_limit import remaining_timeout
from fbv3.common.files import atomic_text
from fbv3.common.locks import file_lock

FORMAT = "fbv3-build-evidence-v1"


def _check_binary(binary: str) -> None:
    if not binary or Path(binary).name != binary or binary in (".", "..") or "\\" in binary:
        raise ValueError("build evidence needs one executable name")


def sha256(path: Path, *, deadline=None) -> str:
    remaining_timeout(1, deadline)
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            remaining_timeout(1, deadline)
            digest.update(block)
    return digest.hexdigest()


def directory(out: Path) -> Path:
    return out.with_name(out.name + ".fbv3-build")


def _verify(root: Path, binary: str, binary_sha: str, *, deadline=None) -> dict:
    remaining_timeout(1, deadline)
    if root.is_symlink() or root.parent.is_symlink():
        raise ValueError("build evidence must not be a symbolic link")
    path = root / "manifest.json"
    if path.is_symlink():
        raise ValueError("build evidence manifest must be a regular file")
    value = json.loads(path.read_text(encoding="utf-8"))
    if (not isinstance(value, dict) or value.get("format") != FORMAT
            or value.get("binary") != binary or value.get("binary_sha256") != binary_sha):
        raise ValueError("build evidence belongs to a different executable")
    files = value.get("files")
    if not isinstance(files, dict) or "build.log" not in files or set(files) - {"build.log", "build.sh"}:
        raise ValueError("invalid build evidence file manifest")
    for name, expected in files.items():
        saved = root / name
        if saved.is_symlink() or not saved.is_file() or sha256(saved, deadline=deadline) != expected:
            raise ValueError("saved build evidence was modified: " + name)
    return value


def _publish(parent: Path, binary_sha: str, files: dict[str, str], manifest: dict, *, deadline=None) -> Path:
    remaining_timeout(1, deadline)
    if parent.is_symlink():
        raise ValueError("build evidence directory must not be a symbolic link")
    parent.mkdir(parents=True, exist_ok=True)
    destination = parent / binary_sha
    if destination.exists():
        if _verify(destination, manifest["binary"], binary_sha, deadline=deadline) != manifest:
            raise ValueError("the executable already has different build evidence")
        return destination
    staging = Path(tempfile.mkdtemp(prefix=".build-evidence-", dir=parent))
    try:
        for name, text in files.items():
            remaining_timeout(1, deadline)
            atomic_text(staging / name, text)
        atomic_text(staging / "manifest.json", json.dumps(manifest, indent=2, sort_keys=True) + "\n")
        _verify(staging, manifest["binary"], binary_sha, deadline=deadline)
        with file_lock(parent / ".write.lock", "publish build evidence", wait_s=remaining_timeout(30,deadline)):
            remaining_timeout(1, deadline)
            if destination.exists():
                if _verify(destination, manifest["binary"], binary_sha, deadline=deadline) != manifest:
                    raise ValueError("the executable already has different build evidence")
            else:
                staging.rename(destination)
        return destination
    finally:
        shutil.rmtree(staging, ignore_errors=True)


def record(out: Path, binary: str, *, log: str, recipe: str | None, image: str,
           sanitizer: str, engine: str, language: str, marker: str,
           provided_sources: dict[str, str], staged_sources: dict[str, str]) -> Path:
    """Call only after the build's injected marker passed the executable gate."""
    _check_binary(binary)
    binary_sha = sha256(out / binary)
    files = {"build.log":log, **({"build.sh":recipe} if recipe is not None else {})}
    value = {"format":FORMAT, "binary":binary, "binary_sha256":binary_sha,
             "builder_image_reference":image, "sanitizer":sanitizer, "engine":engine,
             "language":language, "compiled_marker":marker,
             "provided_sources":provided_sources, "staged_sources":staged_sources,
             "files":{name:hashlib.sha256(text.encode()).hexdigest() for name,text in files.items()}}
    return _publish(directory(out),binary_sha,files,value)


def read(out: Path, binary: str, *, binary_sha: str = "", deadline=None) -> dict | None:
    remaining_timeout(1, deadline)
    _check_binary(binary)
    if binary_sha and not re.fullmatch(r"[0-9a-f]{64}",binary_sha):
        raise ValueError("invalid build executable digest")
    parent = directory(out)
    if parent.is_symlink():
        raise ValueError("build evidence directory must not be a symbolic link")
    if not parent.exists():
        return None
    current_sha = sha256(out / binary, deadline=deadline)
    if binary_sha and current_sha != binary_sha:
        raise ValueError("the selected executable changed after its identity was recorded")
    binary_sha = current_sha
    source = parent / binary_sha
    if not source.exists():
        return None
    return {**_verify(source,binary,binary_sha,deadline=deadline),"directory":str(source)}


def copy(source_out: Path, destination_out: Path, binary: str) -> dict | None:
    """Copy only metadata that verifies against both selected executable files."""
    saved = read(source_out,binary)
    if saved is None:
        return None
    source = Path(saved.pop("directory"))
    manifest, binary_sha = saved, saved["binary_sha256"]
    if sha256(destination_out / binary) != binary_sha:
        raise ValueError("copied executable does not match its build evidence")
    files = {name:(source/name).read_bytes().decode("utf-8") for name in manifest["files"]}
    return {**manifest,"directory":str(_publish(directory(destination_out),binary_sha,files,manifest))}


def publish(out: Path, binary: str, destination: Path, *, binary_sha: str = "", deadline=None) -> dict | None:
    saved = read(out,binary,binary_sha=binary_sha,deadline=deadline)
    if saved is None:
        return None
    source = Path(saved.pop("directory"))
    files = {name:(source/name).read_bytes().decode("utf-8") for name in saved["files"]}
    return {**saved,"directory":str(_publish(destination,saved["binary_sha256"],files,saved,deadline=deadline))}


def references(saved: dict, relative_to: Path, *, deadline=None) -> dict:
    """Make a portable reference that also binds the provenance manifest."""
    source = Path(saved["directory"])
    relative = source.relative_to(relative_to)
    return {"binary_sha256": saved["binary_sha256"],
            "manifest_sha256": sha256(source / "manifest.json",deadline=deadline),
            "manifest": (relative / "manifest.json").as_posix(),
            "build_log": (relative / "build.log").as_posix(),
            "recipe": (relative / "build.sh").as_posix() if "build.sh" in saved["files"] else ""}
