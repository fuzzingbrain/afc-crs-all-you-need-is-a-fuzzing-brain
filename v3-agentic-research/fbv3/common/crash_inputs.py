"""Content-addressed inputs that survive interruption before crash replay."""

from __future__ import annotations

import errno
import hashlib
import json
import ntpath
import os
import shutil
import uuid
from pathlib import Path


def read(path: Path) -> dict:
    try:
        value = json.loads(path.read_text())
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError):
        return {}


def version_dir(run_dir: Path, harness) -> Path:
    """Where the raw crash inputs and the runtime of one harness version are kept."""
    return Path(run_dir) / "results/raw-crashes" / f"{harness.name}-v{harness.used.number}"


def write(path: Path, value: dict) -> None:
    temporary = path.with_name(path.name + "." + uuid.uuid4().hex + ".tmp")
    try:
        temporary.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n")
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def preserve(directory: Path, artifact: Path, *, source: str, harness: str, binary: str,
             vh_id: str | None = None) -> tuple[Path, dict]:
    directory.mkdir(parents=True, exist_ok=True)
    if artifact.is_symlink():
        raise ValueError("a crash input must not be a symbolic link")
    with artifact.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
        saved = directory / (digest + ".bin")
        if saved.is_symlink():
            raise ValueError("a saved crash input must not be a symbolic link")
        stream.seek(0)
        if not saved.exists():
            temporary = saved.with_name(saved.name + "." + uuid.uuid4().hex + ".tmp")
            try:
                with temporary.open("xb") as destination:
                    shutil.copyfileobj(stream, destination)
                temporary.replace(saved)
            finally:
                temporary.unlink(missing_ok=True)
        with saved.open("rb") as existing:
            if hashlib.file_digest(existing, "sha256").hexdigest() != digest:
                raise ValueError("saved raw crash input no longer matches its content hash")
    metadata = saved.with_suffix(".json")
    record = read(metadata) or {"sha256": digest, "harness": harness, "binary": binary, "state": "pending", "origins": []}
    origin = {"source": source, "artifact": str(artifact), "vh_id": vh_id}
    if origin not in record["origins"]:
        record["origins"].append(origin)
        write(metadata, record)
    return saved, record


def defer_directory(directory: Path, artifacts: Path, *, source: str, harness: str,
                    binary: str, excluded: set[str], prefixes: tuple[str, ...]) -> dict | None:
    """Retain a stopped fuzzer's unimported files with one directory move.

    These are original, not yet content-addressed inputs. The batch is inside
    the report tree, so export hashes its bytes even before collection.
    """
    if not artifacts.is_dir() or artifacts.is_symlink():
        return None
    entries = []
    for item in os.scandir(artifacts):
        if (not item.is_file(follow_symlinks=False) or "\\" in item.name
                or ntpath.splitdrive(item.name)[0]):
            raise ValueError(f"unsupported fuzzer artifact: {item.name}")
        if item.name.startswith(prefixes) and item.name not in excluded:
            entries.append({"name": item.name, "size": item.stat(follow_symlinks=False).st_size})
    if not entries:
        return None
    batch = directory / "deferred" / uuid.uuid4().hex
    batch.mkdir(parents=True)
    record = {"format": "fbv3-deferred-crashes-v1", "source": source, "harness": harness,
              "binary": binary, "original_directory": str(artifacts),
              "entries": sorted(entries, key=lambda item: item["name"]), "imported": 0,
              "state": "preparing"}
    write(batch / "batch.json", record)
    destination = batch / "inputs"
    try:
        artifacts.rename(destination)
    except OSError as exc:
        if exc.errno != errno.EXDEV:
            raise
        # Publish a cross-filesystem copy only after it is complete. An
        # interrupted copy must not look like a retained input directory.
        temporary = batch / "copying"
        shutil.copytree(artifacts, temporary)
        temporary.rename(destination)
        shutil.rmtree(artifacts)
    record["state"] = "retained"
    write(batch / "batch.json", record)
    try:
        artifacts.symlink_to(os.path.relpath(destination, artifacts.parent), target_is_directory=True)
    except OSError:
        artifacts.mkdir(exist_ok=True)
    return record


def deferred_batches(directory: Path):
    """Yield validated indexes for original inputs not imported yet."""
    root = directory.resolve()
    for index in sorted((directory / "deferred").glob("*/batch.json")):
        payload = index.parent / "inputs"
        if index.is_symlink() or not index.resolve().is_relative_to(root):
            raise ValueError(f"invalid deferred crash batch: {index}")
        value = read(index)
        if not payload.exists() and value.get("state") == "preparing":
            continue  # Interrupted before the directory move.
        entries, imported = value.get("entries"), value.get("imported")
        if (index.is_symlink() or not payload.is_dir() or payload.is_symlink()
                or not payload.resolve().is_relative_to(root)
                or value.get("format") != "fbv3-deferred-crashes-v1"
                or value.get("state") not in {"preparing", "retained"}
                or not isinstance(entries, list) or type(imported) is not int
                or not 0 <= imported <= len(entries)
                or any(not isinstance(item, dict) or not isinstance(item.get("name"), str)
                       or Path(item["name"]).name != item["name"] or item["name"] in {"", ".", ".."}
                       or "\\" in item["name"] or "\0" in item["name"] or ntpath.splitdrive(item["name"])[0]
                       or type(item.get("size")) is not int or item["size"] < 0
                       for item in entries)):
            raise ValueError(f"invalid deferred crash batch: {index}")
        yield index, value


def deferred_count(directory: Path) -> int:
    return sum(len(value["entries"]) - value["imported"] for _, value in deferred_batches(directory))


def import_deferred(directory: Path, *, harness: str, binary: str, deadline=None, stopped=None,
                    on_progress=None) -> int:
    """Content-address retained batches incrementally within the caller's budget."""
    from fbv3.common.time_limit import remaining_timeout
    imported = 0
    batches = list(deferred_batches(directory))
    total = sum(len(record["entries"]) - record["imported"] for _, record in batches)
    last_progress = None
    def publish_progress():
        nonlocal last_progress
        if on_progress is not None and imported != last_progress:
            on_progress({"phase":"import", "imported":imported, "total":total, "remaining":total-imported})
            last_progress = imported
    publish_progress()
    for index, record in batches:
        if record.get("harness") != harness or record.get("binary") != binary or not isinstance(record.get("source"), str):
            raise ValueError(f"deferred crash batch belongs to another target: {index}")
        before = record["imported"]
        payload = (index.parent / "inputs").resolve()
        try:
            while record["imported"] < len(record["entries"]):
                remaining_timeout(1, deadline, stopped)
                item = record["entries"][record["imported"]]
                artifact = payload / item["name"]
                if (artifact.is_symlink() or not artifact.is_file() or not artifact.resolve().is_relative_to(payload)
                        or artifact.stat().st_size != item["size"]):
                    raise ValueError(f"deferred crash input changed: {artifact}")
                preserve(directory, artifact, source=record["source"], harness=harness, binary=binary)
                record["imported"] += 1
                imported += 1
                if (record["imported"] - before) % 64 == 0:
                    write(index, record)
                    publish_progress()
        finally:
            if record["imported"] != before:
                write(index, record)
                publish_progress()
    return imported


def preserve_runtime(directory: Path, *, build_out: Path, binary: str, image: str) -> dict:
    from fbv3.common.sandbox.workspace import copy_runtime_bundle
    from fbv3.triage.triage import _image_ref, bundle_fingerprint
    manifest = directory / "runtime.json"
    existing = read(manifest)
    if existing:
        return existing
    directory.mkdir(parents=True, exist_ok=True)
    copy_runtime_bundle(build_out, directory / "runtime", binary)
    result = {"binary": binary, "runner": _image_ref(image),
              "runtime_sha256": bundle_fingerprint(directory / "runtime")}
    write(manifest, result)
    return result
