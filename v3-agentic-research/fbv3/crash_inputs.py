"""Content-addressed inputs that survive interruption before crash replay."""

from __future__ import annotations

import hashlib
import json
import shutil
import uuid
from pathlib import Path


def read(path: Path) -> dict:
    try:
        value = json.loads(path.read_text())
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError):
        return {}


def write(path: Path, value: dict) -> None:
    temporary = path.with_name(path.name + "." + uuid.uuid4().hex + ".tmp")
    try:
        temporary.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n")
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def preserve(directory: Path, artifact: Path, *, source: str, lg: str, binary: str,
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
    record = read(metadata) or {"sha256": digest, "lg": lg, "binary": binary, "state": "pending", "origins": []}
    origin = {"source": source, "artifact": str(artifact), "vh_id": vh_id}
    if origin not in record["origins"]:
        record["origins"].append(origin)
    write(metadata, record)
    return saved, record


def preserve_runtime(directory: Path, *, build_out: Path, binary: str, image: str) -> dict:
    from fbv3.sandbox.workspace import copy_runtime_bundle
    from fbv3.triage import _image_ref, bundle_fingerprint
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
