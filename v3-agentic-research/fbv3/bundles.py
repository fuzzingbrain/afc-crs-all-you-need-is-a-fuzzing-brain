"""Portable report archives with checksums and safe, offline verification."""

from __future__ import annotations

import hashlib
import io
import json
import ntpath
import os
import posixpath
import tarfile
import tempfile
from pathlib import Path, PurePosixPath

from fbv3 import report
from fbv3.config import ConfigError

MANIFEST = "bundle-manifest.json"


def _digest(stream) -> str:
    h = hashlib.sha256()
    while block := stream.read(1024 * 1024):
        h.update(block)
    return h.hexdigest()


def _safe_name(name: str) -> bool:
    return (bool(name) and name != "." and posixpath.normpath(name) == name and
            not name.startswith("/") and not ntpath.splitdrive(name)[0] and
            ".." not in PurePosixPath(name).parts and "\\" not in name)


def export_bundle(run_dir: Path, destination: Path | None = None) -> Path:
    root = run_dir.resolve()
    summary = report.load(root)
    if not summary or summary.get("status") == "running":
        raise ConfigError("export requires a finished run")
    if not (root / "results").is_dir() or not (root / "report.md").is_file():
        raise ConfigError("the saved results/report are missing; run `fbv3 triage RUN_DIR` first")
    if (root / "results").is_symlink():
        raise ConfigError("the results directory must not be a symbolic link")
    dest = (destination or root.with_name(root.name + "-reports.tar.gz")).absolute()
    if dest.exists() or dest.is_symlink():
        raise ConfigError(f"destination already exists: {dest}")
    if dest.resolve().is_relative_to(root):
        raise ConfigError("write the archive outside the run directory")
    dest.parent.mkdir(parents=True, exist_ok=True)
    entries = [root / "result.json", root / "report.md"]
    if (root / "results.sarif").is_file():
        entries.append(root / "results.sarif")
    for parent, directories, files in os.walk(root / "results", followlinks=False):
        entries.append(Path(parent))
        entries.extend(Path(parent) / name for name in sorted(files))
        entries.extend(Path(parent) / name for name in sorted(directories) if (Path(parent) / name).is_symlink())
    manifest = {"format": "fbv3-report-bundle-v1", "run_id": summary.get("run_id", ""), "files": {}}
    fd, temporary = tempfile.mkstemp(prefix=".fbv3-export-", dir=dest.parent)
    os.close(fd)
    try:
        with tarfile.open(temporary, "w:gz", dereference=False) as archive:
            for path in sorted(entries):
                name = path.relative_to(root).as_posix()
                if path.is_symlink():
                    resolved = path.resolve(strict=True)
                    if not resolved.is_relative_to(root / "results"):
                        raise ConfigError(f"archive symlink leaves results: {name}")
                    target = os.path.relpath(resolved, path.parent)
                    info = archive.gettarinfo(str(path), arcname=name)
                    info.linkname = target
                    archive.addfile(info)
                    manifest["files"][name] = {"symlink": target}
                elif path.is_dir():
                    archive.addfile(archive.gettarinfo(str(path), arcname=name))
                    manifest["files"][name] = {"directory": True}
                elif path.is_file():
                    with path.open("rb") as stream:
                        digest = _digest(stream)
                        stream.seek(0)
                        info = archive.gettarinfo(str(path), arcname=name)
                        # Do not encode inode-based hardlinks: each member has its own checksum.
                        info.type, info.linkname = tarfile.REGTYPE, ""
                        info.size = path.stat().st_size
                        archive.addfile(info, stream)
                    manifest["files"][name] = {"sha256": digest, "size": info.size}
                else:
                    raise ConfigError(f"missing or unsupported archive file: {path}")
            data = (json.dumps(manifest, indent=2) + "\n").encode()
            info = tarfile.TarInfo(MANIFEST)
            info.size, info.mode = len(data), 0o644
            archive.addfile(info, io.BytesIO(data))
        verify_bundle(Path(temporary))
        # Publish only a complete, verified archive, and never replace another export.
        os.link(temporary, dest)
    except (OSError, tarfile.TarError, ValueError) as exc:
        raise ConfigError(f"could not export bundle: {exc}") from exc
    finally:
        Path(temporary).unlink(missing_ok=True)
    return dest


def verify_bundle(path: Path) -> dict:
    actual, manifest = {}, None
    try:
        with tarfile.open(path, "r|gz") as archive:
            for member in archive:
                name = member.name
                if not _safe_name(name) or name in actual or (name == MANIFEST and manifest is not None):
                    raise ConfigError(f"unsafe or repeated archive entry: {name}")
                if name == MANIFEST:
                    if not member.isfile() or member.size > 32 * 1024 * 1024:
                        raise ConfigError("invalid bundle manifest")
                    manifest = json.load(archive.extractfile(member))
                elif member.isdir():
                    actual[name] = {"directory": True}
                elif member.isfile():
                    actual[name] = {"sha256": _digest(archive.extractfile(member)), "size": member.size}
                elif member.issym():
                    target = member.linkname
                    resolved = posixpath.normpath(posixpath.join(posixpath.dirname(name), target))
                    if target.startswith("/") or not _safe_name(resolved) or "\\" in target:
                        raise ConfigError(f"unsafe archive symlink: {name}")
                    actual[name] = {"symlink": target}
                else:
                    raise ConfigError(f"unsupported archive entry: {name}")
        if not isinstance(manifest, dict) or manifest.get("format") != "fbv3-report-bundle-v1":
            raise ConfigError("missing or unsupported bundle manifest")
        if manifest.get("files") != actual:
            raise ConfigError("archive contents do not match the SHA-256 manifest")
        # A symlink may not turn another member's parent into a path outside the archive.
        links = {name for name, value in actual.items() if "symlink" in value}
        for name in actual:
            if any(parent.as_posix() in links for parent in PurePosixPath(name).parents):
                raise ConfigError(f"archive member is nested under a symlink: {name}")
        for name in links:
            target = posixpath.normpath(posixpath.join(posixpath.dirname(name), actual[name]["symlink"]))
            if target not in actual or target in links or any(p.as_posix() in links for p in PurePosixPath(target).parents):
                raise ConfigError(f"archive symlink target is missing or indirect: {name}")
        return {"ok": True, "run_id": manifest.get("run_id", ""), "files": len(actual)}
    except (OSError, tarfile.TarError, ValueError, TypeError) as exc:
        raise ConfigError(f"cannot verify bundle {path}: {exc}") from exc
