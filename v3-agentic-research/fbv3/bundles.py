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
from fbv3.budget import remaining_timeout
from fbv3.config import ConfigError

MANIFEST = "bundle-manifest.json"


def _digest(stream, deadline: float | None = None) -> str:
    h = hashlib.sha256()
    while True:
        remaining_timeout(1, deadline)
        block = stream.read(1024 * 1024)
        if not block:
            break
        h.update(block)
    return h.hexdigest()


def _safe_name(name: str) -> bool:
    return (bool(name) and name != "." and posixpath.normpath(name) == name and
            not name.startswith("/") and not ntpath.splitdrive(name)[0] and
            ".." not in PurePosixPath(name).parts and "\\" not in name and "\0" not in name)


def _tree_entries(root: Path, *, deadline: float | None = None) -> list[Path]:
    entries = []
    for parent, directories, files in os.walk(root, followlinks=False):
        remaining_timeout(1, deadline)
        entries.append(Path(parent))
        entries.extend(Path(parent) / name for name in sorted(files))
        entries.extend(Path(parent) / name for name in sorted(directories) if (Path(parent) / name).is_symlink())
    return entries


def _one_finding(root: Path, summary: dict, finding_id: str, include_history: bool, *, deadline=None) -> tuple[list[Path], dict[str, bytes]]:
    finding = next((f for f in summary.get("triage", {}).get("findings", []) if f.get("id") == finding_id), None)
    directory = root / "results/findings" / finding_id
    if finding is None or not directory.is_dir() or directory.is_symlink() or directory.parent.is_symlink():
        raise ConfigError(f"unknown or missing finding {finding_id}")
    envelope = {key: summary.get(key) for key in ("run_id", "name", "project", "status", "end_reason", "elapsed_minutes", "source")}
    envelope.update(exported_findings=[finding_id],
        triage={"total": 1, "by_status": {finding["status"]: 1}, "findings": [finding]},
        confirmed_bugs=int(finding["status"] == "confirmed"), reportable_bugs=int(report.is_reportable(finding)))
    synthetic = {"result.json": (json.dumps(envelope, indent=2, ensure_ascii=False) + "\n").encode(),
        "report.md": (f"# {summary.get('name', 'FBv3')} — {finding_id}\n\n"
                      f"Status: **{finding['status']}**.\n\n"
                      f"[Finding report](results/findings/{finding_id}/report.md)\n\n"
                      "The archive includes the exact source snapshot and selected reproduction files.\n").encode()}
    from fbv3.html_report import render
    synthetic["report.html"] = render(envelope).encode()
    from fbv3.summary_ui import render as render_summary
    synthetic["summary.html"] = render_summary(envelope).encode()
    entries = [root / "results", root / "results/findings", *_tree_entries(directory, deadline=deadline)]
    if (root / "results/environment").is_dir():
        entries += _tree_entries(root / "results/environment", deadline=deadline)
    if (root / "results/tool.json").is_file():
        entries.append(root / "results/tool.json")
    if (root / "results/source.json").is_file():
        entries.append(root / "results/source.json")
    for item in finding.get("upstream_feedback", []):
        path = root / "results/feedback" / (str(item.get("id", "")) + ".json")
        if path.is_file() and path.parent == root / "results/feedback":
            entries += [path.parent, path]
    if include_history:
        for path in sorted((root / "results/history").glob("*")):
            remaining_timeout(1, deadline)
            if not path.is_dir() or path.is_symlink():
                continue
            try:
                previous = json.loads((path / "triage.json").read_text())
            except (OSError, ValueError):
                continue
            if previous.get("id") == finding_id:
                entries += [path.parent, *_tree_entries(path, deadline=deadline)]
    return list(dict.fromkeys(entries)), synthetic


def export_bundle(run_dir: Path, destination: Path | None = None, *, finding_id: str = "", include_history: bool = False,
                  require_reportable: bool = False, deadline: float | None = None) -> Path:
    remaining_timeout(1, deadline)
    if finding_id and (not _safe_name(finding_id) or "/" in finding_id or ":" in finding_id
                       or any(ord(c) < 32 or ord(c) == 127 for c in finding_id)):
        raise ConfigError("--finding needs one saved finding ID")
    root = run_dir.resolve()
    if report.pending_refresh(root):
        raise ConfigError(f"the saved report has unpublished updates; run `fbv3 recover {root}` before exporting")
    summary = report.load(root)
    if not summary or summary.get("status") == "running":
        raise ConfigError("export requires a finished run")
    if not (root / "results").is_dir() or not (root / "report.md").is_file():
        raise ConfigError("the saved results/report are missing; run `fbv3 triage RUN_DIR` first")
    if (root / "results").is_symlink():
        raise ConfigError("the results directory must not be a symbolic link")
    if include_history and not finding_id:
        raise ConfigError("--include-history is for a selected --finding; full exports already include all history")
    if require_reportable and not finding_id:
        raise ConfigError("--require-reportable needs one selected --finding")
    suffix = f"-{finding_id}-report.tar.gz" if finding_id else "-reports.tar.gz"
    dest = (destination or root.with_name(root.name + suffix)).absolute()
    if dest.exists() or dest.is_symlink():
        raise ConfigError(f"destination already exists: {dest}")
    if dest.resolve().is_relative_to(root):
        raise ConfigError("write the archive outside the run directory")
    if finding_id:
        entries, synthetic = _one_finding(root, summary, finding_id, include_history, deadline=deadline)
        if require_reportable:
            from fbv3.evidence import inspect_evidence
            evidence = inspect_evidence(root / "results/findings" / finding_id, deadline=deadline)
            if not evidence["ok"] or not evidence["reportable"]:
                from fbv3.display import absolute_path, cli_command
                from fbv3.findings import CHECK_NAMES
                blocked = evidence["blocked_by"] + [key for key, check in evidence["checks"].items() if not check["ok"]]
                detail = ", ".join(CHECK_NAMES.get(key, key.replace("_", " ")) + f" ({key})"
                                   for key in dict.fromkeys(blocked))
                raise ConfigError("finding is not ready for submission; unmet checks: " + detail
                    + ". Inspect: " + cli_command("findings", absolute_path(root), finding_id))
    else:
        entries, synthetic = [root / "result.json", root / "report.md", *_tree_entries(root / "results", deadline=deadline)], {}
        for name in ("results.sarif", "report.html", "summary.html"):
            if (root / name).is_file():
                entries.append(root / name)
    dest.parent.mkdir(parents=True, exist_ok=True)
    manifest = {"format": "fbv3-report-bundle-v1", "run_id": summary.get("run_id", ""), "files": {}}
    fd, temporary = tempfile.mkstemp(prefix=".fbv3-export-", dir=dest.parent)
    os.close(fd)
    try:
        with tarfile.open(temporary, "w:gz", dereference=False) as archive:
            for name, data in sorted(synthetic.items()):
                remaining_timeout(1, deadline)
                info = tarfile.TarInfo(name)
                info.size, info.mode = len(data), 0o644
                archive.addfile(info, io.BytesIO(data))
                manifest["files"][name] = {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}
            for path in sorted(entries):
                remaining_timeout(1, deadline)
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
                        digest = _digest(stream, deadline)
                        stream.seek(0)
                        info = archive.gettarinfo(str(path), arcname=name)
                        # Do not encode inode-based hardlinks: each member has its own checksum.
                        info.type, info.linkname = tarfile.REGTYPE, ""
                        info.size = path.stat().st_size
                        archive.addfile(info, _DeadlineReader(stream, deadline))
                    manifest["files"][name] = {"sha256": digest, "size": info.size}
                else:
                    raise ConfigError(f"missing or unsupported archive file: {path}")
            data = (json.dumps(manifest, indent=2) + "\n").encode()
            info = tarfile.TarInfo(MANIFEST)
            info.size, info.mode = len(data), 0o644
            archive.addfile(info, io.BytesIO(data))
        verify_bundle(Path(temporary), deadline=deadline)
        # Publish only a complete, verified archive, and never replace another export.
        os.link(temporary, dest)
    except (OSError, tarfile.TarError, ValueError) as exc:
        raise ConfigError(f"could not export bundle: {exc}") from exc
    finally:
        Path(temporary).unlink(missing_ok=True)
    return dest


class _DeadlineReader:
    def __init__(self, stream, deadline):
        self.stream, self.deadline = stream, deadline

    def read(self, size=-1):
        remaining_timeout(1, self.deadline)
        return self.stream.read(size)


def verify_bundle(path: Path, *, deadline: float | None = None) -> dict:
    actual, manifest = {}, None
    remaining_timeout(1, deadline)
    try:
        with tarfile.open(path, "r|gz") as archive:
            for member in archive:
                remaining_timeout(1, deadline)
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
                    actual[name] = {"sha256": _digest(archive.extractfile(member), deadline), "size": member.size}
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
            remaining_timeout(1, deadline)
            if any(parent.as_posix() in links for parent in PurePosixPath(name).parents):
                raise ConfigError(f"archive member is nested under a symlink: {name}")
        for name in links:
            target = posixpath.normpath(posixpath.join(posixpath.dirname(name), actual[name]["symlink"]))
            if target not in actual or target in links or any(p.as_posix() in links for p in PurePosixPath(target).parents):
                raise ConfigError(f"archive symlink target is missing or indirect: {name}")
        return {"ok": True, "run_id": manifest.get("run_id", ""), "files": len(actual)}
    except (OSError, tarfile.TarError, ValueError, TypeError) as exc:
        raise ConfigError(f"cannot verify bundle {path}: {exc}") from exc
