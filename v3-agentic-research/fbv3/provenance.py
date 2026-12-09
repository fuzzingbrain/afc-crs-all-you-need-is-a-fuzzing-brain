"""Identify the exact FBv3 implementation and Python environment behind a run."""

from __future__ import annotations

import hashlib
import importlib.metadata
import platform
import sys
from functools import lru_cache
from pathlib import Path


def source_fingerprint(source: Path, *, deadline=None, stopped=None) -> str:
    """Content identity of the source tree, independent of Git administration."""
    import json
    import os
    import stat
    from fbv3.budget import remaining_timeout
    digest = hashlib.sha256()
    root = Path(source).resolve()
    for parent, directories, files in os.walk(root, followlinks=False):
        directories[:] = sorted(name for name in directories if name != ".git")
        for name in sorted([*directories, *files]):
            if name == ".git":
                continue
            remaining_timeout(1, deadline, stopped)
            path = Path(parent) / name
            relative = path.relative_to(root).as_posix()
            if path.is_symlink():
                item = (relative, "symlink", str(path.readlink()))
            elif path.is_file():
                content = hashlib.sha256()
                with path.open("rb") as stream:
                    while chunk := stream.read(1024 * 1024):
                        remaining_timeout(1, deadline, stopped)
                        content.update(chunk)
                item = (relative, "file", bool(path.stat().st_mode & stat.S_IXUSR), content.hexdigest())
            else:
                item = (relative, "directory")
            digest.update(json.dumps(item, separators=(",", ":")).encode() + b"\n")
    return digest.hexdigest()


def record_source(run_dir: Path, source: Path, *, requested_revision: str = "", recovered: bool = False,
                  deadline=None, stopped=None) -> dict:
    import json
    from fbv3.files import atomic_text
    from fbv3.source import dependency_metadata, git_metadata, missing_submodules
    path = Path(run_dir) / "results/source.json"
    if path.is_file():
        return json.loads(path.read_text(encoding="utf-8"))
    dependencies = dependency_metadata(source, deadline=deadline, stopped=stopped)
    info = {**git_metadata(source, deadline=deadline, stopped=stopped),
            "source_dependencies": dependencies,
            "missing_submodules": missing_submodules(source, dependencies=dependencies, deadline=deadline, stopped=stopped),
            "source_content_sha256": source_fingerprint(source, deadline=deadline, stopped=stopped),
            "requested_revision": requested_revision,
            "recorded_from": "saved_source_after_run" if recovered else "initial_source_snapshot"}
    atomic_text(path, json.dumps(info, indent=2, ensure_ascii=False) + "\n")
    return info


def package_version(name: str) -> str:
    try:
        return importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        return "uninstalled"


@lru_cache(maxsize=1)
def runtime_info() -> dict:
    root = Path(__file__).resolve().parent
    digest = hashlib.sha256()
    for path in sorted(root.rglob("*.py")):
        relative = path.relative_to(root).as_posix().encode()
        digest.update(len(relative).to_bytes(4, "big"))
        digest.update(relative)
        content = path.read_bytes()
        digest.update(len(content).to_bytes(8, "big"))
        digest.update(content)
    return {"name": "FBv3", "version": package_version("fbv3"), "code_sha256": digest.hexdigest(),
            "python": platform.python_version(), "platform": sys.platform, "machine": platform.machine(),
            "dependencies": {name: package_version(name) for name in ("fastmcp", "PyYAML")}}


def command(args) -> int:
    import json
    info = runtime_info()
    print(json.dumps(info, indent=2) if args.json else
          f"FBv3 {info['version']} ({info['code_sha256'][:12]})\nPython {info['python']} on {info['platform']}/{info['machine']}")
    return 0
