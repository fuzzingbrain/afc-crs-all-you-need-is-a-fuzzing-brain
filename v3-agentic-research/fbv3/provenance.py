"""Identify the exact FBv3 implementation and Python environment behind a run."""

from __future__ import annotations

import hashlib
import importlib.metadata
import platform
import sys
from functools import lru_cache
from pathlib import Path


def record_source(run_dir: Path, source: Path, *, requested_revision: str = "", recovered: bool = False,
                  deadline=None, stopped=None) -> dict:
    import json
    from fbv3.files import atomic_text
    from fbv3.source import git_metadata
    path = Path(run_dir) / "results/source.json"
    if path.is_file():
        return json.loads(path.read_text(encoding="utf-8"))
    info = {**git_metadata(source, deadline=deadline, stopped=stopped),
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
