"""Read an exported report without requiring its original run database."""

from __future__ import annotations

import json
import tarfile
import time
from pathlib import Path

from fbv3 import report
from fbv3.budget import remaining_timeout
from fbv3.config import ConfigError


def archive_summary(path: Path, *, deadline=None) -> dict:
    """Verify a report and give its displayed artifacts stable archive paths."""
    from fbv3.bundles import verify_bundle
    path = path.resolve()
    verify_bundle(path, deadline=deadline)
    values = {}
    try:
        with tarfile.open(path, "r|gz") as archive:
            for item in archive:
                remaining_timeout(1, deadline)
                if item.name not in ("result.json", "results/tool.json"):
                    continue
                if not item.isfile():
                    raise ValueError(f"saved {item.name} is not a regular file")
                with archive.extractfile(item) as source:
                    parts = []
                    while block := source.read(1024 * 1024):
                        remaining_timeout(1, deadline)
                        parts.append(block)
                values[item.name] = json.loads(b"".join(parts))
        summary = values.get("result.json")
        if not isinstance(summary, dict):
            raise ValueError("report summary is missing or is not an object")
        tool = summary.get("tool") or values.get("results/tool.json") or {}
        return {**summary, "tool": tool if isinstance(tool, dict) else {},
                "run_dir": str(path), "archive_path": str(path)}
    except (OSError, ValueError, tarfile.TarError) as exc:
        raise ConfigError(f"cannot read report archive {path}: {exc}") from exc


def archive_view(path: Path, args) -> int:
    from fbv3.bundles import verify_bundle
    from fbv3.cli import _budget_seconds
    from fbv3.unpack import unpack
    deadline = time.monotonic() + _budget_seconds(args.budget)
    if not args.json and (args.html or args.write):
        result = unpack(path, budget=args.budget)
        name = "report.html" if args.html else "report.md"
        selected = Path(result["directory"]) / name
        if not selected.is_file():
            if args.html:
                from fbv3.html_report import write
                selected = write(report.load(Path(result["directory"])), Path(result["directory"]))
            else:
                raise ConfigError(f"the verified archive has no {name}")
        from fbv3.display import absolute_path
        print(f"wrote {absolute_path(selected)}")
        return 0
    wanted = "result.json" if args.json or not args.report else "report.md"
    if wanted == "result.json":
        summary = archive_summary(path, deadline=deadline)
        print(json.dumps(summary, indent=2, ensure_ascii=False) if args.json else report.render(summary))
        return 0
    verify_bundle(path, deadline=deadline)
    try:
        with tarfile.open(path, "r|gz") as archive:
            for item in archive:
                remaining_timeout(1, deadline)
                if item.name != wanted:
                    continue
                if not item.isfile():
                    raise ConfigError(f"saved {wanted} is not a regular file")
                with archive.extractfile(item) as source:
                    parts = []
                    while block := source.read(1024 * 1024):
                        remaining_timeout(1, deadline)
                        parts.append(block)
                value = b"".join(parts).decode("utf-8")
                print(value, end="" if value.endswith("\n") else "\n")
                return 0
    except (OSError, ValueError, tarfile.TarError) as exc:
        raise ConfigError(f"cannot read report archive {path}: {exc}") from exc
    raise ConfigError(f"the verified archive has no {wanted}")
