"""Verify and unpack a portable report without executing its contents."""

from __future__ import annotations

import json
import time
from pathlib import Path

from fbv3.bundles import verify_bundle
from fbv3.config import ConfigError
from fbv3.replay import _extract


def unpack(archive: Path, destination: Path | None = None, *, budget: float = 20) -> dict:
    from fbv3.cli import _budget_seconds
    deadline = time.monotonic() + _budget_seconds(budget)
    source = archive.resolve()
    if not source.is_file():
        raise ConfigError(f"report archive does not exist: {source}")
    name = source.name.removesuffix(".tar.gz")
    output = (destination or source.with_name(name + "-extracted")).absolute()
    if output.exists() or output.is_symlink():
        raise ConfigError(f"unpack destination already exists: {output}")
    checked = verify_bundle(source, deadline=deadline)
    _extract(source, output, deadline=deadline)
    return {**checked, "archive": str(source), "directory": str(output.resolve()),
            "report": str(output.resolve() / "report.html") if (output / "report.html").is_file() else str(output.resolve() / "report.md")}


def command(args) -> int:
    result = unpack(Path(args.archive), Path(args.output) if args.output else None, budget=args.budget)
    print(json.dumps(result, indent=2) if args.json else
          f"Verified and unpacked {result['files']} entries to {result['directory']}\nReport: {result['report']}")
    return 0


def add_command(sub) -> None:
    parser = sub.add_parser("unpack", help="verify and safely unpack a report archive without executing it")
    parser.add_argument("archive")
    parser.add_argument("-o", "--output", help="new destination directory")
    parser.add_argument("--budget", type=float, default=20, metavar="MINUTES")
    parser.add_argument("--json", action="store_true")
    parser.set_defaults(func=command)
