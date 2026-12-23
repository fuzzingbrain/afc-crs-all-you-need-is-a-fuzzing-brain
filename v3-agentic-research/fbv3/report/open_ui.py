"""Open an existing local run page without starting a scan or server."""

from __future__ import annotations

from pathlib import Path
import webbrowser

from fbv3.common.config import ConfigError
from fbv3.common.display import absolute_path


def select_page(directory: Path, *, live: bool = False, detailed: bool = False) -> Path:
    root = directory.resolve()
    if not root.is_dir():
        raise ConfigError("open needs a saved run directory; unpack a report archive first")
    names = ("live.html",) if live else ("report.html",) if detailed else ("summary.html", "report.html", "live.html")
    for name in names:
        page = root / name
        if page.is_file() and not page.is_symlink():
            return page
    raise ConfigError(f"no {'live ' if live else ''}HTML page is available in {absolute_path(root)}")


def command(args) -> int:
    page = select_page(Path(args.run_dir), live=args.live, detailed=args.report)
    location = absolute_path(page)
    if args.print_path:
        print(location)
    elif webbrowser.open(page.as_uri()):
        print("Opened " + location)
    else:
        raise ConfigError("could not start a browser; open this file manually: " + location)
    return 0


def add_command(sub) -> None:
    parser = sub.add_parser("open", help="open a saved run's local HTML page in your browser")
    parser.add_argument("run_dir")
    kind = parser.add_mutually_exclusive_group()
    kind.add_argument("--live", action="store_true", help="open the live progress page")
    kind.add_argument("--report", action="store_true", help="open the detailed report")
    parser.add_argument("--print", dest="print_path", action="store_true", help="print the page path without opening a browser")
    parser.set_defaults(func=command)
