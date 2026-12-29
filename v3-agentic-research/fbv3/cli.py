"""Scan C/C++ or Java source and preserve independently verified bug reports.

Start with a repository URL or a local source directory:

    fbv3 scan https://github.com/zserge/jsmn.git --language c --backend claude --time-limit 20m -o runs/first-scan

Follow the work, inspect the findings, and deliver the evidence:

    fbv3 watch runs/first-scan --live
    fbv3 open runs/first-scan
    fbv3 findings runs/first-scan
    fbv3 export runs/first-scan -o first-scan.tar.gz

`fbv3 setup` prepares the machine, `fbv3 doctor` checks it.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from fbv3.common import resources, settings
from fbv3.common.config import (
    BACKEND_CHOICES,
    ConfigError,
    ENGINES,
    LANGUAGES,
    LOCAL_MODEL_URL,
    MODES,
    SANITIZERS,
    STAGES,
    backend_choice,
)
from fbv3.llm.access import API_KEY_ENV

EXAMPLES = """\
examples:
  # scan a source repository: FBv3 chooses what to explore
  fbv3 scan https://github.com/zserge/jsmn.git --language c --backend claude --time-limit 20m -o runs/first-scan

  # use a local checkout and explore one entry function yourself
  fbv3 scan ./my-library --language cpp --lg-entry parse_document --backend codex --time-limit 2h

  # a Java project on a local model
  fbv3 scan ./my-java-library --language jvm --backend local --time-limit 2h

  # an OSS-Fuzz project, with at most two LGs
  fbv3 scan --project zlib --image gcr.io/oss-fuzz/zlib --language c --max-lgs 2 --backend claude,codex --time-limit 2h

  # a fuzz target that exists already
  fbv3 scan --project binutils --image gcr.io/oss-fuzz/binutils --language c --src binutils-gdb \\
      --prebuilt out/address --coverage-build out/coverage --binary fuzz_disassemble \\
      --harness fuzz_disassemble.c --backend local --time-limit 1h

  # a model of a cloud API, for at most 20 US dollars; its key is in FBV3_API_KEY
  fbv3 scan ./my-library --language cpp --backend api --api-model claude-opus-5-6 --cost-limit 20 --time-limit 2h

  # check everything and print the final settings, without starting
  fbv3 scan ./my-library --language cpp --backend claude --time-limit 2h --check-only

Two are required, unless the task file sets them:
  --language  c, cpp or jvm
  --backend   claude, codex, claude,codex (both), local, claude-local (Claude Code with the local model),
              or api (a Claude or OpenAI model, paid by use);
              a scan never uses a model that is not named here

A task file is a JSON object with the same names: {"source": "./my-library", "language": "cpp", "time_limit": "2h"}.
"""


def _dollars(value: str) -> float:
    try:
        amount = float(value)
    except ValueError:
        amount = 0
    if not 0 < amount < float("inf"):
        raise argparse.ArgumentTypeError(f"{value!r} is not an amount in US dollars above 0")
    return amount


def add_model_args(parser) -> None:
    group = parser.add_argument_group("the model")
    group.add_argument("--backend", type=backend_choice, choices=BACKEND_CHOICES,
                       help="the model every agent runs on; nothing else is ever used (claude,codex shares the work between both)")
    group.add_argument("--local-url", metavar="URL", help=f"API of the local model (default {LOCAL_MODEL_URL}); means --backend local")
    group.add_argument("--local-model", metavar="ID", help="the loaded model to use (default: the only one loaded); means --backend local")
    group.add_argument("--api-model", metavar="NAME", help="a paid cloud model, claude-... or gpt-..., always asked with prompt caching; "
                       f"means --backend api. Its key is read from {API_KEY_ENV}")
    group.add_argument("--cost-limit", type=_dollars, metavar="USD", help="with a cloud API: stop every agent after this many "
                       "US dollars; fuzzing goes on until the time limit")
    group.add_argument("--daybreak", action="store_true", help="ask for OpenAI's Daybreak, with Codex or a gpt-... model of the cloud API "
                       "(your account, or the project of the API key, needs approved access)")
    group.add_argument("--max-agents", type=int, metavar="N", help="agents that work at the same time (default 10; 1 on a local model)")


def add_time_limit(parser, help: str) -> None:
    parser.add_argument("--time-limit", metavar="TIME", help=help + ", such as 90m or 2h")


def _add_scan_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("source", nargs="?", help="source directory, HTTPS Git repository, or task file (.json)")
    g = p.add_argument_group("the project")
    g.add_argument("--language", choices=LANGUAGES, help="language of the project (cpp is c++, java is jvm)")
    g.add_argument("--project", metavar="NAME", help="project name (default: the name of the source)")
    g.add_argument("--revision", metavar="REV", help="branch, tag, or commit of the repository")
    g.add_argument("--submodule", action="append", metavar="PATH=HTTPS_URL",
                   help="also fetch this Git submodule at its pinned commit (repeatable)")
    g.add_argument("--image", help="an image of the project with /src and build.sh, such as its OSS-Fuzz image "
                                   "(default: the build agent chooses what to build on)")
    g = p.add_argument_group("what to fuzz")
    g.add_argument("--lg-entry", action="append", metavar="FN", help="explore this entry function (repeatable; default: FBv3 chooses)")
    g.add_argument("--max-lgs", type=int, metavar="N", help="the most LGs FBv3 chooses (default 2)")
    g.add_argument("--corpus", action="append", metavar="DIR", help="directory with inputs to start from (repeatable)")
    g = p.add_argument_group("a fuzz target that exists already")
    g.add_argument("--prebuilt", metavar="DIR", help="directory of the fuzz target built with a sanitizer")
    g.add_argument("--binary", metavar="NAME", help="file name of the fuzz target in --prebuilt")
    g.add_argument("--coverage-build", metavar="DIR", help="directory of the coverage build of the same target")
    g.add_argument("--harness", action="append", metavar="FILE", help="source file of the target's harness (repeatable)")
    g.add_argument("--src", metavar="DIR", help="the source tree the target was built from")
    g.add_argument("--runner-image", metavar="IMAGE", help="image the target runs in (default: --image, or the one for the language)")
    g = p.add_argument_group("how much")
    add_time_limit(g, "limit for the whole scan (default: 30 minutes of fuzzing per harness)")
    g.add_argument("--stage", action="append", choices=STAGES, help="run only these stages (repeatable)")
    g.add_argument("--mode", choices=MODES, help="normal: an agent writes the corpus, then only fuzzing; medium: also breaker; directed: also agents that look for bugs (default)")
    g.add_argument("--sanitizer", choices=SANITIZERS, help="the build that is fuzzed (default address)")
    g.add_argument("--engine", choices=ENGINES, help="the fuzzing engine (default libfuzzer)")
    add_model_args(p)
    p.add_argument("-o", "--output", metavar="DIR", help="new run directory (default runs/<project>-<time>)")
    p.add_argument("--check-only", action="store_true", help="check everything, print the final settings, and start nothing")


def task_from_args(args):
    """The Task of the command line, or of a task file the command line overrides."""
    source = args.source or ""
    chosen = {}
    if source.endswith(".json") and not source.startswith("https://") and not Path(source).is_dir():
        chosen, source = settings.read_file(Path(source).resolve()), ""
    given = {name: value for name in settings.SETTINGS if (value := getattr(args, name, None)) not in (None, False)}
    given.pop("source", None)
    if source:
        given["source"] = source
    for name in settings.PATHS:
        value = given.get(name)
        if value and not (name == "source" and value.startswith("https://")):
            given[name] = [str(Path(item).resolve()) for item in value] if isinstance(value, list) else str(Path(value).resolve())
    if "source" in given and not given["source"].startswith("https://") and not Path(given["source"]).is_dir():
        raise ConfigError(f"the source is not a directory: {given['source']}")
    settings.choose_model(chosen, given)
    chosen.update({key: value for key, value in given.items() if key not in settings.MODEL})
    return settings.task(chosen)


def start(task, *, check_only: bool, invoked_at: float) -> int:
    """Check the task and, unless only the check was wanted, run it: the same for scan and resume."""
    from fbv3.report import report
    from fbv3.common.display import absolute_path
    from fbv3.run import Runner, preflight

    limit = task.limits.time_limit_seconds
    deadline = invoked_at + limit if limit else None
    pre = preflight(task, build_image=not check_only, deadline=deadline)
    print("preflight:\n" + pre.text())
    if check_only:
        print("\nfinal settings:\n" + json.dumps(settings.final(task), indent=2, ensure_ascii=False))
    if not pre.ok:
        print("\npreflight failed; nothing was started.", file=sys.stderr)
        return 2
    if check_only:
        print("\nThe check passed; nothing was started.")
        return 0
    summary = Runner(task, deadline=deadline).run()
    print("\n" + report.render(summary))
    print(f"\nrun directory: {absolute_path(summary['run_dir'])}")
    return 0 if summary["status"] == "completed" else 1


def cmd_scan(args) -> int:
    return start(task_from_args(args), check_only=args.check_only, invoked_at=args.invoked_at)


def cmd_setup(args) -> int:
    from fbv3.container_cli import setup
    return setup()


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="fbv3", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("-v", "--verbose", action="store_true", help="debug logging")
    p.add_argument("-q", "--quiet", action="store_true", help="warnings and errors only")
    p.add_argument("--profile", choices=resources.PROFILES, default=None,
                   help="resource profile for this command")
    from fbv3.common.provenance import package_version
    p.add_argument("--version", action="version", version="FBv3 " + package_version("fbv3"))
    sub = p.add_subparsers(dest="command", required=True)

    setup = sub.add_parser("setup", help="prepare this machine: everything the projects share, for every language")
    setup.set_defaults(func=cmd_setup)
    from fbv3.commands import add_doctor, add_run_commands
    add_doctor(sub)
    scan = sub.add_parser("scan", help="scan a project", description="Scan a project. Everything is checked first; "
                          "nothing starts unless the check passes.",
                          epilog=EXAMPLES, formatter_class=argparse.RawDescriptionHelpFormatter)
    _add_scan_args(scan)
    scan.set_defaults(func=cmd_scan)
    add_run_commands(sub)
    # Accept the shared resource option after an ordinary command as well as
    # before it. Suppress the subparser default so it preserves a global value.
    for command_parser in set(sub.choices.values()):
        command_parser.add_argument("--profile", choices=resources.PROFILES,
                                    default=argparse.SUPPRESS, help="resource profile for this command")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return dispatch(args)


def dispatch(args) -> int:
    import time
    from fbv3.common.display import configure_logging
    from fbv3.common.time_limit import TimeLimitReached
    args.invoked_at = time.monotonic()
    configure_logging(verbose=args.verbose, quiet=args.quiet)
    try:
        from fbv3.common.resources import environment, selected
        with environment(getattr(args, "profile", None)):
            if getattr(args, "profile", None) == "auto":
                args.profile = selected()
            return args.func(args)
    except ConfigError as exc:
        print(f"configuration error: {exc}", file=sys.stderr)
        return 2
    except TimeLimitReached as exc:
        print(f"operation stopped: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
