"""Scan C/C++ or JVM source and preserve independently verified bug reports.

Start with a repository URL or a local source directory:

    fbv3 scan https://github.com/zserge/jsmn.git --budget 20 -o runs/first-scan

Follow the work, inspect the findings, and deliver the evidence:

    fbv3 open runs/first-scan --live
    fbv3 watch runs/first-scan --live
    fbv3 summary runs/first-scan
    fbv3 export runs/first-scan -o first-scan.tar.gz

Use `fbv3 doctor --smoke` to check the installation and `fbv3 scan --help`
for source, prebuilt-target, resource, and time-budget options.
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path

from fbv3 import report
from fbv3.config import ConfigError, ROLES, Task

LOG_FORMAT = "%(asctime)s %(levelname)-7s %(name)-28s %(message)s"

EXAMPLES = """\
examples:
  # analyse a source repository, choose public entries, and produce reports
  fbv3 %(cmd)s https://github.com/zserge/jsmn.git --budget 20 -o runs/first-scan

  # use a local checkout and select a particular public function
  fbv3 %(cmd)s ./my-library --function parse_document --budget 20

  # one target you name, with the existing fuzzer source it replaces
  fbv3 %(cmd)s --project zlib --image gcr.io/oss-fuzz/zlib \\
      --function compress2 --describe "the compression entry point" \\
      --overlay /src/compress_fuzzer.c --budget 20 --duration 600

  # a fuzz target that already exists: the directed stage alone
  fbv3 %(cmd)s --project binutils --image gcr.io/oss-fuzz/binutils \\
      --prebuilt out/address --coverage-build out/coverage \\
      --binary fuzz_disassemble --harness fuzz_disassemble.c --budget 20

  # save a reusable task without starting a scan
  fbv3 init ./my-library --budget 20 -f task.json

the knobs: --budget (whole-run minutes), --duration (fuzzing seconds per target),
--rounds (harness rounds),
--sessions (agent sessions at once, default 1), --stage, --mode, --backend,
--no-research / --no-review / --no-breaker, and --set a.b=value for any other
task field. --dry-run prints the task the flags resolved to and starts nothing.
"""


def _budget_seconds(minutes: float) -> int:
    from threading import TIMEOUT_MAX
    seconds = minutes * 60
    if not math.isfinite(seconds) or minutes <= 0 or seconds > TIMEOUT_MAX:
        raise ConfigError("--budget must be a finite positive number")
    return max(1, int(seconds))


def _select_backend(data: dict, backend: str) -> None:
    """Apply an explicit provider choice without inheriting another provider's mode."""
    agents = data.setdefault("agents", {})
    if backend == "local":
        agents["fallback"] = False
        agents["alternate"] = []
    if backend != "codex":
        agents["codex_daybreak"] = False
    roles = agents.setdefault("roles", {})
    for role in ROLES:
        roles.setdefault(role, {})["backend"] = backend
        if backend == "local":
            roles[role]["model"] = ""


def add_local_args(parser) -> None:
    from fbv3.runtime.local_models import FAMILIES, REASONING_FORMATS
    parser.add_argument("--local-url", help="local model's API URL (default FBV3_LOCAL_URL or http://127.0.0.1:8080/v1)")
    parser.add_argument("--local-model", help="loaded model ID (default: the server's only loaded model)")
    parser.add_argument("--local-family", choices=FAMILIES, help="model family (default: detect from loaded ID)")
    parser.add_argument("--local-reasoning-format", choices=REASONING_FORMATS,
                        help="request dialect for a custom model alias or serving engine")


def configure_local(data: dict, args) -> None:
    for arg, key in (("local_url", "base_url"), ("local_model", "model"), ("local_family", "family"),
                     ("local_reasoning_format", "reasoning_format")):
        if getattr(args, arg, None):
            data.setdefault("agents", {}).setdefault("local", {})[key] = getattr(args, arg)


def _add_task_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("task", nargs="?", help="a source directory or task JSON file")
    g = p.add_argument_group("the project")
    g.add_argument("--project", help="project name, e.g. libpng")
    g.add_argument("--revision", help="branch, tag, or commit when scanning an HTTPS Git repository")
    g.add_argument("--submodule", action="append", default=[], metavar="PATH=HTTPS_URL",
                   help="fetch this explicitly selected Git submodule at its pinned commit (repeatable)")
    g.add_argument("--image", help="the OSS-Fuzz builder image (has /src and build.sh)")
    g.add_argument("--runner-image", help="image the fuzzers run in (default: the builder image)")
    g.add_argument("--language", choices=("auto", "c", "c++", "java", "jvm"), default=None,
                   help="harness language (C/C++ is detected automatically; select jvm for Java)")
    g.add_argument("--name", help="a name for the run (default: the project)")
    g = p.add_argument_group("what to fuzz")
    g.add_argument("--function", action="append", default=[], metavar="FN",
                   help="target function to write a harness for (repeatable)")
    g.add_argument("--describe", action="append", default=[], metavar="TEXT",
                   help="what to fuzz in the matching --function (repeatable, in the same order)")
    g.add_argument("--overlay", action="append", default=[], metavar="/src/...",
                   help="existing fuzzer source the harness replaces (repeatable, same order)")
    g.add_argument("--discover", type=int, metavar="N",
                   help="let an agent pick N targets (the default when no --function is given)")
    g = p.add_argument_group("an existing fuzz target (directed stage only)")
    g.add_argument("--prebuilt", metavar="DIR", help="build output dir holding the ASan fuzz target")
    g.add_argument("--binary", help="the fuzz target's file name inside --prebuilt")
    g.add_argument("--coverage-build", metavar="DIR", help="build output dir of the coverage build")
    g.add_argument("--src", metavar="DIR",
                   help="the source tree the build was made from (with --prebuilt), or the tree to "
                        "make buildable (without it)")
    g.add_argument("--harness", action="append", default=[], metavar="FILE",
                   help="the harness source file(s) of that target (repeatable)")
    g.add_argument("--entry", action="append", default=[], metavar="FN",
                   help="API entry point(s) the target drives (repeatable)")
    g.add_argument("--corpus", action="append", default=[], metavar="DIR",
                   help="seed corpus directory (repeatable; copied into each target's corpus)")
    g = p.add_argument_group("how much")
    g.add_argument("--profile", choices=("auto", "standard", "small"), default=argparse.SUPPRESS,
                   help="resource ceiling profile (default auto checks Docker; small uses one worker and less memory)")
    g.add_argument("--stage", action="append", default=[], choices=("policy", "analysis", "integrate", "discovery", "harness", "directed"),
                   help="run only these stages (repeatable)")
    g.add_argument("--prepare-policy", action="store_true", help="first derive cited Security Proxy proposals for human review")
    g.add_argument("--duration", type=int, metavar="SECONDS", help="directed stage budget per target (otherwise uses --budget when supplied)")
    g.add_argument("--budget", type=float, metavar="MINUTES", help="wall-clock limit for the whole scan (partial reports are preserved)")
    g.add_argument("--rounds", type=int, metavar="N", help="harness generate/review rounds per target")
    g.add_argument("--sessions", type=int, metavar="N", help="agent sessions in flight (default 1)")
    g.add_argument("--sanitizer", choices=("address", "memory", "undefined"),
                   help="which build the bug hunt fuzzes (default address); the build is added to the "
                        "harness's sanitizers so it gets made")
    g.add_argument("--mode", choices=("directed", "legacy", "baseline"),
                   help="directed (default), legacy (seed agent + fuzzer), baseline (fuzzer only)")
    g.add_argument("--backend", choices=("claude", "codex", "local"), help="send every role to this backend")
    add_local_args(g)
    g.add_argument("--daybreak", action="store_true", help="request Daybreak for Codex sessions (requires approved account access)")
    g.add_argument("--no-review", action="store_true", help="skip the harness reviewer agent")
    g.add_argument("--no-research", action="store_true", help="skip the API research agent")
    g.add_argument("--compare-baseline", action="store_true",
                   help="split the native directed budget between plain fuzzing and directed, then compare coverage")
    g.add_argument("--no-breaker", action="store_true", help="skip the frontier (breaker) agent")
    g.add_argument("--no-triage", action="store_true", help="keep raw crashes without running report triage")
    g.add_argument("--allow-build-network", action="store_true",
                   help="let the build fetch dependencies (a build that downloads is not reproducible)")
    g.add_argument("--base-image", metavar="IMAGE",
                   help="toolchain image the build runs in (default: OSS-Fuzz base-builder)")
    g.add_argument("-o", "--output", metavar="DIR", help="run directory (default runs/<name>-<stamp>)")
    g.add_argument("--set", action="append", default=[], metavar="a.b=value",
                   help="override any task field, e.g. --set directed.poc_threshold=0.6")


def task_from_args(args) -> Task:
    """A Task from a JSON file, from the flags, or from a file the flags override."""
    data: dict = {}
    task_base = Path.cwd()
    if args.task and args.task.startswith("https://"):
        if args.src or args.prebuilt:
            raise ConfigError("a repository URL cannot be combined with --src or --prebuilt")
        data["repository_url"] = args.task
    elif args.task:
        path = Path(args.task).resolve()
        if path.is_dir():
            if args.src and Path(args.src).resolve() != path:
                raise ConfigError("the positional source directory conflicts with --src")
            args.src = str(path)
        else:
            task_base = path.parent
            try:
                data = json.loads(path.read_text())
            except (OSError, ValueError) as exc:
                raise ConfigError(f"cannot read task file {path}: {exc}") from exc
            if not isinstance(data, dict):
                raise ConfigError("the task file must contain a JSON object")
    import os
    if getattr(args, "profile", None):
        from fbv3.resources import selected
        data["resource_profile"] = selected(args.profile)
    host_workspace = os.environ.get("FBV3_HOST_WORKSPACE", "")
    if host_workspace:
        from fbv3.container_cli import map_task_config
        data = map_task_config(data, host_workspace, task_base)
    else:
        from fbv3.config import resolve_task_paths
        data = resolve_task_paths(data, task_base)
    if args.project:
        data["project"] = args.project
    if args.revision:
        data["revision"] = args.revision
    if args.submodule:
        selected = dict(data.get("repository_submodules") or {})
        for value in args.submodule:
            path, separator, url = value.partition("=")
            if not separator or not path or not url:
                raise ConfigError("--submodule expects PATH=HTTPS_URL")
            if path in selected and selected[path] != url:
                raise ConfigError(f"conflicting repositories for submodule {path}")
            selected[path] = url
        data["repository_submodules"] = selected
    if args.image:
        data["builder_image"] = args.image
    if args.runner_image:
        data["runner_image"] = args.runner_image
    elif not data.get("runner_image") and data.get("builder_image"):
        # base-runner is Ubuntu 20.04; targets from current builder images need
        # its glibc, so the builder image is the safe default runner.
        data["runner_image"] = data["builder_image"]
    if args.language:
        data["language"] = args.language
    if not data.get("project") and (args.src or data.get("source_dir")):
        data["project"] = Path(args.src or data["source_dir"]).resolve().name
    if not data.get("project") and data.get("repository_url"):
        from urllib.parse import urlsplit
        data["project"] = urlsplit(data["repository_url"]).path.rstrip("/").rsplit("/", 1)[-1].removesuffix(".git")
    if not data.get("project"):
        raise ConfigError("--project is required (or give a task file)")
    data.setdefault("name", args.name or data.get("project"))
    if args.name:
        data["name"] = args.name

    targets = list(data.get("targets") or [])
    for i, fn in enumerate(args.function):
        targets.append({"function": fn,
                        "description": args.describe[i] if i < len(args.describe) else "",
                        "overlay": args.overlay[i] if i < len(args.overlay) else ""})
    if targets:
        data["targets"] = targets

    # A source tree with no prebuilt build and no project image is a tree to
    # integrate: the agent writes its build.sh.
    if args.src and not args.prebuilt:
        data["source_dir"] = str(Path(args.src).resolve())
    if data.get("source_dir") or data.get("repository_url"):
        data.setdefault("language", "auto")
    if args.base_image:
        data.setdefault("integrate", {})["base_image"] = args.base_image
    if (data.get("source_dir") or data.get("repository_url")) and not data.get("runner_image") and not args.runner_image:
        # The fuzzers must run where the build's glibc lives: base-runner:latest
        # is older than the toolchain image and would refuse the binaries.
        from fbv3.config import IntegrateConfig

        data["runner_image"] = (data.get("integrate", {}).get("base_image")
                                or IntegrateConfig().base_image)
    if args.allow_build_network:
        data.setdefault("integrate", {})["allow_network"] = True
    if args.no_triage:
        data.setdefault("triage", {})["enabled"] = False

    cli_prebuilt = None
    if args.prebuilt:
        if not args.binary:
            raise ConfigError("--prebuilt needs --binary (the fuzz target's file name)")
        cli_prebuilt = {
            "name": Path(args.binary).name, "binary": Path(args.binary).name,
            "asan_out": str(Path(args.prebuilt).resolve()),
            "coverage_out": str(Path(args.coverage_build).resolve()) if args.coverage_build else "",
            "source_dir": str(Path(args.src).resolve()) if args.src else "",
            "harness_sources": [str(Path(h).resolve()) for h in args.harness],
            "entries": list(args.entry),
        }
        data.setdefault("prebuilt", []).append(cli_prebuilt)

    if args.stage:
        data["stages"] = list(dict.fromkeys(args.stage))
    elif "stages" not in data:
        stages = []
        if data.get("source_dir") or data.get("repository_url"):
            # A plain tree: teach it to build, then improve the harness, then hunt.
            stages.extend(("analysis", "integrate"))
        elif not targets and not data.get("prebuilt"):
            stages.extend(("analysis", "discovery"))
        if targets or {"discovery", "integrate"} & set(stages):
            stages.append("harness")
        stages.append("directed")
        data["stages"] = stages
    if args.discover is not None:
        data.setdefault("discovery", {})["max_targets"] = args.discover
        if "discovery" not in data["stages"]:
            data["stages"] = ["discovery", *data["stages"]]
    if args.prepare_policy and "policy" not in data["stages"]:
        data["stages"] = ["policy", *data["stages"]]
    if args.duration is not None:
        data.setdefault("directed", {})["duration_seconds"] = args.duration
    if args.corpus:
        data.setdefault("directed", {})["corpus_dirs"] = [str(Path(p).resolve()) for p in args.corpus]
    if args.budget is not None:
        seconds = _budget_seconds(args.budget)
        data.setdefault("limits", {})["wall_time_seconds"] = seconds
        # A plain bounded scan should use the time left after preparation,
        # subject to per-target sharing and the triage reserve. Keep an
        # explicit task/CLI duration instead of silently extending it.
        data.setdefault("directed", {}).setdefault("duration_seconds", seconds)
    if args.sanitizer:
        data.setdefault("directed", {})["sanitizer"] = args.sanitizer
        sans = list(data.setdefault("harness", {}).get("sanitizers") or ["address"])
        if args.sanitizer not in sans:
            sans.append(args.sanitizer)
        data["harness"]["sanitizers"] = sans
    if args.mode:
        data.setdefault("directed", {})["mode"] = args.mode
    if args.compare_baseline:
        data.setdefault("directed", {})["compare_baseline"] = True
    if args.no_breaker:
        data.setdefault("directed", {})["breaker"] = False
    if args.rounds is not None:
        data.setdefault("harness", {})["max_rounds"] = args.rounds
    if args.no_review:
        data.setdefault("harness", {})["review"] = False
    if args.no_research:
        data.setdefault("harness", {})["research"] = False
    if args.sessions is not None:
        data.setdefault("agents", {})["max_sessions"] = args.sessions
    if args.backend:
        _select_backend(data, args.backend)
    configure_local(data, args)
    if args.output:
        data["output"] = str(Path(args.output).resolve())
    if getattr(args, "daybreak", False):
        data.setdefault("agents", {})["codex_daybreak"] = True
    for item in args.set:
        _apply_set(data, item)
    if cli_prebuilt is not None:
        # A CLI-supplied binary uses the selected build configuration. Keep
        # explicit per-target metadata in task files unchanged.
        cli_prebuilt["sanitizer"] = data.get("directed", {}).get("sanitizer", "address")
        cli_prebuilt["engine"] = data.get("engine", "libfuzzer")
    if host_workspace:
        data = map_task_config(data, host_workspace, task_base)
    else:
        data = resolve_task_paths(data, task_base)
    if "resource_profile" not in data:
        from fbv3.resources import selected
        data["resource_profile"] = selected(os.environ.get("FBV3_RESOURCE_PROFILE", "auto"))
    return Task.from_dict(data)


def _apply_set(data: dict, item: str) -> None:
    if "=" not in item:
        raise ConfigError(f"--set needs key=value, got {item!r}")
    key, raw = item.split("=", 1)
    try:
        value = json.loads(raw)
    except ValueError:
        value = raw
    node = data
    parts = key.split(".")
    for part in parts[:-1]:
        node = node.setdefault(part, {})
        if not isinstance(node, dict):
            raise ConfigError(f"--set {key}: {part} is not a section")
    node[parts[-1]] = value


# -- commands ---------------------------------------------------------------------------------


def cmd_run(args) -> int:
    from fbv3.run import Runner, preflight
    import time

    started = getattr(args, "_invoked_at", time.monotonic())
    task = task_from_args(args)
    if args.dry_run:
        print(json.dumps(task.to_dict(), indent=2))
        return 0
    deadline = started + task.limits.wall_time_seconds if task.limits.wall_time_seconds else None
    if task.language in ("java", "jvm"):
        from fbv3.jvm.runner import run
        summary = run(task, deadline=deadline)
        print(report.render(summary))
        print(f"\nrun directory: {summary['run_dir']}")
        return 0 if summary["status"] == "completed" else 1
    pre = preflight(task, **({"deadline": deadline} if deadline is not None else {}))
    print("preflight:")
    print(pre.text())
    if not pre.ok:
        print("\npreflight failed; nothing was started.", file=sys.stderr)
        return 2
    summary = Runner(task, out_dir=Path(args.output) if args.output else None, deadline=deadline).run()
    print()
    print(report.render(summary))
    from fbv3.display import absolute_path
    print(f"\nrun directory: {absolute_path(summary['run_dir'])}")
    return 0 if summary["status"] == "completed" else 1


def cmd_check(args) -> int:
    from fbv3.run import preflight
    import time

    task = task_from_args(args)
    if task.language in ("java", "jvm"):
        from fbv3.jvm.runner import check
        check(task)
        print("JVM/Jazzer toolchain ready")
        return 0
    deadline = time.monotonic() + task.limits.wall_time_seconds if task.limits.wall_time_seconds else None
    pre = preflight(task, build_image=not args.fast, **({"deadline": deadline} if deadline is not None else {}))
    print(f"task {task.name}: project {task.project}, stages {', '.join(task.stages)}")
    print(f"  targets: {', '.join(t.function for t in task.targets) or '(discovery)'}")
    print(f"  prebuilt: {', '.join(p.binary for p in task.prebuilt) or '(none)'}")
    print(pre.text())
    return 0 if pre.ok else 2


def cmd_init(args) -> int:
    task = task_from_args(args)
    text = json.dumps(task.to_dict(), indent=2) + "\n"
    if args.output_file:
        Path(args.output_file).write_text(text)
        print(f"wrote {args.output_file}")
    else:
        print(text, end="")
    return 0


def cmd_view(args) -> int:
    from fbv3.display import absolute_path
    run_dir = Path(args.run_dir)
    if run_dir.is_file():
        from fbv3.report_view import archive_view
        return archive_view(run_dir.resolve(), args)
    summary = report.load(run_dir)
    if not summary:
        print(f"no run found in {args.run_dir}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(summary, indent=2, default=str))
        return 0
    if args.html:
        from fbv3.html_report import write
        from fbv3.display import absolute_path
        print(f"wrote {absolute_path(write(summary, run_dir))}")
        return 0
    if args.report or args.write:
        if not (run_dir / "fbv3.sqlite").is_file():
            saved = run_dir / "report.md"
            if not saved.is_file():
                raise ConfigError("the saved report is missing; use the original run to regenerate it")
            if args.write:
                print(f"saved report: {absolute_path(saved)}")
            else:
                print(saved.read_text(encoding="utf-8"), end="")
            return 0
        from fbv3.store import Store

        store = Store(run_dir)
        try:
            if args.write:
                print(f"wrote {absolute_path(report.write_markdown(store, summary, run_dir))}")
            else:
                print(report.markdown(store, summary, run_dir))
        finally:
            store.close()
        return 0
    print(report.render(summary))
    md = run_dir / "report.md"
    if md.is_file():
        from fbv3.display import cli_command
        print(f"\nfull report: {absolute_path(md)}   (" + cli_command("view", absolute_path(run_dir), "--report") + " to print it)")
    return 0


def cmd_clean(args) -> int:
    from fbv3.sandbox import docker

    n = docker.kill_run_containers(args.run_id)
    print(f"removed {n} container(s) of run {args.run_id}")
    return 0


def cmd_triage(args) -> int:
    """Retry saved findings without rebuilding harnesses or rerunning the hunt."""
    from fbv3.locks import run_lock
    with run_lock(Path(args.run_dir), "triage"):
        return _cmd_triage(args)


def _cmd_triage(args) -> int:
    from contextlib import ExitStack
    with ExitStack() as resources:
        return _triage(args, resources)


def _triage(args, resources) -> int:
    from fbv3.directed.loop import LogicGroup
    from fbv3.run import preflight
    from fbv3.runtime.pool import AgentPool
    from fbv3.sandbox import docker
    from fbv3.store import Store
    from fbv3.triage import TriageStage, finding_id, finding_queue, finding_priority, reconcile_duplicates
    import signal
    import threading
    import time

    run_dir = Path(args.run_dir).resolve()
    if not (run_dir / "fbv3.sqlite").is_file():
        raise ConfigError(f"no run found in {run_dir}")
    old = report.load(run_dir)
    store = Store(run_dir)
    pool = None
    timer = None
    handlers = {}
    operation, operation_status = None, "failed"
    try:
        rows = store._rows("SELECT * FROM runs ORDER BY started_at DESC LIMIT 1")
        if not rows or rows[0]["status"] == "running":
            raise ConfigError("triage requires a finished run")
        store.run_id = rows[0]["id"]
        data = json.loads(rows[0]["task"])
        data.setdefault("agents", {})["max_sessions"] = 1
        if args.backend:
            _select_backend(data, args.backend)
        configure_local(data, args)
        if args.sessions is not None:
            data.setdefault("agents", {})["max_sessions"] = args.sessions
        if args.daybreak:
            data.setdefault("agents", {})["codex_daybreak"] = True
        for item in args.set:
            _apply_set(data, item)
        import os
        if os.environ.get("FBV3_HOST_WORKSPACE"):
            from fbv3.container_cli import map_task_config
            data["triage"] = map_task_config({"triage": data.get("triage", {})},
                os.environ["FBV3_HOST_WORKSPACE"], Path.cwd())["triage"]
        task = Task.from_dict(data)
        from fbv3.resources import environment
        resources.enter_context(environment(task.resource_profile))
        if args.budget is not None:
            task.limits.wall_time_seconds = _budget_seconds(args.budget)
        deadline = time.monotonic() + task.limits.wall_time_seconds if task.limits.wall_time_seconds else None
        task.triage.enabled = True
        source = run_dir / ("source" if task.language in ("java", "jvm") else "shared/src")
        if not source.is_dir():
            raise ConfigError(f"saved source tree is missing: {source}")
        task.output, task.source_dir = str(run_dir), str(source)
        task.repository_submodules = {}
        task.directed.corpus_dirs = ()
        metadata = {h["target"]: h for h in store.harnesses()}
        metadata.update({p.name: {"binary": p.binary, "sanitizer": p.sanitizer} for p in task.prebuilt})
        metadata.update({g["lg"]: {**metadata.get(g["lg"], {}), **g} for g in old.get("logic_groups", [])})
        groups = []
        for name in sorted({c["lg"] for c in store.crashes()}):
            info = metadata.get(name, {})
            binary = info.get("binary", "")
            root = (run_dir / "lg" / name).resolve()
            if not root.is_relative_to(run_dir) or not binary or not (root / "out/address" / binary).is_file():
                raise ConfigError(f"saved build is missing for logic group {name}")
            from fbv3.harness.sources import saved_sources
            groups.append(LogicGroup(name, binary, root / "out/address",
                harness_sources=saved_sources(root / "harness"), harness_root=root / "harness",
                sanitizer=info.get("sanitizer") or task.directed.sanitizer))
        # Saved runtime bundles replace potentially moved external prebuilt paths.
        for p in task.prebuilt:
            saved = run_dir / "lg" / p.name
            p.asan_out, p.source_dir = str(saved / "out/address"), str(source)
            p.coverage_out = str(saved / "out/coverage") if (saved / "out/coverage" / p.binary).is_file() else ""
            p.build_recipe = str(saved / "build.sh") if (saved / "build.sh").is_file() else ""
            from fbv3.harness.sources import saved_sources
            p.harness_sources = tuple(str(h) for h in saved_sources(saved / "harness"))
            p.harness_root = str(saved / "harness") if p.harness_sources else ""
            p.corpus_dirs = ()
        pre = preflight(task, build_image=False, deadline=deadline, triage_only=True)
        print("preflight:\n" + pre.text())
        if not pre.ok:
            return 2
        pool = AgentPool(task.agents, store)
        pool.on_refusal = lambda: docker.kill_run_containers(store.run_id)
        if task.limits.wall_time_seconds:
            pool.deadline = deadline
            def expired():
                pool.stopped.set()
                store.emit("triage_budget_expired", seconds=task.limits.wall_time_seconds)
                docker.kill_run_containers(store.run_id)
            timer = threading.Timer(max(0, deadline - time.monotonic()), expired)
            timer.daemon = True
            timer.start()
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                handlers[sig] = signal.signal(sig, lambda signum, frame: pool.stopped.set())
            except ValueError:
                pass  # embedded use outside the main thread
        from fbv3.operations import start as start_operation
        operation = start_operation(store, "triage", seconds=task.limits.wall_time_seconds,
                                    subject=args.finding or "", task=task.to_dict())
        from fbv3.policy import VERIFICATION_VERSION
        from fbv3.triage import current_verification
        skip = (set() if args.all else {r["id"] for r in store.triages()
                                       if r.get("verification_version") == VERIFICATION_VERSION and not r.get("feedback_pending")
                                       and (r["status"] in ("harness_issue", "out_of_scope", "harness_only", "unstable") or
                                            (r["status"] in ("confirmed", "duplicate") and current_verification(r)))})
        if args.finding:
            known = {r["id"] for r in store.triages()}
            if args.finding not in known:
                raise ConfigError(f"unknown finding {args.finding}")
            skip.update(known - {args.finding})
            skip.discard(args.finding)
        previous = {record["id"]: record for record in store.triages()}
        queued = [(lg, finding_queue(store, lg.name, skip_ids=skip, only_id=args.finding or "")) for lg in groups]
        queued = [(lg, queue) for lg, queue in queued if queue]
        queued.sort(key=lambda item: min(finding_priority(previous.get(
            finding_id(item[0].name, crashes[0]["signature_short"]), {}), crashes) for crashes in item[1]))
        interrupted = False
        for group_no, (lg, _) in enumerate(queued):
            if pool.stopped.is_set():
                break
            now = time.monotonic()
            group_deadline = now + max(0.0, deadline - now) / (len(queued) - group_no) if deadline is not None else None
            stage = TriageStage(task, store, pool, run_id=store.run_id, run_dir=run_dir,
                                source=source, deadline=group_deadline)
            stage.run(lg, skip_ids=skip, only_id=args.finding or "")
            interrupted = interrupted or stage.interrupted
        reconcile_duplicates(store, run_dir)
        stages = list(dict.fromkeys([*old.get("stages", []), "triage"]))
        summary = report.summarize(store, stages=stages, logic_groups=old.get("logic_groups", []),
                                   elapsed_s=float(old.get("elapsed_minutes", 0)) * 60)
        summary.update(error=old.get("error", ""), packaged=report.package(store, run_dir), run_dir=str(run_dir))
        completed_status = "cancelled" if pool.stopped.is_set() else "incomplete" if interrupted else "completed"
        summary["operation"] = {"kind": "triage", "status": completed_status, "running": False}
        summary["report"] = str(report.write_markdown(store, summary, run_dir))
        report.write_result(summary, run_dir)
        store._x("INSERT OR REPLACE INTO run_metadata (key,value) VALUES ('finalization_state','complete')")
        operation_status = completed_status
        print(report.render(summary))
        return 1 if pool.stopped.is_set() or interrupted else 0
    finally:
        if timer is not None:
            timer.cancel()
            timer.join()
        if pool is not None:
            pool.stopped.set()
            docker.kill_run_containers(store.run_id)
        if operation is not None:
            from fbv3.operations import finish as finish_operation
            finish_operation(store, operation, operation_status)
        if pool is not None and pool.refusal:
            from fbv3.policy_cli import refresh_report
            refresh_report(store, run_dir)
        store.close()
        for sig, previous in handlers.items():
            signal.signal(sig, previous)


def cmd_setup(args) -> int:
    from fbv3.container_cli import setup
    return setup(args.language, build_tools=args.build_tools, native_libraries=args.native_libraries, jdk=args.jdk)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="fbv3", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("-v", "--verbose", action="store_true", help="debug logging")
    p.add_argument("-q", "--quiet", action="store_true", help="warnings and errors only")
    p.add_argument("--profile", choices=("auto", "standard", "small"), default=None,
                   help="resource profile for this command")
    from fbv3.provenance import package_version
    p.add_argument("--version", action="version", version="FBv3 " + package_version("fbv3"))
    sub = p.add_subparsers(dest="command", required=True)

    setup = sub.add_parser("setup", help="install fuzzing toolchains in the selected Docker engine")
    setup.add_argument("--language", choices=("native", "jvm", "all"), default="native",
                       help="toolchain to install (default: native C/C++)")
    setup.add_argument("--build-tools", action="store_true",
                       help="also install the optional JDK 21 Ant/Bazelisk Java builder")
    setup.add_argument("--native-libraries", action="store_true",
                       help="also install the optional Java/JNI Clang 18 ASan/UBSan toolchain")
    from fbv3.jvm.jdks import SUPPORTED as jdk_versions
    setup.add_argument("--jdk", type=int, choices=jdk_versions,
                       help="install a pinned target JDK for the selected JVM toolchain")
    setup.set_defaults(func=cmd_setup)

    from fbv3.jvm.project import command as inspect_jvm
    inspect = sub.add_parser("inspect-jvm", help="inspect Java build systems, modules, JDK requirements, and existing entries")
    inspect.add_argument("source", help="local Java source directory")
    inspect.add_argument("--json", action="store_true")
    inspect.set_defaults(func=inspect_jvm)

    run = sub.add_parser("run", aliases=["scan"], help="scan a source directory or run a task",
                         description="Run a task. Preflight runs first; nothing starts unless it passes.",
                         epilog=EXAMPLES % {"cmd": "run"},
                         formatter_class=argparse.RawDescriptionHelpFormatter)
    _add_task_args(run)
    run.add_argument("--dry-run", action="store_true", help="print the resolved task and stop")
    run.set_defaults(func=cmd_run)

    check = sub.add_parser("check", help="preflight only: logins, images, prebuilt paths",
                           description="Check a task without starting it: docker, the images, both "
                                       "subscriptions, the prebuilt paths.",
                           epilog=EXAMPLES % {"cmd": "check"},
                           formatter_class=argparse.RawDescriptionHelpFormatter)
    _add_task_args(check)
    check.add_argument("--fast", action="store_true", help="do not build the workspace image")
    check.set_defaults(func=cmd_check)

    init = sub.add_parser("init", help="write the task file these flags describe")
    _add_task_args(init)
    init.add_argument("-f", "--output-file", metavar="FILE", help="write here instead of stdout")
    init.set_defaults(func=cmd_init)

    view = sub.add_parser("view", help="summarize a run directory or verified report archive")
    view.add_argument("run_dir")
    view.add_argument("--json", action="store_true")
    view.add_argument("--budget", type=float, default=20, metavar="MINUTES", help="archive verification time limit (default 20)")
    view.add_argument("--html", action="store_true", help="write an offline, searchable <run>/report.html")
    view.add_argument("--report", action="store_true",
                      help="print the full report: every hypothesis with its verdict, every crash")
    view.add_argument("--write", action="store_true",
                      help="(re)write that report to <run>/report.md")
    view.set_defaults(func=cmd_view)

    clean = sub.add_parser("clean", help="remove the containers of a run (after a hard crash)")
    clean.add_argument("run_id")
    clean.set_defaults(func=cmd_clean)

    triage = sub.add_parser("triage", help="retry triage and regenerate reports for a finished run")
    triage.add_argument("--budget", type=float, metavar="MINUTES", help="whole-operation time limit (default: saved scan limit)")
    triage.add_argument("run_dir")
    triage.add_argument("--all", action="store_true", help="also retriage resolved findings; previous bundles are archived")
    triage.add_argument("--finding", help="retriage only this finding ID")
    triage.add_argument("--backend", choices=("claude", "codex", "local"), help="send every review role to this backend")
    add_local_args(triage)
    triage.add_argument("--sessions", type=int, help="maximum agent sessions at once")
    triage.add_argument("--daybreak", action="store_true", help="request the account's approved Codex Daybreak access")
    triage.add_argument("--set", action="append", default=[], metavar="a.b=value", help="override task settings for triage")
    triage.set_defaults(func=cmd_triage)
    from fbv3.commands import add_commands
    add_commands(sub)
    from fbv3.policy_cli import add_commands as add_policy_commands
    add_policy_commands(sub)
    # Accept the shared resource option after an ordinary command as well as
    # before it. Suppress the subparser default so it preserves a global value.
    for command_parser in set(sub.choices.values()):
        if "--profile" not in command_parser._option_string_actions:
            command_parser.add_argument("--profile", choices=("auto", "standard", "small"),
                                        default=argparse.SUPPRESS, help="resource profile for this command")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return dispatch(args)


def dispatch(args) -> int:
    import time
    from fbv3.budget import BudgetExpired
    from fbv3.display import configure_logging
    args._invoked_at = time.monotonic()
    configure_logging(verbose=args.verbose, quiet=args.quiet)
    try:
        from fbv3.resources import environment, selected
        with environment(getattr(args, "profile", None)):
            if getattr(args, "profile", None) == "auto":
                args.profile = selected()
            return args.func(args)
    except ConfigError as exc:
        print(f"configuration error: {exc}", file=sys.stderr)
        return 2
    except BudgetExpired as exc:
        print(f"operation stopped: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
