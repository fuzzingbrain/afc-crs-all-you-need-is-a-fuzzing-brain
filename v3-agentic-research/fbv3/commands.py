"""Convenient, non-agent commands for preparing and reading a bug hunt."""

from __future__ import annotations

import json
import shutil
import sys
import time
from pathlib import Path

from fbv3 import report
from fbv3.config import ConfigError


def _effective_engine_resources(info: dict) -> tuple[int, float]:
    memory, cpus = int(info.get("memory_bytes") or 0), float(info.get("cpus") or 0)
    try:
        limit = int(Path("/sys/fs/cgroup/memory.max").read_text().strip())
        if limit > 0:
            memory = min(memory, limit) if memory else limit
    except (OSError, ValueError):
        pass
    try:
        quota, period = Path("/sys/fs/cgroup/cpu.max").read_text().split()
        limit = int(quota) / int(period)
        if limit > 0:
            cpus = min(cpus, limit) if cpus else limit
    except (OSError, ValueError, ZeroDivisionError):
        pass
    return memory, cpus


def doctor(args) -> int:
    from fbv3.runtime import auth
    from fbv3.sandbox import docker, image
    from fbv3.display import console_activity

    checks = []

    def check(name, fn, fix="", required=True):
        try:
            with console_activity("Checking " + name):
                detail = fn()
            checks.append(dict(name=name, ok=True, detail=detail, fix="", required=required))
        except Exception as exc:
            checks.append(dict(name=name, ok=False, detail=str(exc), fix=fix, required=required))

    def daemon():
        p = docker.run(["docker", "version", "--format", "{{.Server.Version}}"], timeout=30)
        if p.returncode:
            raise RuntimeError(p.stderr.decode(errors="replace").strip()[-300:])
        return "server " + p.stdout.decode().strip()

    def present(tag):
        if not docker.image_exists(tag):
            raise RuntimeError(f"missing image {tag}")
        return tag

    check("Python", lambda: sys.version.split()[0])
    from fbv3.resources import selected
    check("resource profile", selected, "Choose --profile small or --profile standard.")
    check("Docker", daemon, "Start Docker and check that `docker ps` works for your user.")
    engine = {}
    def platform_info():
        engine.update(docker.engine_info())
        if engine.get("os") != "linux":
            raise RuntimeError("the selected Docker Engine is not running Linux containers")
        return f"Linux/{engine.get('architecture', '?')}; {engine.get('storage_driver', '?')} storage"
    check("container platform", platform_info, "Switch Docker Desktop to Linux containers, then rerun doctor.")
    def engine_resources():
        memory, cpus = _effective_engine_resources(engine)
        detail = f"{memory / 1024 ** 3:.1f} GiB RAM; {cpus:g} CPUs available to the engine/toolbox"
        minimum = 1536 * 1024 ** 2 if selected() == "small" else 4 * 1024 ** 3
        if memory < minimum or cpus < 1:
            raise RuntimeError(detail)
        return detail
    if engine:
        check("engine resources", engine_resources, "Use --profile small for a small project, or increase Docker's memory/CPU allocation.", False)
    check("container limits", lambda: "%s MiB, %s CPU" % docker.effective_limits(4096, 2.0),
          "Set positive FBV3_DOCKER_MEMORY_MB and FBV3_DOCKER_CPUS ceilings.")
    is_jvm = getattr(args, "language", "native") == "jvm"
    from fbv3.harness.environment import CLANG_IMAGE, pull
    from fbv3.jvm import toolchain as java
    base = args.image or (java.IMAGE if is_jvm else CLANG_IMAGE)
    if args.smoke:
        if is_jvm:
            smoke_toolchain = java.smoke
        else:
            from fbv3.installation import smoke_toolchain
        def smoke():
            if not args.image:
                java.ensure_image() if is_jvm else pull(base)
            return smoke_toolchain(base)
        check("toolchain smoke test", smoke,
              "Check the selected toolchain image, workspace mount permissions, and Docker resource allocation.")
    else:
        check("toolchain", lambda: present(base),
              f"docker pull {base}" if args.image else "Prepared automatically when a scan first needs it.", bool(args.image))
    check("workspace", lambda: present(image.TAG), "Run `fbv3 setup`; `fbv3 check` and `fbv3 scan` also build it.", False)
    login_ok = False
    if getattr(args, "backend", None) == "local":
        from fbv3.config import LocalModelConfig
        from fbv3.runtime.local_api import check_local
        cfg = LocalModelConfig()
        if args.local_url:
            cfg.base_url = args.local_url
        if args.local_model:
            cfg.model = args.local_model
        if args.local_family:
            cfg.family = args.local_family
        if args.local_reasoning_format:
            cfg.reasoning_format = args.local_reasoning_format
        check("local model", lambda: check_local(cfg, timeout=120), "Start your local model server with tool calling enabled.", not args.no_agent)
        login_ok = checks[-1]["ok"]
    for backend, fn in auth.CHECKS.items():
        if getattr(args, "backend", None) == "local":
            break
        check(backend, fn, "Run `claude` and /login." if backend == "claude" else "Run `codex login`.", False)
        login_ok |= checks[-1]["ok"]
    if getattr(args, "backend", None) != "local":
        checks.append(dict(name="subscription", ok=login_ok, required=not args.no_agent,
                           detail="At least one subscription login is available." if login_ok else "No subscription login works.",
                           fix="" if login_ok else "Log in with Claude or Codex, then rerun `fbv3 doctor`."))
    free = shutil.disk_usage(Path.cwd()).free / (1024 ** 3)
    checks.append(dict(name="workspace disk", ok=free >= 2, required=False,
                       detail=f"{free:.1f} GiB free in {Path.cwd()}",
                       fix="" if free >= 2 else "Free workspace disk space before building a target."))
    ok = all(c["ok"] for c in checks if c["required"])
    if args.json:
        print(json.dumps({"ok": ok, "checks": checks}, indent=2))
    else:
        for c in checks:
            label = "ok" if c["ok"] else ("FAIL" if c["required"] else "info")
            print(f"[{label:4}] {c['name']}: {c['detail']}")
            if c["fix"]:
                print(f"       {c['fix']}")
    return 0 if ok else 2


def runs(args) -> int:
    root = Path(args.directory).resolve()
    if not root.is_dir():
        raise ConfigError(f"run directory does not exist: {root}")
    paths, errors = report.run_directories(root)
    for error in errors:
        print(f"cannot read {error['directory']}: {error['error']}", file=sys.stderr)
    records = []
    for path in paths:
        try:
            result = report.load(path)
            if result:
                records.append({"directory": str(path), "run_id": result.get("run_id", ""),
                                "name": result.get("name", path.name), "status": result.get("status", "unknown"),
                                "confirmed_bugs": result.get("confirmed_bugs", 0),
                                "reportable_bugs": 0 if report.pending_refresh(path) else result.get("reportable_bugs", 0),
                                "operation": result.get("operation") or {},
                                "publication_pending": report.pending_refresh(path),
                                "crash_groups": result.get("distinct_bugs", 0),
                                "elapsed_minutes": result.get("elapsed_minutes", 0)})
        except (OSError, ValueError) as exc:
            print(f"cannot read {path}: {exc}", file=sys.stderr)
        if args.limit and len(records) >= args.limit:
            break
    if args.json:
        print(json.dumps(records, indent=2))
    elif not records:
        print(f"No runs found in {root}")
    else:
        print(f"{'STATUS':18} {'READY':>5} {'BUGS':>4} {'CRASHES':>7} {'MINUTES':>8}  DIRECTORY")
        for r in records:
            state = (r['operation'].get('kind', 'operation') + ' running') if r['operation'].get('running') else r['status']
            print(f"{state:18} {r['reportable_bugs']:5} {r['confirmed_bugs']:4} {r['crash_groups']:7} {r['elapsed_minutes']:8.1f}  {r['directory']}")
    return 0


def watch(args) -> int:
    if args.interval <= 0:
        raise ConfigError("--interval must be positive")
    path = Path(args.run_dir)
    if args.live:
        from fbv3 import progress
        while True:
            value = progress.snapshot(path)
            if args.json:
                print(json.dumps(value, default=str), flush=True)
            else:
                if sys.stdout.isatty():
                    print("\033[2J\033[H", end="")
                print(progress.render(value), flush=True)
            if args.once or not value["active"]:
                return 0
            time.sleep(args.interval)
    while True:
        summary = report.load(path)
        if not summary:
            raise ConfigError(f"no run found in {path}")
        if args.compact:
            from fbv3 import terminal_summary
            value = terminal_summary.data(summary) if args.json else terminal_summary.render(summary)
        else:
            value = summary if args.json else report.render(summary)
        if args.json:
            print(json.dumps(value, default=str), flush=True)
        else:
            if sys.stdout.isatty():
                print("\033[2J\033[H", end="")
            print(value, flush=True)
        if args.once or (summary.get("status") != "running" and not (summary.get("operation") or {}).get("running")):
            return 0
        time.sleep(args.interval)


def export(args) -> int:
    from fbv3.bundles import export_bundle
    from fbv3.display import absolute_path, cli_command
    from fbv3.locks import run_lock
    from fbv3.cli import _budget_seconds
    deadline = time.monotonic() + _budget_seconds(args.budget)
    with run_lock(Path(args.run_dir), "export"):
        path = export_bundle(Path(args.run_dir), Path(args.output) if args.output else None,
                             finding_id=args.finding or "", include_history=args.include_history,
                             require_reportable=args.require_reportable, deadline=deadline)
    location = absolute_path(path)
    print(f"wrote {location}\nverify: " + cli_command("verify-bundle", location))
    return 0


def verify_bundle(args) -> int:
    from fbv3.bundles import verify_bundle as verify
    from fbv3.display import absolute_path
    from fbv3.cli import _budget_seconds
    result = verify(Path(args.archive), deadline=time.monotonic() + _budget_seconds(args.budget))
    print(json.dumps(result, indent=2) if args.json else
          f"verified {result['files']} entries: {absolute_path(args.archive)}")
    return 0


def reproduce_report(args) -> int:
    from fbv3.replay import replay_report
    from fbv3.display import absolute_path
    from fbv3.cli import _budget_seconds
    deadline = time.monotonic() + _budget_seconds(args.budget)
    result = replay_report(Path(args.report_path), finding_id=args.finding or "", harness=args.harness,
        image=args.image or "", allow_image_change=args.allow_image_change, timeout_s=args.timeout,
        output=Path(args.output) if args.output else None, deadline=deadline)
    outcome = "reproduced" if result["matched"] else "replay incomplete" if result.get("incomplete_reason") else "not reproduced"
    detail = " (" + result["incomplete_reason"] + ")" if result.get("incomplete_reason") else ""
    print(json.dumps(result, indent=2) if args.json else
          f"{outcome} {result['finding_id']}{detail}: {absolute_path(result['output'])}")
    return 0 if result["matched"] else 1


def add_commands(sub) -> None:
    from fbv3.summary_ui import add_command as add_summary
    add_summary(sub)
    from fbv3.open_ui import add_command as add_open
    add_open(sub)
    from fbv3.resources import command as resource_command
    resources = sub.add_parser("resources", help="show effective Docker capacity and resource ceilings")
    resources.add_argument("--json", action="store_true")
    resources.set_defaults(func=resource_command)
    from fbv3.dashboard import add_command as add_dashboard
    add_dashboard(sub)
    from fbv3.unpack import add_command as add_unpack
    add_unpack(sub)
    from fbv3.compare import add_command as add_compare
    add_compare(sub)
    from fbv3.quality import add_command as add_quality
    add_quality(sub)
    from fbv3.image_transfer import add_commands as add_image_commands
    add_image_commands(sub)
    from fbv3.provenance import command as version_command
    p = sub.add_parser("version", help="show the installed code fingerprint and dependency versions")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=version_command)
    from fbv3.continuation import add_command
    add_command(sub)
    from fbv3.findings import add_command as add_findings
    add_findings(sub)
    from fbv3.history import add_command as add_history
    add_history(sub)
    from fbv3.collect_crashes import add_command as add_collect_crashes
    add_collect_crashes(sub)
    from fbv3.disclosure import add_command as add_disclosure
    add_disclosure(sub)
    from fbv3.verify_fix import add_command as add_verify_fix
    add_verify_fix(sub)
    p = sub.add_parser("doctor", help="check installation and show actionable setup fixes")
    p.add_argument("--language", choices=("native", "jvm"), default="native", help="toolchain to check")
    p.add_argument("--backend", choices=("claude", "codex", "local"))
    from fbv3.cli import add_local_args
    add_local_args(p)
    p.add_argument("--image", help="toolchain image to check")
    p.add_argument("--no-agent", action="store_true", help="check a baseline/reproduction installation without requiring an agent login")
    p.add_argument("--smoke", action="store_true", help="compile and run a small sanitizer/libFuzzer target in the selected image (no agent)")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=doctor)
    p = sub.add_parser("runs", help="list recent runs and confirmed findings")
    p.add_argument("directory", nargs="?", default="runs")
    p.add_argument("--limit", type=int, default=20, help="maximum runs (0: all)")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=runs)
    p = sub.add_parser("watch", help="follow a running scan until it finishes")
    p.add_argument("run_dir")
    p.add_argument("--interval", type=float, default=5)
    p.add_argument("--once", action="store_true", help="print the current status and return immediately")
    p.add_argument("--live", action="store_true", help="show current work, active tools, deadlines, and measured target progress")
    p.add_argument("--compact", action="store_true", help="show status, counts, active sessions, and finding decisions without full report evidence")
    p.add_argument("--json", action="store_true", help="emit one JSON snapshot per line")
    p.set_defaults(func=watch)
    from fbv3.recovery import command as recover_command
    from fbv3.cancellation import add_command as add_cancel
    add_cancel(sub)
    p = sub.add_parser("recover", help="finish an interrupted run after its orchestrator has exited")
    p.add_argument("run_dir")
    p.add_argument("--force", action="store_true", help="recover a moved run after manually confirming its unverifiable processes have stopped")
    p.add_argument("--refresh-reports", action="store_true", help="also regenerate a finished run's reports with current metadata handling")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=recover_command)
    p = sub.add_parser("export", help="archive a finished run's reports and complete reproduction packages")
    p.add_argument("run_dir")
    p.add_argument("-o", "--output", help="destination .tar.gz (must not exist)")
    p.add_argument("--finding", help="export only this finding and its reproduction environment")
    p.add_argument("--include-history", action="store_true", help="include previous revisions of the selected finding")
    p.add_argument("--require-reportable", action="store_true", help="require the selected finding's verification gates and saved evidence hashes to pass")
    p.add_argument("--budget", type=float, default=20, metavar="MINUTES", help="whole export time limit (default 20)")
    p.set_defaults(func=export)
    from fbv3.sarif import command as sarif_command
    p = sub.add_parser("sarif", help="export current reportable findings in SARIF 2.1.0 format")
    p.add_argument("run_dir")
    p.add_argument("-o", "--output", help="destination file (default: <run>/results.sarif)")
    p.add_argument("--all", action="store_true", help="include findings that are not reportable as review notes")
    p.set_defaults(func=sarif_command)
    p = sub.add_parser("verify-bundle", help="verify every archived file without extracting or running it")
    p.add_argument("archive")
    p.add_argument("--budget", type=float, default=20, metavar="MINUTES")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=verify_bundle)
    from fbv3.evidence import command as audit_report
    p = sub.add_parser("verify-report", help="audit saved input, source and reviewed reproducer hashes offline")
    p.add_argument("report_path", help="finding directory, run directory, or exported .tar.gz")
    p.add_argument("--finding", help="inspect one finding ID")
    p.add_argument("--require-reportable", action="store_true", help="also require every selected finding to pass the current submission gates")
    p.add_argument("--budget", type=float, default=20, metavar="MINUTES")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=audit_report)
    p = sub.add_parser("reproduce", help="reproduce a saved finding or exported report without an agent login")
    p.add_argument("report_path", help="finding directory, run directory, or exported .tar.gz")
    p.add_argument("--finding", help="finding ID when the report has multiple findings")
    p.add_argument("--harness", action="store_true", help="replay the original fuzzer instead of rebuilding the production reproducer")
    p.add_argument("--image", help="installed Docker image to use")
    p.add_argument("--allow-image-change", action="store_true", help="record and permit a replacement Docker image")
    p.add_argument("--timeout", type=int, default=600, metavar="SECONDS")
    p.add_argument("--budget", type=float, default=20, metavar="MINUTES", help="whole reproduction limit, including archive verification and rebuild")
    p.add_argument("-o", "--output", help="new directory for build files, logs, and reproduction.json")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=reproduce_report)
    from fbv3.minimize import command as minimize_report
    p = sub.add_parser("minimize", help="produce a smaller, independently replayed libFuzzer crash input")
    p.add_argument("report_path", help="finding directory, run directory, or exported .tar.gz")
    p.add_argument("--finding", help="finding ID when the report has multiple findings")
    p.add_argument("--timeout", type=int, default=120, metavar="SECONDS", help="minimizer time limit (each verification replay is also bounded)")
    p.add_argument("--budget", type=float, default=20, metavar="MINUTES", help="whole minimization limit, including evidence checks and replays")
    p.add_argument("-o", "--output", help="new directory for original/candidate inputs, logs and minimization.json")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=minimize_report)
