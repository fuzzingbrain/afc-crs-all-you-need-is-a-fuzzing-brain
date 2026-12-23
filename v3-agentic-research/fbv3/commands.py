"""Convenient, non-agent commands for preparing and reading a bug hunt."""

from __future__ import annotations

import json
import shutil
import sys
import time
from pathlib import Path

from fbv3.common import constants
from fbv3.report import report
from fbv3.agent.agents import DEFINED
from fbv3.common.config import LANGUAGES, ConfigError
from fbv3.common.time_limit import argument

WATCH_SECONDS = 5  # between two updates of `watch`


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
    from fbv3.agent import auth
    from fbv3.common.sandbox import docker, image
    from fbv3.common.display import console_activity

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
    from fbv3.common.resources import selected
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
    is_jvm = args.language in ("java", "jvm")
    from fbv3.harness.build.environment import CLANG_IMAGE, pull
    from fbv3.harness.build.jvm import toolchain as java
    base = args.image or (java.IMAGE if is_jvm else CLANG_IMAGE)
    if args.smoke:
        if is_jvm:
            smoke_toolchain = java.smoke
        else:
            from fbv3.common.installation import smoke_toolchain
        def smoke():
            if not args.image:
                java.ensure_image() if is_jvm else pull(base)
            return smoke_toolchain(base)
        check("toolchain smoke test", smoke,
              "Check the selected toolchain image, workspace mount permissions, and Docker resource allocation.")
    else:
        check("toolchain", lambda: present(base),
              f"docker pull {base}" if args.image else "Prepared automatically when a scan first needs it.", bool(args.image))
    check("workspace", lambda: present(image.TAG), "Run `fbv3 setup`; `fbv3 scan` also builds it.", False)
    for backends, given in ((auth.LOCAL_MODEL, ("local_url", "local_model")), (("api",), ("api_url", "api_model", "cost_limit"))):
        if args.backend not in (None, *backends) and (extra := [name for name in given if getattr(args, name, None)]):
            raise ConfigError(f"--backend {args.backend} contradicts " + "/".join("--" + name.replace("_", "-") for name in extra))
    wanted = args.backend or ("local" if args.local_url or args.local_model else "api" if args.api_url or args.api_model else "")
    if wanted in auth.LOCAL_MODEL:
        from fbv3.common.config import ChatModelConfig, LOCAL_MODEL_URL, local_address
        from fbv3.agent.chat_api import check_claude_local, check_local
        cfg = ChatModelConfig(base_url=local_address(args.local_url or LOCAL_MODEL_URL), model=args.local_model or "")
        check("local model", lambda: (check_local if wanted == "local" else check_claude_local)(cfg, timeout=120), "Start your local model server with tool calling enabled.", not args.no_agent)
    elif wanted == "api":
        from fbv3.common.config import AgentsConfig, ChatModelConfig, CLOUD_API_URL
        from fbv3.agent.chat_api import check_api
        if not args.api_model:
            raise ConfigError("--backend api needs --api-model, the name of the model at that service")
        service = AgentsConfig(chat=ChatModelConfig(service="api", base_url=args.api_url or CLOUD_API_URL, model=args.api_model,
                                                    **DEFINED.cloud_model), cost_limit=args.cost_limit or 0)
        check("cloud API", lambda: check_api(service), "Check the key, the model name and the address.", not args.no_agent)
    else:
        # A named backend has to work; without one, any login will do.
        named = wanted.split(",") if wanted else []
        for backend in named or auth.CHECKS:
            check(backend, auth.CHECKS[backend], "Run `claude` and /login." if backend == "claude" else "Run `codex login`.",
                  bool(named) and not args.no_agent)
        if not named:
            login_ok = any(c["ok"] for c in checks[-len(auth.CHECKS):])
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


def watch(args) -> int:
    path = Path(args.run_dir)
    if args.live:
        from fbv3.report import progress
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
            from fbv3.report import terminal_summary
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
    from fbv3.report.bundles import export_bundle
    from fbv3.common.display import absolute_path
    from fbv3.common.locks import run_lock
    from fbv3.common.recovery import recover
    deadline = time.monotonic() + args.time_limit
    recover(Path(args.run_dir))
    with run_lock(Path(args.run_dir), "export"):
        path = export_bundle(Path(args.run_dir), Path(args.output) if args.output else None,
                             finding_id=args.finding or "", include_history=args.include_history,
                             require_reportable=args.require_reportable, deadline=deadline)
    print(f"wrote {absolute_path(path)}")
    if args.with_images:
        from fbv3.triage.image_transfer import export_images, images_beside
        saved = export_images(Path(args.run_dir), images_beside(path), finding_id=args.finding or "", deadline=deadline)
        print(f"wrote {absolute_path(saved['directory'])} with {len(saved['images'])} Docker image(s); "
              "keep it next to the archive, `fbv3 reproduce` then loads them by itself")
    return 0


def clean(args) -> int:
    """Remove what no saved run needs any more; reports and inputs are never touched."""
    from fbv3.common.display import absolute_path
    from fbv3.common.provenance import remove_unused_images
    from fbv3.common.sandbox import docker
    if args.run_dir:
        from fbv3.common.recovery import recover
        result = recover(Path(args.run_dir))
        removed = docker.kill_run_containers(result["run_id"]) + result.get("removed_containers", 0)
        print(f"removed {removed} container(s) of {absolute_path(args.run_dir)}")
    images = remove_unused_images()
    print(f"removed {len(images)} project image(s) that no saved run uses" + "".join("\n  " + name for name in images))
    return 0


def reproduce_report(args) -> int:
    from fbv3.triage.replay import replay_report
    from fbv3.common.display import absolute_path
    deadline = time.monotonic() + args.time_limit
    result = replay_report(Path(args.report_path), finding_id=args.finding or "", harness=args.harness,
        image=args.image or "", allow_image_change=args.allow_image_change, timeout_s=args.timeout,
        output=Path(args.output) if args.output else None, deadline=deadline)
    outcome = "reproduced" if result["matched"] else "replay incomplete" if result.get("incomplete_reason") else "not reproduced"
    detail = " (" + result["incomplete_reason"] + ")" if result.get("incomplete_reason") else ""
    print(json.dumps(result, indent=2) if args.json else
          f"{outcome} {result['finding_id']}{detail}: {absolute_path(result['output'])}")
    return 0 if result["matched"] else 1


def _time_args(parser, what: str) -> None:
    parser.add_argument("--time-limit", type=argument, default=constants.COMMAND_SECONDS, metavar="TIME",
                        help=f"most time for {what} (default 20m)")


def add_doctor(sub) -> None:
    from fbv3.cli import add_model_args
    p = sub.add_parser("doctor", help="check this machine and show how to fix what is missing")
    p.add_argument("--language", choices=LANGUAGES, default="c",
                   help="language whose toolchain is checked (default: c; cpp is c++, java is jvm)")
    add_model_args(p)
    p.add_argument("--image", help="toolchain image to check")
    p.add_argument("--no-agent", action="store_true", help="only reproduce reports here: a model login is not required")
    p.add_argument("--smoke", action="store_true", help="also compile and fuzz a small target (no agent)")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=doctor)


def add_run_commands(sub) -> None:
    """The commands on a saved run, in the order a user meets them."""
    from fbv3 import cancellation, continuation
    from fbv3.report import compare, findings, open_ui
    from fbv3.triage import minimize, retriage, verify_fix
    continuation.add_command(sub)
    retriage.add_command(sub)
    cancellation.add_command(sub)
    p = sub.add_parser("watch", help="follow a running scan until it finishes")
    p.add_argument("run_dir")
    p.add_argument("--interval", type=argument, default=WATCH_SECONDS, metavar="TIME", help="time between updates (default 5s)")
    p.add_argument("--once", action="store_true", help="print the current status and return immediately")
    p.add_argument("--live", action="store_true", help="show current work, active tools, deadlines, and measured target progress")
    p.add_argument("--compact", action="store_true", help="show status, counts, active sessions, and finding decisions without full report evidence")
    p.add_argument("--json", action="store_true", help="emit one JSON snapshot per line")
    p.set_defaults(func=watch)
    open_ui.add_command(sub)
    findings.add_command(sub)
    compare.add_command(sub)
    p = sub.add_parser("reproduce", help="reproduce a saved finding or exported report without an agent login")
    p.add_argument("report_path", help="finding directory, run directory, or exported .tar.gz")
    p.add_argument("--finding", help="finding ID when the report has multiple findings")
    p.add_argument("--harness", action="store_true", help="replay the original fuzzer instead of rebuilding the production reproducer")
    p.add_argument("--image", help="installed Docker image to use")
    p.add_argument("--allow-image-change", action="store_true", help="record and permit a replacement Docker image")
    p.add_argument("--timeout", type=argument, default=constants.REPRODUCE_TIMEOUT_S, metavar="TIME", help="most time for one run (default 10m)")
    _time_args(p, "the whole reproduction")
    p.add_argument("-o", "--output", help="new directory for build files, logs, and reproduction.json")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=reproduce_report)
    p = sub.add_parser("minimize", help="produce a smaller, independently replayed libFuzzer crash input")
    p.add_argument("report_path", help="finding directory, run directory, or exported .tar.gz")
    p.add_argument("--finding", help="finding ID when the report has multiple findings")
    p.add_argument("--timeout", type=argument, default=constants.MINIMIZE_TIMEOUT_S, metavar="TIME", help="most time for the minimizer (default 2m)")
    _time_args(p, "the whole minimization")
    p.add_argument("-o", "--output", help="new directory for original/candidate inputs, logs and minimization.json")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=minimize.command)
    verify_fix.add_command(sub)
    p = sub.add_parser("export", help="archive a finished run's reports and complete reproduction packages")
    p.add_argument("run_dir")
    p.add_argument("-o", "--output", help="destination .tar.gz (must not exist)")
    p.add_argument("--finding", help="export only this finding and its reproduction environment")
    p.add_argument("--with-images", action="store_true", help="also save the Docker images the reproduction needs, next to the archive")
    p.add_argument("--include-history", action="store_true", help="include previous revisions of the selected finding")
    p.add_argument("--require-reportable", action="store_true", help="require the selected finding's verification gates and saved evidence hashes to pass")
    _time_args(p, "the whole export")
    p.set_defaults(func=export)
    p = sub.add_parser("clean", help="remove leftover containers of a run and project images no saved run uses")
    p.add_argument("run_dir", nargs="?", help="also remove the containers of this run, which must have ended")
    p.set_defaults(func=clean)
