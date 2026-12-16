"""Continue a finished hunt from its preserved builds and accumulated corpus."""

from __future__ import annotations

import json
import logging
import time
from dataclasses import asdict
from pathlib import Path, PurePosixPath, PureWindowsPath

from fbv3 import report
from fbv3.config import ConfigError, Target, Task
from fbv3.store import Store

logger = logging.getLogger(__name__)


def prepare(run_dir: Path, *, targets: list[str] | None = None, overrides=(), output: str = "",
            duration: int | None = None, budget: float = 20, mode: str = "", backend: str = "",
            no_triage: bool = False, restart: bool = False) -> Task:
    from fbv3.cli import _apply_set, _budget_seconds, _select_backend
    root = run_dir.resolve()
    if not (root / "fbv3.sqlite").is_file():
        raise ConfigError(f"no run found in {root}")
    old = report.load(root)
    store = Store(root)
    try:
        rows = store._rows("SELECT * FROM runs ORDER BY started_at DESC LIMIT 1")
        if not rows:
            raise ConfigError(f"no run found in {root}")
        if rows[0]["status"] == "running":
            from fbv3.display import absolute_path, cli_command
            recover = cli_command("recover", absolute_path(root))
            raise ConfigError("resume requires a finished run; stop the active scan first. "
                              "If its orchestrator exited or the host restarted, run " + recover + " before resuming")
        data = json.loads(rows[0]["task"])
        original = Task.from_dict(data)
        if original.language in ("java", "jvm"):
            from fbv3.jvm.continuation import prepare as prepare_jvm
            return prepare_jvm(root, rows[0], targets=targets, overrides=overrides, output=output,
                duration=duration, budget=budget, mode=mode, backend=backend,
                no_triage=no_triage, restart=restart)
        source = root / "shared/src"
        if not source.is_dir():
            raise ConfigError("the saved source snapshot is missing")
        if restart and ("integrate" not in original.stages or targets):
            raise ConfigError("--restart needs a source integration run and cannot be combined with --target")
        metadata = {p.name: {"target": p.name, "binary": p.binary, "sanitizer": p.sanitizer,
                            "entries": p.entries, "notes": p.description} for p in original.prebuilt}
        metadata.update({h["target"]: h for h in store.harnesses()
                         if h["status"] in ("accepted", "accepted_unreviewed", "gate_only", "integrated")})
        selected_targets = [Target(function=item["function"], description=str(item.get("description") or ""),
            entries=tuple(value for value in item.get("entries") or [] if isinstance(value, str)),
            name=str(item.get("name") or "")) for item in
            ((old.get("program_analysis") or {}).get("selection") or {}).get("targets", [])
            if isinstance(item, dict) and isinstance(item.get("function"), str) and item["function"]]
        target_context = {target.slug(): target for target in [*original.targets, *selected_targets]}
        if selected_targets or original.targets:
            target_context["integrate"] = (selected_targets or original.targets)[0]
        for name, info in metadata.items():
            target = target_context.get(name)
            if target is not None:
                if not info.get("entries"):
                    info["entries"] = list(dict.fromkeys((target.function, *target.entries)))
                if not info.get("description"):
                    info["description"] = target.description
        for group in old.get("logic_groups", []):
            metadata[group["lg"]] = {**metadata.get(group["lg"], {}), **group}
        # An improved harness supersedes the integrator's initial binary.
        if "integrate" not in (targets or []) and any(name != "integrate" and info.get("binary") for name, info in metadata.items()):
            metadata.pop("integrate", None)
        selected = set() if restart else set(targets or metadata)
        unknown = selected - metadata.keys()
        if unknown:
            raise ConfigError("unknown saved target(s): " + ", ".join(sorted(unknown)))
        prebuilt = []
        for name in sorted(selected):
            info = metadata[name]
            directory = (root / "lg" / name).resolve()
            if not directory.is_relative_to(root):
                raise ConfigError(f"invalid saved logic group: {name}")
            binary = info.get("binary") or ""
            if not binary or Path(binary).name != binary:
                continue
            builds = info.get("builds") or {}
            sanitizer = info.get("sanitizer") or original.directed.sanitizer
            runtime = directory / "out/address"
            if not (runtime / binary).is_file() and builds.get(sanitizer):
                runtime = store.resolve_saved_path(builds[sanitizer])
            if not (runtime / binary).is_file():
                if targets:
                    raise ConfigError(f"the saved build is missing for {name}")
                continue
            coverage = directory / "out/coverage"
            if not (coverage / binary).is_file() and builds.get("coverage"):
                coverage = store.resolve_saved_path(builds["coverage"])
            from fbv3.harness.sources import saved_sources
            harness = [str(p) for p in saved_sources(directory / "harness")]
            harness_root = str(directory / "harness") if harness else ""
            if not harness and info.get("source_path"):
                candidate = store.resolve_saved_path(info["source_path"])
                if candidate.is_file():
                    harness = [str(candidate)]
            corpora = [str(p) for p in (directory / "fuzz/global/corpus",
                                       root / "shared/final" / name / "corpus") if p.is_dir()]
            recipe = directory / "build.sh"
            if not recipe.is_file():
                recipe = root / "shared/final" / name / "build.sh"
            prebuilt.append(dict(name=name, binary=binary, asan_out=str(runtime),
                coverage_out=str(coverage) if (coverage / binary).is_file() else "", source_dir=str(source),
                build_recipe=str(recipe) if recipe.is_file() and recipe.resolve().is_relative_to(root) else "",
                harness_sources=harness, harness_root=harness_root, corpus_dirs=corpora, entries=info.get("entries") or [],
                description=info.get("description") or info.get("notes") or "", sanitizer=sanitizer,
                engine=original.engine))
        restart = restart or (not prebuilt and not targets and "integrate" in original.stages)
        if not prebuilt and not restart:
            raise ConfigError("this run has no preserved usable build; start a new source scan")
        destination = Path(output).resolve() if output else root.with_name(root.name + "-continue-" + time.strftime("%Y%m%d-%H%M%S", time.gmtime()))
        if destination.is_relative_to(root):
            raise ConfigError("write the continuation outside the previous run directory")
        data.update(name=original.name + "-continued", parent_run_id=rows[0]["id"],
                    parent_run_dir="" if restart else str(root), output=str(destination),
                    stages=["directed"], targets=[], prebuilt=prebuilt, source_dir=str(source),
                    repository_submodules={},
                    builder_image=original.builder_image or original.integrate.base_image)
        if restart:
            data.update(stages=list(original.stages), targets=[asdict(item) for item in original.targets], prebuilt=[],
                        builder_image=original.builder_image)
            prior_analysis = root / "results/program/analysis.json"
            data.setdefault("analysis", {})["initial_analysis"] = (str(prior_analysis)
                if prior_analysis.is_file() and not prior_analysis.is_symlink() else "")
            from fbv3.harness.integrate import read_initial_build
            candidates = [p for pattern in ("*/out/build.json", "*/out/harness.json", "*/out/last_build.json", "*/out/build_attempt.json")
                          for p in (root / "shared/sessions").glob(pattern)
                          if p.is_file() and not p.is_symlink() and p.resolve().is_relative_to(root)]
            draft = ""
            for candidate in sorted(candidates, key=lambda p: p.stat().st_mtime_ns, reverse=True):
                try:
                    read_initial_build(candidate)
                except ConfigError:
                    continue
                draft = str(candidate)
                break
            data.setdefault("integrate", {})["initial_build"] = draft
        data.setdefault("agents", {})["max_sessions"] = 1
        data.setdefault("limits", {})["wall_time_seconds"] = _budget_seconds(budget)
        data.setdefault("directed", {})["corpus_dirs"] = []
        if duration is not None:
            data["directed"]["duration_seconds"] = duration
        if mode:
            data["directed"]["mode"] = mode
        if no_triage:
            data.setdefault("triage", {})["enabled"] = False
        if backend:
            _select_backend(data, backend)
        for item in overrides:
            _apply_set(data, item)
        import os
        if os.environ.get("FBV3_HOST_WORKSPACE"):
            from fbv3.container_cli import map_task_config
            data = map_task_config(data, os.environ["FBV3_HOST_WORKSPACE"], Path.cwd())
        else:
            from fbv3.config import resolve_task_paths
            data = resolve_task_paths(data, Path.cwd())
        return Task.from_dict(data)
    finally:
        store.close()


def import_pending(task: Task, store: Store, groups, *, deadline=None, stopped=None) -> int:
    """Copy unfinished leads as unverified work, retaining the original record."""
    if not task.parent_run_dir or not task.parent_run_id:
        return 0
    import sqlite3
    from fbv3.budget import remaining_timeout
    from fbv3.files import atomic_text

    root = Path(task.parent_run_dir).resolve()
    groups = list(groups)
    database = root / "fbv3.sqlite"
    if not database.is_file():
        raise ConfigError(f"the continuation database is missing: {database}")
    if store._rows("SELECT value FROM run_metadata WHERE key='continuation_imported'"):
        return 0
    remaining_timeout(1, deadline, stopped)
    with sqlite3.connect(database.as_uri() + "?mode=ro", uri=True) as previous:
        previous.row_factory = sqlite3.Row
        parent = previous.execute("SELECT id,status FROM runs ORDER BY started_at DESC LIMIT 1").fetchone()
        if not parent or parent["id"] != task.parent_run_id or parent["status"] == "running":
            raise ConfigError("the continuation source is not the selected finished run")
        names = {group.name for group in groups}
        pending = [dict(row) for row in previous.execute(
            "SELECT * FROM vhs WHERE status IN ('pending_verify','verifying','pending_poc','generating_poc','poc_failed') "
            "ORDER BY created_at,id") if row["lg"] in names]
        origin = previous.execute("SELECT value FROM run_metadata WHERE key='original_directory'").fetchone()
        original = origin[0] if origin else str(root)
        completed = []
        from fbv3.directed.assessment import read as read_assessment
        for row in previous.execute(
                "SELECT subject,session_dir FROM sessions WHERE scope='directed' AND role='finder' AND status='completed'"):
            remaining_timeout(1, deadline, stopped)
            kind = PureWindowsPath if PureWindowsPath(original).drive else PurePosixPath
            try:
                relative = kind(row["session_dir"] or "").relative_to(kind(original))
            except ValueError:
                continue
            saved = root.joinpath(*relative.parts) / "out/finder_assessment.json"
            if saved.resolve().is_relative_to(root) and read_assessment(saved).get("status") == "complete":
                completed.append(row["subject"])
    reused = {}
    same_source = bool(task.source_dir and Path(task.source_dir).resolve() == (root / "shared/src").resolve())
    try:
        old_source = json.loads((root / "results/source.json").read_text()).get("source_content_sha256")
        new_source = json.loads((Path(store.run_dir) / "results/source.json").read_text()).get("source_content_sha256")
    except (OSError, ValueError):
        old_source = new_source = None
    source_unchanged = bool(same_source and old_source and old_source == new_source)
    if source_unchanged and task.directed.reuse_completed_analysis:
        from fbv3.fuzz.runtime_identity import compatible
        try:
            saved_continuation = json.loads((root / "results/continuation.json").read_text())
            ancestors = (saved_continuation.get("completed_functions") or {}) if saved_continuation.get("assessment_version") == 1 else {}
        except (OSError, ValueError):
            ancestors = {}
        for group in groups:
            remaining_timeout(1, deadline, stopped)
            if compatible(root / "lg" / group.name, Path(group.asan_out), "address", group.binary, deadline=deadline):
                prefix = group.name + "/"
                names = {subject.removeprefix(prefix) for subject in completed if subject and subject.startswith(prefix)}
                names.update(str(name) for name in ancestors.get(group.name, []))
                reused[group.name] = sorted(names)
    # Reuse source-grounded architecture context only for the same saved tree.
    if source_unchanged:
        for name in ("analysis.json", "inventory.json", "program.md"):
            path = root / "results/program" / name
            if path.is_file() and not path.is_symlink() and path.resolve().is_relative_to(root):
                atomic_text(Path(store.run_dir) / "results/program" / name, path.read_text(encoding="utf-8"))
        _preserve_selection(root, Path(store.run_dir), task, groups)
    imported = []
    fields = ("function_name", "function_file", "description", "finder_score", "important_controlflow",
              "sink_code", "sink_line")
    for row in pending:
        remaining_timeout(1, deadline, stopped)
        identifier = store.create_vh(row["lg"], **{key: row.get(key) for key in fields})
        store.update_vh(identifier, evidence=row.get("evidence") or "",
                        verification_notes=row.get("verification_notes") or "",
                        poc_guidance=row.get("poc_guidance") or "")
        origin = {"parent_run_id": task.parent_run_id, "parent_vh_id": row["id"],
                  "parent_status": row["status"], "vh_id": identifier, "lg": row["lg"], "record": row}
        imported.append(origin)
        store.emit("vh_continued", **{key: origin[key] for key in origin if key != "record"})
    coverage = _preserve_coverage(root, Path(store.run_dir), groups, deadline=deadline, stopped=stopped) if source_unchanged else {}
    for name, metadata in coverage.items():
        store.emit("coverage_continued", lg=name, **metadata)
        logger.info("%s: retained measured LLVM coverage from the previous run", name)
    record = {"parent_run_id": task.parent_run_id, "parent_run_dir": str(root), "hypotheses": imported,
              "source_unchanged": source_unchanged, "assessment_version": 1,
              "completed_functions": reused, "coverage_profiles": coverage}
    atomic_text(Path(store.run_dir) / "results/continuation.json", json.dumps(record, indent=2) + "\n")
    store._x("INSERT INTO run_metadata (key,value) VALUES ('continuation_imported',?)", (str(len(imported)),))
    return len(imported)


def _preserve_coverage(root: Path, destination: Path, groups, *, deadline=None, stopped=None) -> dict:
    """Retain real indexed profiles only for an identical coverage runtime."""
    import os
    import tempfile
    from fbv3.budget import remaining_timeout
    from fbv3.files import atomic_text
    from fbv3.fuzz.coverage import measurement_key
    from fbv3.fuzz.runtime_identity import compatible
    from fbv3.triage import sha256

    retained = {}
    for group in groups:
        remaining_timeout(1, deadline, stopped)
        temporary = ""
        if not getattr(group, "coverage_out", None) or Path(group.name).name != group.name or Path(group.binary).name != group.binary:
            continue
        try:
            prior = root / "lg" / group.name / "out/coverage" / group.binary
            current = Path(group.coverage_out) / group.binary
            if not prior.is_file() or prior.is_symlink() or not prior.resolve().is_relative_to(root) or not current.is_file():
                continue
            binary_sha = sha256(prior, deadline=deadline)
            if sha256(current, deadline=deadline) != binary_sha:
                continue
            runtime_sha = compatible(root / "lg" / group.name, Path(group.coverage_out), "coverage", group.binary, deadline=deadline)
            if runtime_sha is None:
                continue
            key = measurement_key("/ws/out/coverage/" + group.binary, "/ws/fuzz/global/corpus")
            prefix = "profile-" + key
            name = prefix + "-" + binary_sha + ".profdata"
            source = root / "lg" / group.name / "coverage" / name
            if not source.is_file() or source.is_symlink() or not source.resolve().is_relative_to(root):
                continue
            target = destination / "lg" / group.name / "coverage" / name
            if not target.resolve().is_relative_to(destination.resolve()):
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            descriptor, temporary = tempfile.mkstemp(prefix=".fbv3-profile-", dir=target.parent)
            with os.fdopen(descriptor, "wb") as output, source.open("rb") as saved:
                for block in iter(lambda: saved.read(1024 * 1024), b""):
                    remaining_timeout(1, deadline, stopped)
                    output.write(block)
            profile_sha = sha256(Path(temporary), deadline=deadline)
            remaining_timeout(1, deadline, stopped)
            os.replace(temporary, target)
            temporary = ""
            atomic_text(target.parent / (prefix + ".current"), binary_sha + "\n")
            from fbv3.fuzz.corpus_history import stage as stage_corpus_history
            history = stage_corpus_history(root / "lg" / group.name, target.parent,
                                           run_root=root, key=key, identity=binary_sha)
            retained[group.name] = {"binary_sha256": binary_sha, "runtime_sha256": runtime_sha, "profile_sha256": profile_sha,
                                    "profile": str(target.relative_to(destination)), "parent_profile": str(source), **history}
        except OSError as exc:
            logger.warning("%s: could not retain optional coverage profile: %s", group.name, exc)
        finally:
            if temporary:
                Path(temporary).unlink(missing_ok=True)
    return retained


def _preserve_selection(root: Path, destination: Path, task: Task, groups) -> None:
    """Record only the entry points whose preserved builds are continued."""
    from fbv3.files import atomic_text
    from fbv3.fuzz.coverage import function_source_name

    def read(name):
        path = root / "results/program" / name
        if path.is_symlink() or not path.resolve().is_relative_to(root):
            return {}
        try:
            value = json.loads(path.read_text(encoding="utf-8"))
            return value if isinstance(value, dict) else {}
        except (OSError, ValueError):
            return {}

    original = read("selection.json").get("targets") or []
    candidates = (read("analysis.json").get("analysis") or {}).get("candidates") or []
    selected, seen = [], set()
    for group in groups:
        entries = tuple(getattr(group, "entries", ()) or ())
        symbols = {function_source_name(entry) for entry in entries}
        def matching(items):
            return [item for item in items if isinstance(item, dict)
                    and isinstance(item.get("function"), str) and item["function"]
                    and (function_source_name(item["function"]) in symbols
                         or Target(function=item["function"], name=str(item.get("name") or "")).slug() == group.name)]
        matches = matching(original) or matching(candidates)
        if not matches and entries:
            matches = [{"function": entries[0], "entries": list(entries[1:]), "name": group.name,
                        "description": getattr(group, "description", "")}]
        for item in matches:
            if item["function"] not in seen:
                seen.add(item["function"])
                selected.append(item)
    decision = {"source": "continued_targets", "parent_run_id": task.parent_run_id,
                "resource_profile": task.resource_profile, "logic_groups": [group.name for group in groups],
                "targets": selected}
    atomic_text(destination / "results/program/selection.json", json.dumps(decision, indent=2, ensure_ascii=False) + "\n")


def command(args) -> int:
    from fbv3.run import Runner, preflight
    overrides = [*(["agents.codex_daybreak=true"] if args.daybreak else []),
                 *([f"agents.max_sessions={args.sessions}"] if args.sessions is not None else []),
                 *(["agents.local.base_url=" + json.dumps(args.local_url)] if getattr(args, "local_url", None) else []),
                 *(["agents.local.model=" + json.dumps(args.local_model)] if getattr(args, "local_model", None) else []), *args.set]
    task = prepare(Path(args.run_dir), targets=args.target, overrides=overrides, output=args.output or "",
                   duration=args.duration, budget=args.budget, mode=args.mode or "", backend=args.backend or "",
                   no_triage=args.no_triage, restart=args.restart)
    if args.dry_run:
        print(json.dumps(task.to_dict(), indent=2))
        return 0
    deadline = time.monotonic() + task.limits.wall_time_seconds if task.limits.wall_time_seconds else None
    jvm = task.language in ("java", "jvm")
    manifest = Path(args.run_dir) / "results/environment/manifest.json"
    if not manifest.is_file():
        manifest = Path(args.run_dir) / "results/runtime-environment.json"
    if manifest.is_file():
        from fbv3.triage import resolve_image
        environment = json.loads(manifest.read_text())
        if (environment.get("format") == "fbv3-runtime-environment-v1" and not environment.get("complete")
                and not task.triage.allow_image_change):
            raise ConfigError("the saved scan has incomplete Docker image identities; start a new source scan "
                              "or explicitly select the current environment with --set triage.allow_image_change=true")
        task.builder_image = resolve_image(environment["toolchain"],
            (task.jvm.build_image or task.builder_image) if jvm else task.builder_image,
            allow_change=task.triage.allow_image_change, deadline=deadline)["reference"]
        if "integrate" in task.stages:
            task.integrate.base_image = task.builder_image
        task.runner_image = resolve_image(environment["runner"], task.jvm.image if jvm else task.runner_image,
            allow_change=task.triage.allow_image_change, deadline=deadline)["reference"]
        if jvm:
            task.jvm.build_image, task.jvm.image = task.builder_image, task.runner_image
    if jvm:
        from fbv3.jvm.runner import run
        summary = run(task, deadline=deadline)
        print(report.render(summary))
        print("\nrun directory: " + summary["run_dir"])
        return 0 if summary["status"] == "completed" else 1
    check = preflight(task, deadline=deadline)
    print("preflight:\n" + check.text())
    if not check.ok:
        return 2
    summary = Runner(task, deadline=deadline).run()
    print(report.render(summary))
    from fbv3.display import absolute_path
    print("\nrun directory: " + absolute_path(summary["run_dir"]))
    return 0 if summary["status"] == "completed" else 1


def add_command(sub) -> None:
    parser = sub.add_parser("resume", help="continue a finished hunt in a new run using its saved builds and corpus")
    parser.add_argument("run_dir")
    parser.add_argument("--target", action="append", default=[], help="saved logic group to continue (repeatable; default all)")
    parser.add_argument("--restart", action="store_true", help="restart source integration from the latest saved build draft")
    parser.add_argument("--duration", type=int, help="fuzzing seconds per target")
    parser.add_argument("--budget", type=float, default=20, metavar="MINUTES")
    parser.add_argument("--mode", choices=("directed", "legacy", "baseline"))
    parser.add_argument("--backend", choices=("claude", "codex", "local"))
    from fbv3.cli import add_local_args
    add_local_args(parser)
    parser.add_argument("--sessions", type=int, metavar="N", help="agent sessions in flight (default 1)")
    parser.add_argument("--daybreak", action="store_true", help="request the account's approved Codex Daybreak access")
    parser.add_argument("--no-triage", action="store_true")
    parser.add_argument("--set", action="append", default=[], metavar="a.b=value")
    parser.add_argument("-o", "--output", help="new run directory")
    parser.add_argument("--dry-run", action="store_true")
    parser.set_defaults(func=command)
