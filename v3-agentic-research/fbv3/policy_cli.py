"""Local upstream feedback and Security Proxy management commands."""

from __future__ import annotations

import json
import shutil
import sys
import time
from contextlib import nullcontext, redirect_stdout
from pathlib import Path

import yaml

from fbv3 import policy, report
from fbv3.config import ConfigError, Task
from fbv3.store import Store


def _read_data(path: str):
    try:
        return yaml.safe_load(Path(path).read_text())
    except (OSError, yaml.YAMLError) as exc:
        raise ConfigError(f"cannot read {path}: {exc}") from exc


def _path(args) -> Path:
    return policy.proxy_path(args.project, directory=args.policy_dir)


def cmd_policy(args) -> int:
    path = _path(args)
    if args.policy_command == "derive":
        from fbv3.cli import main
        argv = ["run", "--project", args.project, "--src", args.src, "--stage", "policy",
                "--budget", str(args.budget), "--sessions", "1", "--set", 'runner_image=""']
        if args.policy_dir:
            argv += ["--set", "triage.policy_dir=" + json.dumps(str(Path(args.policy_dir).resolve()))]
        if args.output:
            argv += ["--output", args.output]
        if args.backend:
            argv += ["--backend", args.backend]
        return main(argv)
    if args.policy_command == "init":
        from fbv3.locks import file_lock
        with file_lock(path.with_name(".security-proxy.lock"), "initialize policy"):
            if path.exists():
                raise ConfigError(f"security proxy already exists: {path}")
            data = policy.read_proxy(path, args.project)
            data["repository"] = args.repository or policy.repository_name(Path(args.src))
            policy.write_proxy(path, data)
        print(f"wrote {path}")
    elif args.policy_command == "show":
        print(yaml.safe_dump(policy.read_proxy(path, args.project), sort_keys=False), end="")
    elif args.policy_command == "check":
        if args.refresh:
            data = policy.read_proxy(path, args.project)
            repository = data.get("repository") or policy.repository_name(Path(args.src))
            urls = {r.get("source", "")[4:] for r in data["rules"] if r.get("source", "").startswith("DOC:https://github.com/")}
            for url in sorted(urls):
                policy.import_upstream_statement(path, url, repository=repository)
        result = policy.load_policy(path, Path(args.src), args.project)
        print(json.dumps({"path": str(path), "active_rules": result["active_rules"],
                          "inactive_rules": result["inactive_rules"]}, indent=2))
        return 1 if result["inactive_rules"] else 0
    elif args.policy_command == "propose":
        rules = _read_data(args.file)
        if isinstance(rules, dict):
            rules = rules.get("rules", [rules])
        if not isinstance(rules, list):
            raise ConfigError("the rule file must contain a rule or list of rules")
        result = policy.propose_rules(path, args.project, Path(args.src), rules)
        print(json.dumps(result, indent=2))
        return 1 if any(r["status"] == "rejected" for r in result) else 0
    elif args.policy_command == "review":
        rule = policy.review_rule(path, args.rule, Path(args.src), accept=args.accept)
        print(json.dumps(rule, indent=2))
    elif args.policy_command == "import":
        data = policy.read_proxy(path, args.project)
        repository = data.get("repository") or policy.repository_name(Path(args.src))
        document = policy.import_upstream_statement(path, args.url, repository=repository)
        print(json.dumps({k: document[k] for k in ("url", "author", "verified_maintainer", "updated_at")}, indent=2))
    elif args.policy_command == "search":
        data = policy.read_proxy(path, args.project)
        repository = data.get("repository") or policy.repository_name(Path(args.src))
        if not repository:
            raise ConfigError("configure the upstream owner/repository with `policy init --repository`")
        result = policy.find_existing_issues(path, repository, {"top_frames": [[args.function, "", 0]]},
                                             limit=args.limit, refresh=args.refresh)
        print(json.dumps({**result, "candidates": [{k: v for k, v in item.items() if k != "body"}
                         for item in result["candidates"]]}, indent=2, ensure_ascii=False))
        return 1 if result["error"] else 0
    return 0


def _open_run(run_dir: Path):
    if not (run_dir / "fbv3.sqlite").is_file():
        raise ConfigError(f"no run found in {run_dir}")
    store = Store(run_dir)
    rows = store._rows("SELECT * FROM runs ORDER BY started_at DESC LIMIT 1")
    if not rows or rows[0]["status"] == "running":
        store.close()
        raise ConfigError("feedback requires a finished run")
    store.run_id = rows[0]["id"]
    return store, Task.from_dict(json.loads(rows[0]["task"]))


def refresh_report(store: Store, run_dir: Path, *, operation: dict | None = None,
                   packaged: list | None = None, logic_groups: list | None = None) -> dict:
    store._x("INSERT OR REPLACE INTO run_metadata (key,value) VALUES ('finalization_state','pending')")
    from fbv3.finding_updates import refresh_metadata
    refresh_metadata(store, run_dir)
    old = report.load(run_dir)
    summary = report.summarize(store, stages=old.get("stages", []),
        logic_groups=old.get("logic_groups", []) if logic_groups is None else logic_groups,
        elapsed_s=float(old.get("elapsed_minutes", 0)) * 60)
    summary.update(error=old.get("error", ""),
                   packaged=old.get("packaged", []) if packaged is None else packaged, run_dir=str(run_dir))
    if operation is not None:
        summary["operation"] = operation
    summary["report"] = str(report.write_markdown(store, summary, run_dir))
    report.write_result(summary, run_dir)
    store._x("INSERT OR REPLACE INTO run_metadata (key,value) VALUES ('finalization_state','complete')")
    return summary


def _record_feedback(store, task, root, rec, proxy, item, *, announce=True) -> None:
    from fbv3.triage import _json, _read, write_finding

    dest = root / "results/findings" / rec["id"]
    if dest.is_dir():
        history = root / "results/history" / f"{rec['id']}-feedback-{item['id'][:12]}"
        history.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(dest, history, symlinks=True)
        from fbv3.history import record_revision
        record_revision(history, cause="upstream feedback: " + item["decision"], feedback_id=item["id"])
    policy.save_feedback(proxy, item)
    updated = store.add_feedback(item)
    if updated is None:
        raise ConfigError("the feedback finding disappeared during its update")
    rec.clear()
    rec.update(updated)
    _json(root / "results/feedback" / (item["id"] + ".json"), item)
    crashes = {c["id"]: c for c in store.crashes()}
    crash = crashes.get((rec.get("crash_ids") or [None])[0])
    if crash and dest.is_dir():
        write_finding(dest, rec, crash, _read(root / "results/environment/manifest.json"))
    if announce:
        print(f"recorded feedback {item['id']} for {rec['id']}")


def _track_issue(store, rec, url: str, repository: str) -> str:
    policy._issue_reference(url, repository)
    issue = url.split("#", 1)[0].rstrip("/")
    tracked = rec.setdefault("tracked_upstream", [])
    if issue not in tracked:
        tracked.append(issue)
        store.set_triage(rec["id"], rec["lg"], rec["status"], rec)
        dest = store.run_dir / "results/findings" / rec["id"]
        if dest.is_dir():
            from fbv3.triage import _json
            _json(dest / "triage.json", rec)
    return issue


def _sync_documents(store, task, root, rec, proxy, documents, *, decision="needs_information", announce=True) -> int:
    existing = {(f["source"], f["message"]) for f in store.feedback(rec["id"])}
    added = 0
    for document in documents:
        source, message = "DOC:" + document["url"], document["body"]
        if (source, message) in existing:
            continue
        item = policy.new_feedback(project=task.project, finding_id=rec["id"],
            decision=decision, message=message, source=source, document=document)
        _record_feedback(store, task, root, rec, proxy, item, announce=announce)
        existing.add((source, message))
        added += 1
    return added


def _collect_feedback(args, *, deadline: float | None = None) -> int:
    root = Path(args.run_dir).resolve()
    store, task = _open_run(root)
    added = 0
    try:
        rec = next((r for r in store.triages() if r["id"] == args.finding), None)
        if rec is None:
            raise ConfigError(f"unknown finding {args.finding}")
        if args.list:
            print(json.dumps(store.feedback(args.finding), indent=2, ensure_ascii=False))
            return 0
        if not args.decision and not args.sync_url and not args.track_url:
            raise ConfigError("--decision is required when adding feedback")
        if args.policy_dir:
            task.triage.policy_dir = args.policy_dir
        proxy = policy.proxy_path(task.project, task.triage)
        source_tree = root / "shared/src"
        data = policy.read_proxy(proxy, task.project)
        repository = data.get("repository") or policy.repository_name(source_tree)
        if args.track_url:
            if args.message or args.message_file or args.decision:
                raise ConfigError("--track-url only associates an issue; do not combine it with feedback content")
            issue = _track_issue(store, rec, args.track_url, repository)
            refresh_report(store, root)
            print(f"tracking {issue} for {rec['id']}")
            return 0
        if args.sync_url:
            if args.message or args.message_file:
                raise ConfigError("--sync-url reads the upstream messages; do not combine it with --message")
            documents = policy.sync_upstream_statements(proxy, args.sync_url, repository=repository, deadline=deadline)
            _track_issue(store, rec, args.sync_url, repository)
            added = _sync_documents(store, task, root, rec, proxy, documents,
                                    decision=args.decision or "needs_information")
            refresh_report(store, root)
            print(f"synced {added} new or changed maintainer statement(s)")
        else:
            added = _add_manual_feedback(args, store, task, root, rec, proxy, source_tree, deadline=deadline)
            refresh_report(store, root)
    finally:
        store.close()
    return added


def cmd_feedback(args) -> int:
    from fbv3.locks import run_lock
    from fbv3.cli import _budget_seconds
    root = Path(args.run_dir).resolve()
    deadline = time.monotonic() + _budget_seconds(args.budget)
    with run_lock(root, "feedback"):
        added = _collect_feedback(args, deadline=deadline)
        store, _ = _open_run(root)
        try:
            pending = any(rec["id"] == args.finding and rec.get("feedback_pending") for rec in store.triages())
        finally:
            store.close()
    if args.list:
        return 0
    if args.retriage and (added or pending):
        from fbv3.cli import main
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            print("feedback was saved; budget exhausted before retriage")
            return 1
        argv = ["triage", str(root), "--finding", args.finding, "--budget", str(remaining / 60)]
        if args.policy_dir:
            argv += ["--set", "triage.policy_dir=" + json.dumps(str(Path(args.policy_dir).resolve()))]
        result = main(argv)
        store, _ = _open_run(root)
        try:
            pending = any(rec["id"] == args.finding and rec.get("feedback_pending") for rec in store.triages())
        finally:
            store.close()
        if pending:
            print(f"{args.finding} still needs a response to saved maintainer feedback")
        return result or int(pending)
    if added:
        from fbv3.display import absolute_path, cli_command
        print("retriage: " + cli_command("triage", absolute_path(root), "--finding", args.finding))
    return 0


def _add_manual_feedback(args, store, task, root, rec, proxy, source_tree, *, deadline=None) -> int:
    document = None
    if args.url:
        data = policy.read_proxy(proxy, task.project)
        repository = data.get("repository") or policy.repository_name(source_tree)
        document = policy.import_upstream_statement(proxy, args.url, repository=repository, deadline=deadline)
        _track_issue(store, rec, args.url, repository)
    message = (Path(args.message_file).read_text() if args.message_file else args.message) or (document or {}).get("body", "")
    source = "DOC:" + args.url if args.url else (args.source or "")
    item = policy.new_feedback(project=task.project, finding_id=args.finding,
                               decision=args.decision, message=message, source=source, document=document)
    _record_feedback(store, task, root, rec, proxy, item)
    return 1


def cmd_sync_feedback(args) -> int:
    """Fetch each explicitly associated upstream discussion once per batch."""
    from fbv3.locks import run_lock
    from fbv3.cli import _budget_seconds
    root = Path(args.run_dir).resolve()
    deadline = time.monotonic() + _budget_seconds(args.budget)
    result = {"issues": 0, "added": 0, "changed_findings": [], "pending_findings": [],
              "retriage_attempted": [], "errors": [], "budget_exhausted": False}
    with run_lock(root, "sync feedback"):
        store, task = _open_run(root)
        try:
            if args.policy_dir:
                task.triage.policy_dir = args.policy_dir
            proxy = policy.proxy_path(task.project, task.triage)
            data = policy.read_proxy(proxy, task.project)
            repository = data.get("repository") or policy.repository_name(root / "shared/src")
            records = store.triages()
            selected = set(args.finding or [])
            missing = selected - {rec["id"] for rec in records}
            if missing:
                raise ConfigError("unknown finding(s): " + ", ".join(sorted(missing)))
            fetched = {}
            for rec in records:
                if selected and rec["id"] not in selected:
                    continue
                urls = set(rec.get("tracked_upstream") or [])
                urls.update(f["source"][4:].split("#", 1)[0] for f in store.feedback(rec["id"])
                            if f.get("source", "").startswith("DOC:https://github.com/"))
                urls.update(item["url"].split("#", 1)[0] for item in
                            (rec.get("existing_issue_gate") or {}).get("matched", []) if item.get("url"))
                added = 0
                for url in sorted(urls):
                    if time.monotonic() >= deadline:
                        result["budget_exhausted"] = True
                        break
                    try:
                        _track_issue(store, rec, url, repository)
                        if url not in fetched:
                            try:
                                fetched[url] = policy.sync_upstream_statements(proxy, url, repository=repository, deadline=deadline)
                            except (OSError, ValueError) as exc:
                                fetched[url] = exc
                            result["issues"] += 1
                        if isinstance(fetched[url], Exception):
                            raise ConfigError(str(fetched[url]))
                        added += _sync_documents(store, task, root, rec, proxy, fetched[url], announce=not args.json)
                    except (OSError, ValueError) as exc:
                        result["errors"].append({"finding": rec["id"], "url": url, "error": str(exc)})
                        if time.monotonic() >= deadline:
                            result["budget_exhausted"] = True
                if added:
                    result["changed_findings"].append(rec["id"])
                    result["added"] += added
                if result["budget_exhausted"]:
                    break
            refresh_report(store, root)
            result["pending_findings"] = [rec["id"] for rec in store.triages()
                if rec.get("feedback_pending") and (not selected or rec["id"] in selected)]
        finally:
            store.close()
    if args.retriage and result["pending_findings"]:
        from fbv3.cli import main
        result["retriage_exit"] = 0
        for finding in result["pending_findings"]:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                result["budget_exhausted"] = True
                break
            argv = ["triage", str(root), "--finding", finding, "--budget", str(remaining / 60)]
            if args.policy_dir:
                argv += ["--set", "triage.policy_dir=" + json.dumps(str(Path(args.policy_dir).resolve()))]
            result["retriage_attempted"].append(finding)
            with redirect_stdout(sys.stderr) if args.json else nullcontext():
                result["retriage_exit"] = main(argv) or result["retriage_exit"]
        store, _ = _open_run(root)
        try:
            result["pending_findings"] = [rec["id"] for rec in store.triages()
                if rec.get("feedback_pending") and (not selected or rec["id"] in selected)]
        finally:
            store.close()
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        print(f"synced {result['issues']} issue(s); {result['added']} new or changed maintainer statement(s)")
        for error in result["errors"]:
            print(f"{error['finding']}: {error['url']}: {error['error']}")
        if result["budget_exhausted"]:
            print("feedback budget exhausted; rerun sync-feedback to continue")
        if result["pending_findings"]:
            print(f"{len(result['pending_findings'])} finding(s) still need a response to saved maintainer feedback")
    return 1 if result["errors"] or result["budget_exhausted"] or result.get("retriage_exit") or (args.retriage and result["pending_findings"]) else 0


def add_commands(sub) -> None:
    p = sub.add_parser("policy", help="manage cited upstream Security Proxy rules")
    commands = p.add_subparsers(dest="policy_command", required=True)
    for action, help_text in (("init", "create an empty per-project proxy"), ("show", "show all rules"),
                              ("derive", "extract cited upstream rules for human review"),
                              ("check", "validate citations and detect stale rules"),
                              ("propose", "import proposed rules for review"),
                              ("review", "accept or deactivate one rule"),
                              ("import", "save a read-only upstream issue/comment citation"),
                              ("search", "find existing upstream reports for a faulting function")):
        c = commands.add_parser(action, help=help_text)
        c.add_argument("--project", required=True)
        c.add_argument("--policy-dir", default="", help="shared policy directory")
        if action != "show":
            c.add_argument("--src", required=True, help="exact upstream source tree")
        if action == "init":
            c.add_argument("--repository", default="", help="upstream owner/repository")
        if action == "derive":
            c.add_argument("--budget", type=float, default=20, metavar="MINUTES")
            c.add_argument("--backend", choices=("claude", "codex", "local"))
            c.add_argument("-o", "--output", help="new run directory preserving source and analysis")
        if action == "propose":
            c.add_argument("--file", required=True, help="YAML or JSON rule file")
        if action == "check":
            c.add_argument("--refresh", action="store_true", help="refresh imported upstream statements before checking fingerprints")
        if action == "review":
            c.add_argument("rule")
            choice = c.add_mutually_exclusive_group(required=True)
            choice.add_argument("--accept", action="store_true")
            choice.add_argument("--deactivate", action="store_true")
        if action == "import":
            c.add_argument("url")
        if action == "search":
            c.add_argument("--function", required=True)
            c.add_argument("--limit", type=int, default=5)
            c.add_argument("--refresh", action="store_true", help="bypass the short-lived upstream search cache")
        c.set_defaults(func=cmd_policy)
    p = sub.add_parser("feedback", help="record upstream feedback and optionally retriage a finding")
    p.add_argument("run_dir")
    p.add_argument("finding")
    p.add_argument("--list", action="store_true", help="show existing feedback")
    p.add_argument("--decision", choices=policy.DECISIONS)
    evidence = p.add_mutually_exclusive_group()
    evidence.add_argument("--url", help="upstream GitHub issue/comment permalink to read")
    evidence.add_argument("--sync-url", help="read new or changed maintainer replies on this GitHub issue")
    evidence.add_argument("--track-url", help="associate a GitHub issue for future sync-feedback runs")
    evidence.add_argument("--source", help="upstream document or correspondence reference")
    content = p.add_mutually_exclusive_group()
    content.add_argument("--message", default="", help="maintainer feedback text")
    content.add_argument("--message-file", help="file containing maintainer feedback")
    p.add_argument("--policy-dir", default="")
    p.add_argument("--budget", type=float, default=20, metavar="MINUTES")
    p.add_argument("--retriage", action="store_true")
    p.set_defaults(func=cmd_feedback)
    p = sub.add_parser("sync-feedback", help="refresh associated upstream discussions across a finished run")
    p.add_argument("run_dir")
    p.add_argument("--finding", action="append", help="only this finding ID (repeatable)")
    p.add_argument("--policy-dir", default="")
    p.add_argument("--budget", type=float, default=20, metavar="MINUTES")
    p.add_argument("--retriage", action="store_true", help="retriage pending findings with the remaining budget")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_sync_feedback)
