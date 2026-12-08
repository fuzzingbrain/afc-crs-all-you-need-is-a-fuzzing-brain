"""Local upstream feedback and Security Proxy management commands."""

from __future__ import annotations

import json
import shutil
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


def refresh_report(store: Store, run_dir: Path) -> dict:
    old = report.load(run_dir)
    summary = report.summarize(store, stages=old.get("stages", []),
        logic_groups=old.get("logic_groups", []), elapsed_s=float(old.get("elapsed_minutes", 0)) * 60)
    summary.update(error=old.get("error", ""), packaged=old.get("packaged", []), run_dir=str(run_dir))
    summary["report"] = str(report.write_markdown(store, summary, run_dir))
    report.write_result(summary, run_dir)
    return summary


def _record_feedback(store, task, root, rec, proxy, item) -> None:
    from fbv3.triage import _json, _read, write_finding

    policy.save_feedback(proxy, item)
    store.add_feedback(item)
    _json(root / "results/feedback" / (item["id"] + ".json"), item)
    dest = root / "results/findings" / rec["id"]
    if dest.is_dir():
        history = root / "results/history" / f"{rec['id']}-feedback-{item['id'][:12]}"
        history.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(dest, history, symlinks=True)
    rec["upstream_feedback"] = store.feedback(rec["id"])
    rec["upstream_status"] = item["decision"]
    rec["feedback_pending"] = True
    if item["decision"] in ("needs_information", "not_security", "rejected", "duplicate", "known_issue"):
        rec["status"] = "needs_review"
        rec["reason"] = "Upstream feedback requires review: " + item["decision"]
    crashes = {c["id"]: c for c in store.crashes()}
    crash = crashes.get((rec.get("crash_ids") or [None])[0])
    if crash and dest.is_dir():
        write_finding(dest, rec, crash, _read(root / "results/environment/manifest.json"))
    store.set_triage(rec["id"], rec["lg"], rec["status"], rec)
    print(f"recorded feedback {item['id']} for {rec['id']}")


def _collect_feedback(args) -> int:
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
        if not args.decision and not args.sync_url:
            raise ConfigError("--decision is required when adding feedback")
        if args.policy_dir:
            task.triage.policy_dir = args.policy_dir
        proxy = policy.proxy_path(task.project, task.triage)
        source_tree = root / "shared/src"
        if args.sync_url:
            if args.message or args.message_file:
                raise ConfigError("--sync-url reads the upstream messages; do not combine it with --message")
            data = policy.read_proxy(proxy, task.project)
            repository = data.get("repository") or policy.repository_name(source_tree)
            documents = policy.sync_upstream_statements(proxy, args.sync_url, repository=repository)
            existing = {(f["source"], f["message"]) for f in store.feedback(args.finding)}
            for document in documents:
                source, message = "DOC:" + document["url"], document["body"]
                if (source, message) in existing:
                    continue
                item = policy.new_feedback(project=task.project, finding_id=args.finding,
                    decision=args.decision or "needs_information", message=message, source=source, document=document)
                _record_feedback(store, task, root, rec, proxy, item)
                existing.add((source, message))
                added += 1
            refresh_report(store, root)
            print(f"synced {added} new or changed maintainer statement(s)")
        else:
            added = _add_manual_feedback(args, store, task, root, rec, proxy, source_tree)
            refresh_report(store, root)
    finally:
        store.close()
    return added


def cmd_feedback(args) -> int:
    from fbv3.locks import run_lock
    root = Path(args.run_dir).resolve()
    with run_lock(root, "feedback"):
        added = _collect_feedback(args)
    if args.retriage and added:
        from fbv3.cli import main
        argv = ["triage", str(root), "--finding", args.finding]
        if args.policy_dir:
            argv += ["--set", "triage.policy_dir=" + json.dumps(str(Path(args.policy_dir).resolve()))]
        return main(argv)
    if added:
        print(f"retriage: fbv3 triage {root} --finding {args.finding}")
    return 0


def _add_manual_feedback(args, store, task, root, rec, proxy, source_tree) -> int:
    document = None
    if args.url:
        data = policy.read_proxy(proxy, task.project)
        repository = data.get("repository") or policy.repository_name(source_tree)
        document = policy.import_upstream_statement(proxy, args.url, repository=repository)
    message = (Path(args.message_file).read_text() if args.message_file else args.message) or (document or {}).get("body", "")
    source = "DOC:" + args.url if args.url else (args.source or "")
    item = policy.new_feedback(project=task.project, finding_id=args.finding,
                               decision=args.decision, message=message, source=source, document=document)
    _record_feedback(store, task, root, rec, proxy, item)
    return 1


def add_commands(sub) -> None:
    p = sub.add_parser("policy", help="manage cited upstream Security Proxy rules")
    commands = p.add_subparsers(dest="policy_command", required=True)
    for action, help_text in (("init", "create an empty per-project proxy"), ("show", "show all rules"),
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
    evidence.add_argument("--source", help="upstream document or correspondence reference")
    content = p.add_mutually_exclusive_group()
    content.add_argument("--message", default="", help="maintainer feedback text")
    content.add_argument("--message-file", help="file containing maintainer feedback")
    p.add_argument("--policy-dir", default="")
    p.add_argument("--retriage", action="store_true")
    p.set_defaults(func=cmd_feedback)
