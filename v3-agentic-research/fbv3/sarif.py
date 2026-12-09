"""SARIF 2.1.0 output for findings that passed the upstream verification policy."""

from __future__ import annotations

import hashlib
import os
import json
import re
from pathlib import Path, PurePosixPath
from urllib.parse import quote

from fbv3 import report
from fbv3.config import ConfigError

SCHEMA = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"


def _relative_file(raw: str, root: Path) -> str:
    """Resolve recorded build paths against the saved source without leaking host paths."""
    raw = raw.replace("\\", "/")
    parts = PurePosixPath(raw).parts
    if ".." in parts:
        return ""
    candidates = []
    # Absolute build directories vary across runners. Use only a suffix that
    # identifies a real source file; a basename must be unambiguous.
    for i in range(len(parts)):
        suffix = PurePosixPath(*parts[i:])
        if suffix.is_absolute() or re.match(r"^[A-Za-z]:", str(suffix)):
            continue
        candidate = root.joinpath(*suffix.parts)
        try:
            candidate.resolve().relative_to(root.resolve())
        except ValueError:
            continue
        if candidate.is_file():
            candidates.append(suffix.as_posix())
    if candidates:
        return candidates[0]
    if parts and root.is_dir():
        matches = []
        for directory, dirs, names in os.walk(root, followlinks=False):
            dirs[:] = [name for name in dirs if name != ".git"]
            if parts[-1] in names:
                p = Path(directory) / parts[-1]
                try:
                    p.resolve().relative_to(root.resolve())
                except ValueError:
                    continue
                matches.append(p.relative_to(root).as_posix())
        if len(matches) == 1:
            return matches[0]
    return ""


def _location(frame, root: Path) -> dict:
    if not isinstance(frame, (list, tuple)) or len(frame) < 3:
        return {}
    function, filename, line = frame[:3]
    path = _relative_file(str(filename), root)
    if not path:
        return {}
    location = {"physicalLocation": {"artifactLocation": {"uri": quote(path, safe="/")}}}
    try:
        number = int(line)
        if number > 0:
            location["physicalLocation"]["region"] = {"startLine": number}
    except (ValueError, TypeError):
        pass
    if function:
        location["logicalLocations"] = [{"name": str(function), "kind": "function"}]
    return location


def generate(store, run_dir: Path, *, include_all: bool = False) -> dict:
    run_dir = Path(run_dir)
    source = run_dir / "shared/src"
    crashes = {c["id"]: c for c in store.crashes()}
    rules, results = {}, []
    for finding in store.triages():
        ready = report.is_reportable(finding)
        if not ready and not include_all:
            continue
        crash = next((crashes[c] for c in finding.get("crash_ids", []) if c in crashes), {})
        data = finding.get("analysis") or {}
        crash_class = str(crash.get("crash_class") or "unclassified-crash")
        rule_id = "fbv3/" + re.sub(r"[^a-zA-Z0-9._-]", "-", crash_class)
        if rule_id not in rules:
            rules[rule_id] = {"id": rule_id, "name": crash_class,
                "shortDescription": {"text": "Sanitizer finding: " + crash_class},
                "helpUri": "https://fuzzingbrain.github.io/posts/how-we-verify-fuzzer-crashes.html",
                "properties": {"tags": ["security", "correctness"]}}
        title = str(data.get("title") or crash_class)
        message = title + (". " + str(data["summary"]) if data.get("summary") else "")
        location = next((loc for frame in crash.get("top_frames", [])
                         if (loc := _location(frame, source))), {})
        signature = sorted(finding.get("signatures") or [crash.get("signature") or finding["id"]])[0]
        root_cause = "|".join(signature.split("|")[:2])
        fingerprint = hashlib.sha256((finding.get("project", "") + "\n" + root_cause).encode()).hexdigest()
        entry = {"ruleId": rule_id, "level": "error" if ready else "note",
                 "kind": "fail" if ready else "review", "message": {"text": message},
                 "partialFingerprints": {"fbv3/rootCause/v1": fingerprint},
                 "properties": {"findingId": finding["id"], "triageStatus": finding.get("status", ""),
                     "upstreamStatus": finding.get("upstream_status", ""), "reportable": ready,
                     "report": finding.get("report", ""), "severity": data.get("severity", ""),
                     "cwe": data.get("cwe", ""), "verificationVersion": finding.get("verification_version", 0)}}
        if location:
            entry["locations"] = [location]
        results.append(entry)
    run = store.run()
    try:
        source_info = json.loads((run_dir / "results/source.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        source_info = {}
    provenance = {}
    from fbv3.source import public_repository_url
    repository_url = (("https://github.com/" + source_info["source_repository"]) if source_info.get("source_repository") else
                      public_repository_url(source_info.get("source_repository_url") or "")) if isinstance(source_info, dict) else ""
    if repository_url and source_info.get("source_commit"):
        provenance["versionControlProvenance"] = [{"repositoryUri": repository_url,
            "revisionId": source_info["source_commit"], "properties": {"workingTreeModified": source_info.get("source_dirty")}}]
    return {"$schema": SCHEMA, "version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "FBv3", "informationUri": "https://fuzzingbrain.github.io/",
                            "rules": list(rules.values())}},
        "automationDetails": {"id": "fbv3/" + str(run.get("name") or "scan") + "/"},
        "columnKind": "unicodeCodePoints",
        "results": results,
        **provenance,
        "properties": {"runId": store.run_id, "includedUnreportable": include_all}}]}


def write(store, run_dir: Path, output: Path | None = None, *, include_all: bool = False) -> Path:
    from fbv3.files import atomic_text
    path = output or Path(run_dir) / "results.sarif"
    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_text(path, json.dumps(generate(store, run_dir, include_all=include_all), indent=2, ensure_ascii=False) + "\n")
    return path


def command(args) -> int:
    from fbv3.store import Store
    root = Path(args.run_dir).resolve()
    if not (root / "fbv3.sqlite").is_file():
        raise ConfigError(f"no run found in {root}")
    store = Store(root)
    try:
        rows = store._rows("SELECT id FROM runs ORDER BY started_at DESC LIMIT 1")
        if not rows:
            raise ConfigError(f"no run found in {root}")
        store.run_id = rows[0]["id"]
        path = write(store, root, Path(args.output).resolve() if args.output else None, include_all=args.all)
        print(f"wrote {path}")
    finally:
        store.close()
    return 0
