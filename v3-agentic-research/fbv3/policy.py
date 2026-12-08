"""Cited upstream security contracts and the feedback that changes them.

A proposed rule is inert until reviewed. An accepted rule is inert whenever
its source document changes. Decisions always retain the source and rule ID.
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import re
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

import yaml

from fbv3.config import ConfigError

POLICY_VERSION = 1
DECISIONS = ("accepted", "fixed", "duplicate", "needs_information", "not_security", "rejected")
MEMORY_SAFETY = frozenset(("heap-buffer-overflow", "stack-buffer-overflow", "global-buffer-overflow",
    "heap-use-after-free", "stack-use-after-return", "stack-use-after-scope", "double-free",
    "alloc-dealloc-mismatch", "new-delete-type-mismatch", "bad-free", "negative-size-param",
    "memcpy-param-overlap", "use-after-poison", "container-overflow"))


def _stamp() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _hash(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def slug(project: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", project).strip("._") or "project"


def proxy_path(project: str, config=None, *, directory: str = "") -> Path:
    if config is not None and config.security_proxy:
        return Path(config.security_proxy).expanduser().resolve()
    root = directory or (config.policy_dir if config is not None else "") or os.environ.get("FBV3_POLICY_DIR")
    return Path(root or Path.home() / ".local/share/fbv3/policies").expanduser().resolve() / slug(project) / "security_proxy.yaml"


def read_proxy(path: Path, project: str = "") -> dict:
    if not path.is_file():
        return {"version": POLICY_VERSION, "project": project, "repository": "", "rules": []}
    try:
        result = yaml.safe_load(path.read_text())
    except (OSError, yaml.YAMLError) as exc:
        raise ConfigError(f"cannot read security proxy {path}: {exc}") from exc
    if not isinstance(result, dict) or result.get("version") != POLICY_VERSION or not isinstance(result.get("rules"), list):
        raise ConfigError(f"unsupported security proxy: {path}")
    if project and result.get("project") != project:
        raise ConfigError(f"proxy project {result.get('project')!r} does not match {project!r}")
    return result


def write_proxy(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=".proxy-", dir=path.parent)
    try:
        with os.fdopen(fd, "w") as stream:
            yaml.safe_dump(data, stream, sort_keys=False, allow_unicode=True)
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)


def repository_name(source: Path) -> str:
    try:
        p = subprocess.run(["git", "-C", str(source), "remote", "get-url", "origin"],
                           capture_output=True, text=True, timeout=15, check=False)
        value = p.stdout.strip().removesuffix(".git")
        match = re.search(r"github\.com[:/]([^/]+/[^/]+)$", value)
        return match.group(1).lower() if match else ""
    except (OSError, subprocess.TimeoutExpired):
        return ""


def _document_path(proxy: Path, url: str) -> Path:
    return proxy.parent / "documents" / (_hash(url.encode()) + ".json")


def citation(rule: dict, source: Path, proxy: Path, repository: str = "") -> dict:
    """Resolve an exact upstream citation and detect changes after review."""
    ref = str(rule.get("source", ""))
    quote = str(rule.get("quote", "")).strip()
    if not quote:
        raise ConfigError("a rule needs an exact upstream quote")
    if ref.startswith("DOC:https://github.com/"):
        url = ref[4:]
        path = _document_path(proxy, url)
        try:
            doc = json.loads(path.read_text())
        except (OSError, ValueError) as exc:
            raise ConfigError("the upstream statement has not been imported") from exc
        if not doc.get("verified_maintainer") or doc.get("url") != url:
            raise ConfigError("the upstream statement is not verified as a maintainer reply")
        expected_repo = repository or repository_name(source)
        if not expected_repo or doc.get("repository", "").lower() != expected_repo.lower():
            raise ConfigError("the cited maintainer reply belongs to a different or unknown repository")
        body = doc.get("body", "")
        if quote not in body:
            raise ConfigError("the quote is absent from the upstream reply")
        digest = _hash(body.encode())
    else:
        match = re.fullmatch(r"DOC:([^#]+)#L([1-9][0-9]*)(?:-L?([1-9][0-9]*))?", ref)
        if not match:
            raise ConfigError("source must be DOC:path#Lstart-Lend or an imported DOC:GitHub-URL")
        relative, begin, end = match.groups()
        root = source.resolve()
        path = (root / relative).resolve()
        if not path.is_relative_to(root) or not path.is_file():
            raise ConfigError("the cited upstream file is missing or leaves the source tree")
        raw = path.read_bytes()
        lines = raw.decode("utf-8", "replace").splitlines()
        start, stop = int(begin), int(end or begin)
        if start > stop or stop > len(lines):
            raise ConfigError("the cited upstream line range does not exist")
        body = "\n".join(lines[start - 1:stop])
        if quote not in body:
            raise ConfigError("the quote is absent from the cited upstream lines")
        digest = _hash(raw)
    old = rule.get("source_sha256")
    if old and old != digest:
        raise ConfigError("upstream source changed after this rule was reviewed")
    return {"source": ref, "source_sha256": digest, "quote": quote}


def validate_rule(rule: dict) -> None:
    if not isinstance(rule, dict) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", str(rule.get("id", ""))):
        raise ConfigError("a security rule needs a simple, unique id")
    if rule.get("decision") not in ("in_scope", "out_of_scope") or not str(rule.get("statement", "")).strip():
        raise ConfigError("a security rule needs decision and statement")
    selectors = rule.get("match")
    if not isinstance(selectors, dict) or not selectors or set(selectors) - {"crash_classes", "functions", "files"}:
        raise ConfigError("rule match needs crash_classes, functions, or files")
    if any(not isinstance(values, list) or not values or any(not isinstance(x, str) or not x for x in values)
           for values in selectors.values()):
        raise ConfigError("rule match fields must be nonempty lists of patterns")


def load_policy(path: Path, source: Path, project: str) -> dict:
    data = read_proxy(path, project)
    active, inactive = [], []
    seen = set()
    for rule in data["rules"]:
        try:
            validate_rule(rule)
            if rule["id"] in seen:
                raise ConfigError("duplicate rule id")
            seen.add(rule["id"])
            if rule.get("reviewed") is not True:
                raise ConfigError("pending human review")
            if not rule.get("source_sha256"):
                raise ConfigError("reviewed rule has no source fingerprint")
            citation(rule, source, path, data.get("repository", ""))
            active.append(rule)
        except ConfigError as exc:
            inactive.append({"id": rule.get("id", "") if isinstance(rule, dict) else "", "reason": str(exc)})
    return {**data, "path": str(path), "active_rules": active, "inactive_rules": inactive}


def propose_rules(path: Path, project: str, source: Path, rules: list[dict]) -> list[dict]:
    data = read_proxy(path, project)
    if not data.get("repository"):
        data["repository"] = repository_name(source)
    ids = {r.get("id") for r in data["rules"] if isinstance(r, dict)}
    outcomes = []
    for candidate in rules:
        try:
            validate_rule(candidate)
            if candidate["id"] in ids:
                raise ConfigError("rule id already exists")
            rule = {k: candidate[k] for k in ("id", "decision", "statement", "source", "quote", "match") if k in candidate}
            rule.update(citation(rule, source, path, data.get("repository", "")))
            rule.update(reviewed=False, proposed_at=_stamp())
            data["rules"].append(rule)
            ids.add(rule["id"])
            outcomes.append({"id": rule["id"], "status": "pending_review"})
        except ConfigError as exc:
            outcomes.append({"id": candidate.get("id", "") if isinstance(candidate, dict) else "", "status": "rejected", "reason": str(exc)})
    if any(r["status"] == "pending_review" for r in outcomes):
        write_proxy(path, data)
    return outcomes


def review_rule(path: Path, rule_id: str, source: Path, *, accept: bool) -> dict:
    data = read_proxy(path)
    rule = next((r for r in data["rules"] if isinstance(r, dict) and r.get("id") == rule_id), None)
    if rule is None:
        raise ConfigError(f"unknown rule {rule_id}")
    validate_rule(rule)
    if accept:
        # A reviewer may deliberately refresh a stale rule against new docs.
        fresh = {k: v for k, v in rule.items() if k != "source_sha256"}
        rule.update(citation(fresh, source, path, data.get("repository", "")))
    rule.update(reviewed=accept, reviewed_at=_stamp())
    write_proxy(path, data)
    return rule


def eligible(rule: dict, crash: dict) -> bool:
    frames = crash.get("top_frames") or []
    values = {"crash_classes": [crash.get("crash_class", "")],
              "functions": [f[0] for f in frames], "files": [f[1] for f in frames]}
    return all(any(fnmatch.fnmatchcase(value, pattern) for value in values[key] for pattern in patterns)
               for key, patterns in rule["match"].items())


def evaluate(policy: dict, crash: dict, assessment: dict) -> dict:
    applicable = [r for r in policy["active_rules"] if eligible(r, crash)]
    observations = {item.get("rule_id"): item for item in assessment.get("rules", []) if isinstance(item, dict)}
    unresolved, matches = [], []
    for rule in applicable:
        item = observations.get(rule["id"], {})
        if type(item.get("applies")) is not bool or not str(item.get("evidence", "")).strip():
            if rule["decision"] == "out_of_scope":
                unresolved.append(rule["id"])
            continue
        if item["applies"]:
            matches.append(rule)
    denied = [r for r in matches if r["decision"] == "out_of_scope"]
    if denied:
        decision, reason = "out_of_scope", "Matches a reviewed upstream exclusion."
    elif unresolved:
        decision, reason = "needs_review", "The potentially applicable exclusions were not resolved: " + ", ".join(unresolved)
    elif any(r["decision"] == "in_scope" for r in matches):
        decision, reason = "in_scope", "Matches a reviewed upstream inclusion."
    elif crash.get("crash_class") in MEMORY_SAFETY and assessment.get("attacker_controlled") is True and assessment.get("evidence"):
        decision, reason = "in_scope", "Unambiguous memory-safety fault on an evidenced attacker-controlled path."
    else:
        decision, reason = "needs_review", "No cited policy establishes that this crash is security-relevant."
    return {"decision": decision, "reason": reason,
            "rules": [{"id": r["id"], "decision": r["decision"], "source": r["source"],
                       "source_sha256": r["source_sha256"], "quote": r["quote"]} for r in matches],
            "unresolved_rules": unresolved, "assessment": assessment,
            "inactive_rules": policy["inactive_rules"]}


def import_upstream_statement(proxy: Path, url: str, *, repository: str) -> dict:
    """Read a cited GitHub issue/comment; never post or modify anything upstream."""
    parsed = urllib.parse.urlparse(url)
    match = re.fullmatch(r"/([^/]+)/([^/]+)/(?:issues|pull)/(\d+)", parsed.path.rstrip("/"))
    if parsed.scheme != "https" or parsed.netloc != "github.com" or not match or parsed.query:
        raise ConfigError("use a github.com issue URL or its #issuecomment-N permalink")
    owner, repo, number = match.groups()
    repo_name = f"{owner}/{repo}".lower()
    if not repository or repo_name != repository.removesuffix(".git").lower():
        raise ConfigError("feedback URL does not belong to the configured upstream repository")
    if parsed.fragment:
        comment = re.fullmatch(r"issuecomment-(\d+)", parsed.fragment)
        if not comment:
            raise ConfigError("use an #issuecomment-N permalink")
        endpoint = f"repos/{owner}/{repo}/issues/comments/{comment.group(1)}"
    else:
        endpoint = f"repos/{owner}/{repo}/issues/{number}"
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "FBv3-upstream-verification"}
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if token:
        headers["Authorization"] = "Bearer " + token
    try:
        request = urllib.request.Request("https://api.github.com/" + endpoint, headers=headers)
        with urllib.request.urlopen(request, timeout=30) as response:
            raw = response.read(2 * 1024 * 1024 + 1)
        if len(raw) > 2 * 1024 * 1024:
            raise ConfigError("upstream response is too large")
        item = json.loads(raw)
    except (OSError, ValueError, urllib.error.HTTPError) as exc:
        raise ConfigError(f"could not read upstream statement: {exc}") from exc
    if item.get("html_url", "").rstrip("/") != url.rstrip("/"):
        raise ConfigError("the upstream response does not match the cited permalink")
    doc = {"url": url, "repository": repo_name, "author": item.get("user", {}).get("login", ""),
           "author_association": item.get("author_association", ""),
           "verified_maintainer": item.get("author_association") in ("OWNER", "MEMBER", "COLLABORATOR"),
           "body": item.get("body") or "", "fetched_at": _stamp(), "updated_at": item.get("updated_at", "")}
    path = _document_path(proxy, url)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n")
    return doc


def new_feedback(*, project: str, finding_id: str, decision: str, message: str, source: str,
                 document: dict | None = None) -> dict:
    if decision not in DECISIONS or not message.strip() or not source.strip():
        raise ConfigError("feedback needs a valid decision, message, and upstream source")
    return {"id": uuid.uuid4().hex, "project": project, "finding_id": finding_id,
            "decision": decision, "message": message, "source": source,
            "document": document or {}, "created_at": _stamp()}


def save_feedback(proxy: Path, feedback: dict) -> None:
    dest = proxy.parent / "feedback" / (feedback["id"] + ".json")
    dest.parent.mkdir(parents=True, exist_ok=True)
    with dest.open("x") as stream:
        json.dump(feedback, stream, indent=2, ensure_ascii=False)
        stream.write("\n")


def feedback_for(proxy: Path, finding_id: str = "") -> list[dict]:
    found = []
    for path in sorted((proxy.parent / "feedback").glob("*.json")):
        item = json.loads(path.read_text())
        if not finding_id or item.get("finding_id") == finding_id:
            found.append(item)
    return found
