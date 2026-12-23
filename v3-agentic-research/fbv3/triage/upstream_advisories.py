"""Public, package-bound GitHub advisories and immutable upstream fix evidence."""
from __future__ import annotations

import json
import re
import time
import urllib.parse
from pathlib import Path

from fbv3.discovery import policy
from fbv3.common.config import ConfigError
from fbv3.common.files import atomic_text
from fbv3.core.jvm.packages import maven_packages
from fbv3.triage import upstream_repositories as repositories

GHSA = r"GHSA-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}"
SHA = r"(?:[0-9a-f]{40}|[0-9a-f]{64})"


def _repo_reference(url, repository: str) -> bool:
    return repositories.reference(url, repository)


def _commit_sha(url: str, repository: str) -> str:
    return repositories.commit_sha(url, repository)


def _digest(value) -> str:
    return policy._hash(json.dumps(value, sort_keys=True, ensure_ascii=False).encode())


def _project_reference(reference: str, project_url: str) -> bool:
    """Match a declared project subtree, never a shared hosting origin alone."""
    def parts(value, *, base=False):
        try:
            url = urllib.parse.urlsplit(value)
            path = urllib.parse.unquote(url.path).rstrip("/")
            if (url.scheme != "https" or not url.hostname or url.username or url.password
                    or base and (url.query or url.fragment)
                    or url.port not in (None, 443) or "\\" in path
                    or any(part in (".", "..") for part in path.split("/"))):
                return None
            return url.hostname.lower(), path
        except (TypeError, ValueError):
            return None
    base, target = parts(project_url, base=True), parts(reference)
    return bool(base and target and base[1] and base[0] == target[0]
                and (target[1] == base[1] or target[1].startswith(base[1] + "/")))


def _read_cached(proxy: Path, category: str, identity, *, max_age: int | None):
    path = proxy.parent / (category + "-cache") / (_digest(identity) + ".json")
    try:
        saved = json.loads(path.read_text())
        age = time.time() - saved["fetched_at"]
        if age >= 0 and (max_age is None or age < max_age) and _digest(saved["result"]) == saved["sha256"]:
            return saved
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return None


def _cached(proxy: Path, category: str, identity, fetch, *, cache_seconds: int, refresh: bool):
    if cache_seconds and not refresh:
        saved = _read_cached(proxy, category, identity, max_age=cache_seconds)
        if saved is not None:
            return saved["result"]
    result = fetch()
    if cache_seconds:
        path = proxy.parent / (category + "-cache") / (_digest(identity) + ".json")
        atomic_text(path, json.dumps({"fetched_at": time.time(), "result": result, "sha256": _digest(result)},
                                    ensure_ascii=False) + "\n")
    return result


def _commit(proxy: Path, url: str, repository: str, *, cache_seconds: int, refresh: bool, deadline):
    repository = repositories.identity(repository) or repository
    sha = _commit_sha(url, repository)
    if not sha:
        raise ConfigError("fix commit must belong to the selected upstream repository")
    if repositories.url(repository).split("/", 3)[2] != "github.com":
        return _cached(proxy, "commit", [2, repositories.identity(repository), sha],
            lambda: repositories.commit(repository, url, deadline), cache_seconds=cache_seconds, refresh=refresh)
    def fetch():
        data = policy._fetch_github(f"repos/{repository}/commits/{sha}?per_page=100", deadline)
        if not isinstance(data, dict) or data.get("sha") != sha or _commit_sha(data.get("html_url", ""), repository) != sha:
            raise ConfigError("commit response does not match the selected upstream revision")
        rows = data.get("files")
        if not isinstance(rows, list):
            raise ConfigError("commit response has no changed-file list")
        files = []
        for row in rows:
            if not isinstance(row, dict) or not isinstance(row.get("filename"), str):
                raise ConfigError("commit response has an invalid changed file")
            patch = row.get("patch")
            if patch is not None and not isinstance(patch, str):
                raise ConfigError("commit patch is not text")
            files.append({key: row[key] for key in ("filename", "previous_filename", "status", "sha", "blob_url") if key in row}
                         | {"patch": patch or "", "patch_available": patch is not None,
                            "patch_sha256": policy._hash((patch or "").encode())})
        return {"url": url, "sha": sha, "message": (data.get("commit") or {}).get("message", ""),
                "files": files, "files_retained": len(files), "files_truncated": len(rows) >= 100}
    return _cached(proxy, "commit", [1, repository.lower(), sha], fetch,
                   cache_seconds=cache_seconds, refresh=refresh)


def _candidate(item, repository: str, packages: list[dict]) -> dict | None:
    if not isinstance(item, dict) or item.get("type") != "reviewed" or item.get("withdrawn_at"):
        return None
    ghsa = item.get("ghsa_id", "")
    url = "https://github.com/advisories/" + ghsa if isinstance(ghsa, str) else ""
    if not re.fullmatch(GHSA, str(ghsa)) or item.get("html_url") != url:
        raise ConfigError("public advisory response has an invalid identity")
    references = [entry for entry in item.get("references") or [] if isinstance(entry, str)]
    source = item.get("source_code_location") or ""
    selected_repository = repositories.identity(repository)
    if not selected_repository:
        return None
    names = {package["name"] for package in packages}
    affected = [row for row in item.get("vulnerabilities") or [] if isinstance(row, dict)
                and isinstance(row.get("package"), dict) and row["package"].get("ecosystem") == "maven"
                and row["package"].get("name") in names]
    if not affected:
        return None
    binding = None
    if (repositories.identity(source) != selected_repository
            and not any(_repo_reference(link, repository) for link in references)):
        # Older reviewed advisories often identify an official project security
        # page instead of its GitHub mirror. Bind that page to the exact POM
        # that supplied an affected package; a package name alone is insufficient.
        if source:
            return None
        affected_names = {row["package"]["name"] for row in affected}
        for package in packages:
            if package["name"] not in affected_names:
                continue
            reference = next((link for link in references
                              if _project_reference(link, package.get("project_url", ""))), "")
            if reference:
                binding = {"kind": "declared_maven_project", "repository": selected_repository,
                    **{key: package[key] for key in ("coordinate", "manifest", "manifest_sha256", "project_url")},
                    "reference": reference}
                break
        if binding is None:
            return None
    body = item.get("description") or ""
    if not isinstance(body, str):
        raise ConfigError("public advisory description is not text")
    return {"url": url, "title": item.get("summary") or ghsa, "body": body,
            "body_sha256": policy._hash(body.encode()), "kind": "security_advisory", "state": "published",
            "author": "", "verified_maintainer": False, "updated_at": item.get("updated_at") or "",
            "advisory": {"ghsa_id": ghsa, "cve_id": item.get("cve_id") or "", "severity": item.get("severity") or "",
                "source_code_location": source, "references": references, "vulnerabilities": affected,
                "response_sha256": _digest(item), **({"repository_binding": binding} if binding else {})}, "commits": []}


def augment(proxy: Path, repository: str, source: Path, lookup: dict, *, limit: int,
            cache_seconds: int, refresh: bool, deadline) -> dict:
    """Add exact-package public candidates; the triager must still compare root causes."""
    inventory = maven_packages(source)
    packages = inventory["packages"]
    if not packages and not inventory["errors"]:
        return lookup
    result = {**lookup, "candidates": list(lookup.get("candidates") or [])}
    context = result["advisory_lookup"] = {"ecosystem": "maven", "packages": packages, "queries": [],
        "candidates_total": 0, "complete": False, "errors": list(inventory["errors"])}
    try:
        candidates = {}
        # GitHub accepts up to 1000 package@version selectors. Keep each URL bounded.
        groups = []
        for package in packages:
            if not groups or sum(len(row["coordinate"]) + 1 for row in groups[-1]) + len(package["coordinate"]) > 4000:
                groups.append([])
            groups[-1].append(package)
        for group in groups:
            selectors = [row["coordinate"] for row in group]
            context["queries"].append(selectors)
            endpoint = "advisories?" + urllib.parse.urlencode({"type": "reviewed", "ecosystem": "maven",
                "affects": ",".join(selectors), "per_page": 100})
            identity = [2, repositories.identity(repository), selectors]
            try:
                rows = _cached(proxy, "advisory-query", identity,
                    lambda: policy._fetch_github(endpoint, deadline), cache_seconds=cache_seconds, refresh=refresh)
            except (OSError, ValueError) as exc:
                saved = _read_cached(proxy, "advisory-query", identity, max_age=None) if cache_seconds else None
                if saved is None or not isinstance(saved["result"], list):
                    raise
                # Previously fetched public evidence remains useful when a
                # refresh fails. Revalidate its package/repository binding, but
                # retain the failure so stale data cannot clear the lookup gate.
                rows = saved["result"]
                context["errors"].append(str(exc))
                context.setdefault("retained_queries", []).append({"selectors": selectors,
                    "fetched_at": saved["fetched_at"], "response_sha256": saved["sha256"],
                    "refresh_error": str(exc)})
            if not isinstance(rows, list):
                raise ConfigError("public advisory response is not a list")
            if len(rows) >= 100:
                context["errors"].append("Public advisory query reached its 100-result bound")
            for row in rows:
                item = _candidate(row, repository, group)
                if item:
                    candidates[item["url"]] = item
        context["candidates_total"] = len(candidates)
        # Review oldest advisories first: historical releases commonly have an
        # early fix with no public issue, while newer unrelated fixes dominate search.
        selected = sorted(candidates.values(), key=lambda item: (item["advisory"]["cve_id"], item["url"]))[:limit]
        if len(candidates) > len(selected):
            context["errors"].append("Public advisory candidates exceed the configured upstream review limit")
        for item in selected:
            for url in dict.fromkeys(item["advisory"]["references"]):
                if not _commit_sha(url, repository):
                    continue
                if len(item["commits"]) >= 3:
                    item["commits_truncated"] = True
                    break
                try:
                    item["commits"].append(_commit(proxy, url, repository, cache_seconds=cache_seconds,
                                                   refresh=refresh, deadline=deadline))
                except (OSError, ValueError) as exc:
                    item["commits"].append({"url": url, "error": str(exc)})
            result["candidates"].append(item)
        context["complete"] = not context["errors"]
    except (OSError, ValueError) as exc:
        context["errors"].append(str(exc))
    if context["errors"]:
        result["error"] = "; ".join(filter(None, [result.get("error"), *context["errors"]]))
    return result
