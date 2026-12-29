"""Bind public forge references and immutable fixes to one selected repository."""
from __future__ import annotations

import json
import re
import time
import urllib.parse
import urllib.request

from fbv3.common.config import ConfigError

SHA = r"(?:[0-9a-f]{40}|[0-9a-f]{64})"
MAX_RESPONSE = 2 * 1024 * 1024
# Public GitLab sites whose projects can be read without an account.
GITLAB_HOSTS = ("gitlab.com", "gitlab.freedesktop.org", "gitlab.gnome.org", "code.videolan.org", "invent.kde.org", "salsa.debian.org")


def _object(value):
    return value if isinstance(value, dict) else {}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, newurl):
        raise ConfigError("public forge API redirected away from the selected endpoint")


def identity(value: str) -> str:
    from fbv3.discovery.policy import github_repository
    from fbv3.common.source import repository_identity
    if not isinstance(value, str) or not value:
        return ""
    if re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", value):
        return github_repository("https://github.com/" + value)
    if "://" not in value and not value.startswith("git@"):
        value = "https://" + value
    try:
        canonical = repository_identity(value)
    except ValueError:
        return ""
    if not canonical:
        return ""
    if github_repository(value):
        return canonical.lower()
    host, _, path = canonical.partition("/")
    if not host or not path or any(part in ("", ".", "..") for part in path.split("/")):
        return ""
    canonical = canonical.lower() if host in ("bitbucket.org", *GITLAB_HOSTS) else canonical
    return "https://" + canonical


def gitlab_host(repository: str) -> str:
    host = urllib.parse.urlsplit(url(repository)).netloc
    return host if host in GITLAB_HOSTS else ""


def url(repository: str) -> str:
    canonical = identity(repository)
    if not canonical:
        return ""
    return canonical if canonical.startswith("https://") else "https://github.com/" + canonical


def reference(value: str, repository: str) -> bool:
    if not isinstance(value, str) or not (base := url(repository)):
        return False
    try:
        parsed, selected = urllib.parse.urlsplit(value), urllib.parse.urlsplit(base)
        candidate_path, selected_path = parsed.path, selected.path
        if selected.hostname in ("github.com", "bitbucket.org", *GITLAB_HOSTS):
            candidate_path, selected_path = candidate_path.lower(), selected_path.lower()
        return (parsed.scheme == "https" and parsed.netloc.lower() == selected.netloc.lower() and not parsed.query
                and (candidate_path.rstrip("/") == selected_path
                     or candidate_path.startswith(selected_path + "/")))
    except ValueError:
        return False


def commit_sha(value: str, repository: str) -> str:
    if not reference(value, repository):
        return ""
    parsed, selected = urllib.parse.urlsplit(value), urllib.parse.urlsplit(url(repository))
    marker = {"github.com": "/commit/", "bitbucket.org": "/commits/", **dict.fromkeys(GITLAB_HOSTS, "/-/commit/")}.get(selected.hostname)
    if not marker or parsed.fragment:
        return ""
    match = re.fullmatch(re.escape(selected.path + marker) + "(" + SHA + ")", parsed.path, re.I)
    return match[1].lower() if match else ""


def _read(address: str, deadline, *, text: bool = False):
    """Only the listed public APIs; never forward GitHub credentials."""
    parsed = urllib.parse.urlsplit(address)
    if (parsed.scheme != "https" or parsed.username or parsed.password or parsed.port is not None
            or not (parsed.netloc == "api.bitbucket.org" and parsed.path.startswith("/2.0/repositories/")
                    or parsed.netloc in GITLAB_HOSTS and parsed.path.startswith("/api/v4/projects/"))):
        raise ConfigError("unsupported public forge API")
    remaining = 30 if deadline is None else min(30, deadline - time.monotonic())
    if remaining <= 0:
        raise ConfigError("no time left for the upstream lookup")
    request = urllib.request.Request(address, headers={"Accept": "text/plain" if text else "application/json",
                                                       "User-Agent": "FuzzingBrain/0.1"})
    with urllib.request.build_opener(_NoRedirect()).open(request, timeout=remaining) as response:
        if urllib.parse.urlsplit(response.url).netloc != parsed.netloc:
            raise ConfigError("public forge API redirected outside its host")
        raw = response.read(MAX_RESPONSE + 1)
    if len(raw) > MAX_RESPONSE:
        raise ConfigError("upstream response is too large")
    return raw.decode("utf-8") if text else json.loads(raw)


def commit(repository: str, address: str, deadline=None) -> dict:
    from fbv3.discovery.policy import _hash
    selected = urllib.parse.urlsplit(url(repository))
    sha = commit_sha(address, repository)
    if not sha:
        raise ConfigError("fix commit must belong to the selected upstream repository")
    path = selected.path.strip("/")
    files = []
    if selected.hostname == "bitbucket.org":
        if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", path):
            raise ConfigError("invalid public Bitbucket repository")
        base = "https://api.bitbucket.org/2.0/repositories/" + path + "/"
        data = _read(base + "commit/" + sha, deadline)
        if not isinstance(data, dict):
            raise ConfigError("commit response is not an object")
        html = _object(_object(data.get("links")).get("html")).get("href", "")
        full_name = _object(data.get("repository")).get("full_name")
        if (data.get("hash") != sha or commit_sha(html, repository) != sha
                or not isinstance(full_name, str) or full_name.lower() != path.lower()):
            raise ConfigError("commit response does not match the selected upstream revision")
        stats = _read(base + "diffstat/" + sha + "?pagelen=100", deadline)
        rows = stats.get("values") if isinstance(stats, dict) else None
        if not isinstance(rows, list):
            raise ConfigError("commit response has no changed-file list")
        retained_bytes = 0
        for row in rows[:20]:
            row = _object(row)
            name = _object(row.get("new")).get("path") or _object(row.get("old")).get("path")
            if not isinstance(name, str) or not name:
                raise ConfigError("commit response has an invalid changed file")
            patch = _read(base + "diff/" + sha + "?" + urllib.parse.urlencode({"path": name}), deadline, text=True)
            retained_bytes += len(patch.encode())
            if retained_bytes > MAX_RESPONSE:
                raise ConfigError("retained upstream commit patches are too large")
            files.append({"filename": name, "previous_filename": _object(row.get("old")).get("path", ""),
                "status": row.get("status", ""), "patch": patch, "patch_available": True,
                "patch_sha256": _hash(patch.encode()),
                "blob_url": url(repository) + "/src/" + sha + "/" + urllib.parse.quote(name, safe="/")})
        truncated = bool(stats.get("next")) or len(rows) > len(files)
    elif selected.hostname in GITLAB_HOSTS:
        if not re.fullmatch(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+", path):
            raise ConfigError("invalid public GitLab repository")
        base = "https://" + selected.hostname + "/api/v4/projects/" + urllib.parse.quote(path, safe="") + "/repository/commits/" + sha
        data = _read(base, deadline)
        if not isinstance(data, dict) or data.get("id") != sha or commit_sha(data.get("web_url", ""), repository) != sha:
            raise ConfigError("commit response does not match the selected upstream revision")
        rows = _read(base + "/diff?per_page=100", deadline)
        if not isinstance(rows, list):
            raise ConfigError("commit response has no changed-file list")
        for row in rows:
            name = row.get("new_path") or row.get("old_path") if isinstance(row, dict) else None
            patch = row.get("diff") if isinstance(row, dict) else None
            if not isinstance(name, str) or not name or patch is not None and not isinstance(patch, str):
                raise ConfigError("commit response has an invalid changed file")
            available = isinstance(patch, str) and not row.get("too_large") and not row.get("collapsed")
            files.append({"filename": name, "previous_filename": row.get("old_path", ""),
                "status": "removed" if row.get("deleted_file") else "added" if row.get("new_file") else "renamed" if row.get("renamed_file") else "modified",
                "patch": patch or "", "patch_available": available,
                "patch_sha256": _hash((patch or "").encode()),
                "blob_url": url(repository) + "/-/blob/" + sha + "/" + urllib.parse.quote(name, safe="/")})
        truncated = len(rows) >= 100
    else:
        raise ConfigError("immutable commit inspection is unavailable for this upstream host")
    return {"url": address, "sha": sha, "message": data.get("message") or "", "files": files,
            "files_retained": len(files), "files_truncated": truncated}
