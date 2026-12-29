"""Read project-bound public GitLab issues and immutable merge-request diffs."""
from __future__ import annotations

import json
import re
import urllib.error
import urllib.parse

from fbv3.common.config import ConfigError
from fbv3.triage import upstream_repositories as repositories

FORMAT = "fbv3-gitlab-upstream-v2"
PAGES = {"issue": ("issues", "work_items"), "pr": ("merge_requests",)}  # the web pages of an item
SHA = re.compile(repositories.SHA)


def _hash(value):
    from fbv3.discovery.policy import _hash as digest
    return digest(json.dumps(value, sort_keys=True, ensure_ascii=False).encode())


def _reference(address, repository, kind, iid):
    return (type(iid) is int and iid > 0 and isinstance(address, str)
            and address.lower() in [f"{repository}/-/{page}/{iid}" for page in PAGES[kind]])


def project(repository: str, deadline=None):
    repository = repositories.identity(repository)
    parsed = urllib.parse.urlsplit(repository)
    path = parsed.path.strip("/")
    if not repositories.gitlab_host(repository) or not re.fullmatch(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+", path):
        raise ConfigError("a project on a public GitLab site is required")
    value = repositories._read("https://" + parsed.netloc + "/api/v4/projects/" + urllib.parse.quote(path, safe=""), deadline)
    if (not isinstance(value, dict) or type(value.get("id")) is not int or value["id"] <= 0
            or str(value.get("path_with_namespace", "")).lower() != path.lower()
            or repositories.identity(value.get("web_url", "")) != repository):
        raise ConfigError("GitLab project response does not match the selected repository")
    return repository, "https://" + parsed.netloc + "/api/v4/projects/" + str(value["id"]), value


def _pull_context(base, repository, iid, deadline):
    from fbv3.discovery.policy import _hash as digest
    endpoint = base + "/merge_requests/" + str(iid)
    def snapshot():
        value = repositories._read(endpoint, deadline)
        refs = value.get("diff_refs") if isinstance(value, dict) else None
        if (not isinstance(refs, dict) or not _reference(value.get("web_url"), repository, "pr", value.get("iid"))
                or value["iid"] != iid or any(not isinstance(refs.get(key), str) or not SHA.fullmatch(refs[key])
                                             for key in ("base_sha", "head_sha", "start_sha"))):
            raise ConfigError("GitLab merge request has no matching immutable diff references")
        return value, refs
    metadata, refs = snapshot()
    comparison_url = base + "/repository/compare?" + urllib.parse.urlencode({
        "from": refs["base_sha"], "to": refs["head_sha"], "straight": "true"})
    comparison = repositories._read(comparison_url, deadline)
    if (not isinstance(comparison, dict) or not isinstance(comparison.get("commit"), dict)
            or comparison["commit"].get("id") != refs["head_sha"]
            or not isinstance(comparison.get("diffs"), list)):
        raise ConfigError("GitLab commit comparison does not match the merge-request head")
    files = []
    for row in comparison["diffs"][:100]:
        name = row.get("new_path") or row.get("old_path") if isinstance(row, dict) else None
        patch = row.get("diff") if isinstance(row, dict) else None
        if not isinstance(name, str) or not name or patch is not None and not isinstance(patch, str):
            raise ConfigError("GitLab merge-request diff has an invalid changed file")
        files.append({"filename": name, "previous_filename": row.get("old_path", ""),
            "patch": patch or "", "patch_available": isinstance(patch, str) and not row.get("too_large") and not row.get("collapsed"),
            "patch_sha256": digest((patch or "").encode()),
            "blob_url": repository + "/-/blob/" + refs["head_sha"] + "/" + urllib.parse.quote(name, safe="/")})
    if snapshot()[1] != refs:
        raise ConfigError("GitLab merge-request base/head changed while its diff was read")
    count = len(comparison["diffs"])
    declared_count = metadata.get("changes_count")
    exact_count = int(declared_count) if re.fullmatch(r"[0-9]+", str(declared_count)) else None
    result = {"url": metadata["web_url"], "base_sha": refs["base_sha"], "head_sha": refs["head_sha"],
        "start_sha": refs["start_sha"], "comparison_source": "gitlab_repository_compare",
        "comparison_url": comparison_url, "comparison_sha256": _hash(comparison),
        "merged": metadata.get("state") == "merged", "merge_commit_sha": metadata.get("merge_commit_sha") or "",
        "changed_files": exact_count, "comparison_files": count, "files_retained": len(files),
        "files_truncated": bool(comparison.get("compare_timeout")) or exact_count is None
            or count != exact_count or count > len(files),
        "patches_truncated": any(not row["patch_available"] for row in files), "files": files}
    result["content_sha256"] = _hash(result)
    return result


def lookup(proxy, repository, crash, *, limit, cache_seconds, refresh, deadline):
    from fbv3.discovery import policy
    from fbv3.triage.upstream_advisories import _cached
    if cache_seconds < 0:
        raise ConfigError("upstream lookup cache duration must be nonnegative")
    result = {"repository": repository, "queries": [], "candidates": [], "error": ""}
    context = result["forge_lookup"] = {"format": FORMAT, "project_id": 0, "project_url": repository,
        "query_receipts": [], "candidate_receipts": [], "complete": False}
    try:
        repository, base, metadata = project(repository, deadline)
        result["repository"] = context["project_url"] = repository
        context["project_id"] = metadata["id"]
        if metadata.get("issues_enabled") is False or metadata.get("merge_requests_enabled") is False:
            raise ConfigError("the selected GitLab project does not expose both issue and merge-request services")
        terms = policy._issue_search_terms(crash)
        if not terms:
            raise ConfigError("the located fault has no searchable source symbol or filename")
        found, lists = {}, []
        def fetch(endpoint):
            return _cached(proxy, "gitlab-api", [1, repository, endpoint],
                lambda: repositories._read(endpoint, deadline), cache_seconds=cache_seconds, refresh=refresh)
        def search(term):
            any_found = False
            for kind, collection in (("issue", "issues"), ("pr", "merge_requests")):
                query = f'repo:{repository} is:{kind} "{term}"'
                endpoint = base + "/" + collection + "?" + urllib.parse.urlencode({"search": term,
                    "scope": "all", "state": "all", "in": "title,description", "per_page": 100})
                result["queries"].append(query)
                rows = fetch(endpoint)
                if not isinstance(rows, list):
                    raise ConfigError("GitLab search response is not a list")
                for row in rows:
                    if (not isinstance(row, dict) or not _reference(row.get("web_url"), repository, kind, row.get("iid"))
                            or row.get("project_id" if kind == "issue" else "target_project_id") != metadata["id"]):
                        raise ConfigError("GitLab search returned an item outside the selected project")
                    found[row["web_url"]] = kind, row
                context["query_receipts"].append({"query": query, "kind": kind, "term": term,
                    "endpoint": endpoint, "result_count": len(rows), "response_sha256": _hash(rows),
                    "result_urls": [row["web_url"] for row in rows]})
                lists.append([row["web_url"] for row in rows])
                any_found |= bool(rows)
            return any_found
        for term in terms:
            if search(term):
                break
        for term in policy._issue_behavior_terms(crash):
            search(term)
        # Alternate issue and merge-request hits, as the GitHub lookup does: many reports cannot hide a matching fix.
        ordered = dict.fromkeys(rows[i] for i in range(limit) for rows in lists if i < len(rows))
        selected = sorted(ordered, key=lambda item: not re.search(r"\bCVE-\d{4}-\d+\b", str(found[item][1].get("title", "")), re.I))
        for address in selected[:limit]:
            kind, row = found[address]
            body = row.get("description") or ""
            if not isinstance(body, str):
                raise ConfigError("GitLab upstream description is not text")
            candidate = {"url": address, "title": row.get("title") or "", "kind": "issue" if kind == "issue" else "pull_request",
                "state": row.get("state") or "", "body": body, "body_sha256": policy._hash(body.encode()),
                "author": repositories._object(row.get("author")).get("username", ""), "verified_maintainer": False,
                "updated_at": row.get("updated_at") or ""}
            collection = "issues" if kind == "issue" else "merge_requests"
            try:
                notes = fetch(base + "/" + collection + "/" + str(row["iid"]) + "/notes?sort=desc&order_by=created_at&per_page=100")
            except urllib.error.HTTPError as exc:
                if exc.code not in (401, 403):
                    raise
                notes = []
                candidate["context_error"] = "this GitLab site shows comments only to signed-in users"
            if not isinstance(notes, list):
                raise ConfigError("GitLab upstream notes are not a list")
            comments = []
            for note in notes:
                if not isinstance(note, dict) or type(note.get("id")) is not int or not isinstance(note.get("body"), str):
                    raise ConfigError("GitLab upstream note is malformed")
                if note.get("system"):
                    continue
                comments.append({"url": address + "#note_" + str(note["id"]), "body": note["body"],
                    "body_sha256": policy._hash(note["body"].encode()), "full_body_sha256": policy._hash(note["body"].encode()),
                    "author": repositories._object(note.get("author")).get("username", ""), "verified_maintainer": False})
            candidate.update(comments=comments, comments_truncated="context_error" in candidate or len(notes) >= 100)
            if kind == "pr":
                try:
                    candidate["pull_request"] = _pull_context(base, repository, row["iid"], deadline)
                except (OSError, ValueError) as exc:
                    candidate["pull_request"] = {"url": address, "error": str(exc)}
            result["candidates"].append(candidate)
            context["candidate_receipts"].append({"url": address, "body_sha256": candidate["body_sha256"],
                "context_sha256": _hash(candidate)})
        context["complete"] = True
    except (OSError, ValueError) as exc:
        result["error"] = str(exc)
    context["content_sha256"] = _hash(context)
    return result


def completed(lookup):
    """Check the retained project identity, paired searches and candidate receipts."""
    context = lookup.get("forge_lookup")
    if (not isinstance(context, dict) or context.get("format") != FORMAT or context.get("complete") is not True
            or type(context.get("project_id")) is not int or context["project_id"] <= 0
            or not isinstance(context.get("project_url"), str)
            or context.get("project_url") != lookup.get("repository")
            or repositories.identity(context["project_url"]) != context["project_url"]
            or not repositories.gitlab_host(context["project_url"])
            or _hash({key: value for key, value in context.items() if key != "content_sha256"}) != context.get("content_sha256")):
        return False
    receipts = context.get("query_receipts")
    if (not isinstance(receipts, list) or not all(isinstance(row, dict) for row in receipts)
            or [row.get("query") for row in receipts] != lookup.get("queries")):
        return False
    searched = {"issue": set(), "pr": set()}
    found = set()
    for row in receipts:
        kind, term = row.get("kind"), row.get("term")
        if kind not in searched or not isinstance(term, str) or not term or row.get("query") != f'repo:{context["project_url"]} is:{kind} "{term}"':
            return False
        collection = "issues" if kind == "issue" else "merge_requests"
        endpoint = "https://" + repositories.gitlab_host(context["project_url"]) + "/api/v4/projects/" + str(context["project_id"]) + "/" + collection + "?" + urllib.parse.urlencode({
            "search": term, "scope": "all", "state": "all", "in": "title,description", "per_page": 100})
        if (row.get("endpoint") != endpoint or type(row.get("result_count")) is not int or not 0 <= row["result_count"] <= 100
                or not re.fullmatch(r"[0-9a-f]{64}", str(row.get("response_sha256", "")))
                or not isinstance(row.get("result_urls"), list) or len(row["result_urls"]) != row["result_count"]
                or not all(isinstance(address, str) and re.fullmatch(
                    re.escape(context["project_url"]) + "/-/(?:" + "|".join(PAGES[kind]) + ")/[1-9][0-9]*", address.lower())
                           for address in row["result_urls"])):
            return False
        found.update(row["result_urls"])
        searched[kind].add(term)
    if not searched["issue"] or searched["issue"] != searched["pr"]:
        return False
    candidates = {row.get("url"): row for row in lookup.get("candidates") or [] if isinstance(row, dict)}
    retained = context.get("candidate_receipts")
    if (not isinstance(retained, list) or not all(isinstance(row, dict) for row in retained)
            or bool(retained) != bool(found) or not {row.get("url") for row in retained} <= found
            or {row.get("url") for row in retained} != {address for address in candidates
                if isinstance(address, str) and address.lower().startswith(context["project_url"] + "/-/")}):
        return False
    return all(row.get("url") in candidates
               and _hash(candidates[row["url"]]) == row.get("context_sha256")
               for row in retained)
