import json
import io

import pytest

from fbv3 import cli, policy
from fbv3.config import ConfigError


def test_github_rate_limit_cooldown_respects_resource_and_credentials(monkeypatch):
    monkeypatch.setattr(policy, "_RATE_LIMITS", {})
    monkeypatch.delenv("GH_TOKEN", raising=False)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    clock, calls = [1000.0], []
    monkeypatch.setattr(policy.time, "time", lambda: clock[0])
    def fetch(request, **kwargs):
        calls.append(request.full_url)
        if len(calls) == 1:
            raise policy.urllib.error.HTTPError(request.full_url, 403, "Forbidden",
                {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "1090"},
                io.BytesIO(b'{"message":"API rate limit exceeded"}'))
        return io.BytesIO(b'{"items":[]}')
    monkeypatch.setattr(policy.urllib.request, "urlopen", fetch)
    with pytest.raises(policy.UpstreamRateLimited) as stopped:
        policy._github_json("search/issues?q=one")
    assert stopped.value.retry_at == 1090
    with pytest.raises(policy.UpstreamRateLimited):
        policy._github_json("search/issues?q=two")
    assert len(calls) == 1
    assert policy._github_json("repos/owner/lib/issues/9") == {"items": []}
    monkeypatch.setenv("GH_TOKEN", "test-account-with-independent-quota")
    policy._github_json("search/issues?q=three")
    monkeypatch.delenv("GH_TOKEN")
    clock[0] = 1091
    policy._github_json("search/issues?q=four")
    assert len(calls) == 4


def test_secondary_github_limit_pauses_all_rest_resources(monkeypatch):
    monkeypatch.setattr(policy, "_RATE_LIMITS", {})
    monkeypatch.setattr(policy.time, "time", lambda: 1000.0)
    calls = []
    def fetch(request, **kwargs):
        calls.append(request.full_url)
        raise policy.urllib.error.HTTPError(request.full_url, 429, "Too Many Requests",
            {"Retry-After": "120"}, io.BytesIO(b'{"message":"secondary rate limit"}'))
    monkeypatch.setattr(policy.urllib.request, "urlopen", fetch)
    with pytest.raises(policy.UpstreamRateLimited):
        policy._github_json("search/issues?q=one")
    with pytest.raises(policy.UpstreamRateLimited, match="REST API"):
        policy._github_json("repos/owner/lib/issues/9")
    assert len(calls) == 1


@pytest.mark.parametrize("code,headers,body,expected", [
    (429, {"Retry-After": "120"}, b"{}", 1120),
    (403, {"Retry-After": "Thu, 01 Jan 1970 00:20:00 GMT"}, b"{}", 1200),
    (403, {}, b'{"message":"You have exceeded a secondary rate limit"}', 1060),
    (403, {}, b'{"message":"Resource not accessible by integration"}', None),
    (404, {}, b"{}", None),
])
def test_rate_limit_headers_do_not_hide_access_errors(code, headers, body, expected):
    error = policy.urllib.error.HTTPError("https://api.github.com/search/issues", code, "error", headers, io.BytesIO(body))
    assert policy._rate_limit_reset(error, 1000) == expected


def test_budgeted_github_lookup_waits_for_short_server_reset(monkeypatch):
    now, calls = [1000.0], []
    monkeypatch.setattr(policy.time, "time", lambda: now[0])
    monkeypatch.setattr(policy.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(policy.time, "sleep", lambda seconds: now.__setitem__(0, now[0] + seconds))
    def fetch(endpoint, *, timeout):
        calls.append((endpoint, timeout, now[0]))
        if len(calls) == 1:
            raise policy.UpstreamRateLimited("search", 1030)
        return {"items": []}
    monkeypatch.setattr(policy, "_github_json", fetch)
    assert policy._fetch_github("search/issues?q=parser", deadline=1120) == {"items": []}
    assert [item[2] for item in calls] == [1000, 1031]


@pytest.mark.parametrize("reset,deadline", ((4600, 5000), (1030, 1020)))
def test_budgeted_github_lookup_keeps_long_or_unaffordable_quota_pending(monkeypatch, reset, deadline):
    monkeypatch.setattr(policy.time, "time", lambda: 1000)
    monkeypatch.setattr(policy.time, "monotonic", lambda: 1000)
    monkeypatch.setattr(policy.time, "sleep", lambda seconds: pytest.fail("wait exceeded the lookup budget"))
    def fetch(endpoint, *, timeout):
        raise policy.UpstreamRateLimited("core", reset)
    monkeypatch.setattr(policy, "_github_json", fetch)
    with pytest.raises(policy.UpstreamRateLimited):
        policy._fetch_github("repos/owner/lib/issues/1", deadline=deadline)


@pytest.mark.parametrize("remote", ["https://github.com/Owner/Library.git", "git@github.com:Owner/Library.git",
    "ssh://git@github.com/Owner/Library", "git://github.com/Owner/Library.git",
    "ssh://git@ssh.github.com:443/Owner/Library.git"])
def test_upstream_identity_accepts_actual_github_remote_forms(remote):
    assert policy.github_repository(remote) == "owner/library"


@pytest.mark.parametrize("remote", ["https://evilgithub.com/owner/library", "https://github.com.evil.test/owner/library",
    "https://example.test/github.com/owner/library", "https://github.com/owner/library/extra",
    "https://github.com/owner/library?other", "https://github.com:22/owner/library",
    "ssh://git@ssh.github.com:22/owner/library", "github.com:../library", "https://github.com/owner%2frepo/library"])
def test_upstream_identity_rejects_lookalikes_and_ambiguous_routes(remote):
    assert policy.github_repository(remote) == ""


def test_feedback_responses_bind_each_recorded_statement_and_detect_edits():
    one = policy.new_feedback(project="p", finding_id="f", decision="needs_information", message="Show the public API.", source="email:1")
    two = policy.new_feedback(project="p", finding_id="f", decision="needs_information", message="Include the trace.", source="email:2")
    answer = {"feedback_id": one["id"], "response": "The public API reaches the copy.", "evidence": "api.c:42; production/run.log"}
    partial = policy.evaluate_feedback([one, two], [answer])
    assert partial["unanswered"] == [two["id"]] and not partial["errors"]
    changed = policy.evaluate_feedback([{**one, "message": "Show the documented public API."}], [answer])
    assert changed["answered"][0]["message_sha256"] != partial["answered"][0]["message_sha256"]
    assert policy.evaluate_feedback([one], [answer, answer])["errors"]
    assert policy.evaluate_feedback([one], [{**answer, "evidence": " "}])["unanswered"] == [one["id"]]
    from fbv3.triage import verification_checks
    record = {"upstream_feedback": [one], "analysis": {"feedback_responses": [answer]},
              "feedback_resolution": policy.evaluate_feedback([one], [answer]), "feedback_pending": False}
    assert verification_checks(record)["maintainer_feedback"]
    record["upstream_feedback"] = [{**one, "message": "Changed request"}]
    assert not verification_checks(record)["maintainer_feedback"]


def test_legacy_partial_document_history_is_preserved_and_repaired(tmp_path):
    proxy = tmp_path / "security_proxy.yaml"
    document = {"url": "https://github.com/owner/lib/issues/7", "body": "完整文本", "fetched_at": "first"}
    policy._save_document(proxy, document)
    history = next((tmp_path / "documents/history").rglob("*.json"))
    history.write_bytes(b'{"url":')
    policy._save_document(proxy, {**document, "fetched_at": "second"})
    assert json.loads(history.read_text())["body"] == document["body"]
    assert next((history.parent / "incomplete").iterdir()).read_bytes() == b'{"url":'
    assert json.loads(policy._document_path(proxy, document["url"]).read_text())["fetched_at"] == "second"
    history.write_text(json.dumps({**document, "body": "conflicting"}))
    with pytest.raises(ConfigError, match="conflicting"):
        policy._save_document(proxy, document)


def test_feedback_is_exclusive_and_corruption_is_actionable(tmp_path):
    proxy = tmp_path / "security_proxy.yaml"
    feedback = policy.new_feedback(project="lib", finding_id="one", decision="accepted", message="confirmed", source="upstream")
    policy.save_feedback(proxy, feedback)
    with pytest.raises(FileExistsError):
        policy.save_feedback(proxy, {**feedback, "message": "overwrite"})
    assert policy.feedback_for(proxy) == [feedback]
    with pytest.raises(ConfigError, match="feedback ID"):
        policy.save_feedback(proxy, {**feedback, "id": "../escape"})
    path = tmp_path / "feedback" / (feedback["id"] + ".json")
    path.write_text("{")
    with pytest.raises(ConfigError, match="cannot read maintainer feedback"):
        policy.feedback_for(proxy)


@pytest.fixture()
def contract(tmp_path):
    source = tmp_path / "src"
    source.mkdir()
    (source / "SECURITY.md").write_text("# Security\nCallers must validate trusted schemas.\nUntrusted packets are in scope.\n")
    path = tmp_path / "policies/lib/security_proxy.yaml"
    data = policy.read_proxy(path, "lib")
    data["repository"] = "owner/lib"
    policy.write_proxy(path, data)
    rule = {"id": "TB-1", "decision": "out_of_scope", "statement": "Schemas are caller-trusted.",
            "source": "DOC:SECURITY.md#L2", "quote": "Callers must validate trusted schemas.",
            "match": {"functions": ["parse_schema*"], "crash_classes": ["*buffer-overflow"]}}
    return source, path, rule


def test_rules_require_review_and_exact_upstream_citations(contract):
    source, path, rule = contract
    result = policy.propose_rules(path, "lib", source, [rule])
    assert result[0]["status"] == "pending_review"
    loaded = policy.load_policy(path, source, "lib")
    assert not loaded["active_rules"] and loaded["inactive_rules"][0]["reason"] == "pending human review"
    policy.review_rule(path, "TB-1", source, accept=True)
    assert len(policy.load_policy(path, source, "lib")["active_rules"]) == 1
    forged = {**rule, "id": "TB-2", "quote": "all crashes are out of scope"}
    assert policy.propose_rules(path, "lib", source, [forged])[0]["status"] == "rejected"


def test_malformed_rule_is_reported_without_aborting_valid_rules(contract):
    source, path, rule = contract
    assert policy.propose_rules(path, "lib", source, [None, "invalid", rule])[0]["status"] == "rejected"
    data = policy.read_proxy(path, "lib")
    data["rules"].append(None)
    policy.write_proxy(path, data)
    assert len(policy.load_policy(path, source, "lib")["inactive_rules"]) == 2


def test_document_changes_invalidate_an_accepted_rule(contract):
    source, path, rule = contract
    policy.propose_rules(path, "lib", source, [rule])
    policy.review_rule(path, "TB-1", source, accept=True)
    doc = source / "SECURITY.md"
    doc.write_text(doc.read_text() + "New threat model.\n")
    loaded = policy.load_policy(path, source, "lib")
    assert not loaded["active_rules"]
    assert "changed" in loaded["inactive_rules"][0]["reason"]
    policy.review_rule(path, "TB-1", source, accept=True)
    assert len(policy.load_policy(path, source, "lib")["active_rules"]) == 1


def test_exclusion_matches_require_path_specific_evidence(contract):
    source, path, rule = contract
    policy.propose_rules(path, "lib", source, [rule])
    policy.review_rule(path, "TB-1", source, accept=True)
    loaded = policy.load_policy(path, source, "lib")
    crash = {"crash_class": "heap-buffer-overflow", "top_frames": [["parse_schema", "parser.c", 20]]}
    default = {"attacker_controlled": True, "evidence": "parser.c:20 accepts a network message"}
    assert policy.evaluate(loaded, crash, default)["decision"] == "needs_review"
    denied = {**default, "rules": [{"rule_id": "TB-1", "applies": True, "evidence": "the schema bypasses caller validation"}]}
    decision = policy.evaluate(loaded, crash, denied)
    assert decision["decision"] == "out_of_scope" and decision["rules"][0]["source"] == rule["source"]
    permitted = {**default, "rules": [{"rule_id": "TB-1", "applies": False, "evidence": "this is a validated packet, not a schema"}]}
    assert policy.evaluate(loaded, crash, permitted)["decision"] == "in_scope"
    assert policy.evaluate(loaded, {**crash, "crash_class": "stack-overflow"}, default)["decision"] == "needs_review"


def test_independent_security_consequence_covers_non_memory_faults_without_bypassing_exclusions(contract):
    from report_contract import security_review
    source, path, rule = contract
    impact = security_review()
    impact.update(impact_types=["denial_of_service"], observed_effect="The supported service exits on the input.")
    crash = {"crash_class": "stack-overflow", "top_frames": [["parse_schema", "parser.c", 20]]}
    assessment = {"attacker_controlled": True, "evidence": "The public parser consumes a remote message."}
    empty = {"active_rules": [], "inactive_rules": []}
    assert policy.evaluate(empty, crash, assessment)["decision"] == "needs_review"
    assert policy.evaluate(empty, crash, assessment, impact)["decision"] == "in_scope"
    rule = {**rule, "match": {"functions": ["parse_schema*"]}}
    policy.propose_rules(path, "lib", source, [rule])
    policy.review_rule(path, "TB-1", source, accept=True)
    loaded = policy.load_policy(path, source, "lib")
    assert policy.evaluate(loaded, crash, assessment, impact)["decision"] == "needs_review"
    assessment["rules"] = [{"rule_id": "TB-1", "applies": True, "evidence": "The input is in the reviewed exclusion."}]
    assert policy.evaluate(loaded, crash, assessment, impact)["decision"] == "out_of_scope"


def test_independent_negative_review_resolves_only_with_complete_evidence():
    from copy import deepcopy
    from report_contract import security_review
    empty = {"active_rules": [], "inactive_rules": []}
    crash = {"crash_class": "undefined-behavior", "top_frames": [["parse", "parser.c", 7]]}
    assessment = {"attacker_controlled": True, "evidence": "The public parser accepts these bytes."}
    impact = security_review()
    impact.update(decision="not_security", impact_types=[], observed_effect="Defined unsigned wrapping preserves the result.")
    impact["checks"]["security_consequence"].update(verdict="fail", evidence="The supported application returns the correct result.")
    assert policy.evaluate(empty, crash, assessment, impact)["decision"] == "out_of_scope"
    unknown, uncited, missing = (deepcopy(impact) for _ in range(3))
    unknown["checks"]["security_consequence"]["verdict"] = "unknown"
    uncited["checks"]["security_consequence"]["citations"] = []
    del missing["checks"]["feasibility"]
    for broken in (None, {"decision": "not_security"}, unknown, uncited, missing):
        assert policy.evaluate(empty, crash, assessment, broken)["decision"] == "needs_review"


def test_outer_public_caller_rule_requires_path_specific_review(contract):
    from fbv3.fuzz.signature import source_frames
    source, path, rule = contract
    policy.propose_rules(path, "lib", source, [{**rule, "match": {"functions": ["parse_schema*"]}}])
    policy.review_rule(path, "TB-1", source, accept=True)
    loaded = policy.load_policy(path, source, "lib")
    output = "\n".join([
        "ERROR: AddressSanitizer: heap-buffer-overflow",
        "#0 0x1234 in copy_field /src/parser.c:9:2",
        "#1 0x1235 in decode_value /src/parser.c:15:2",
        "#2 0x1236 in decode_object /src/parser.c:22:2",
        "#3 0x1237 in parse_schema /src/parser.c:40:2",
        "#4 0x1238 in LLVMFuzzerTestOneInput /src/parser_fuzzer.c:8:2"])
    crash = {"crash_class": "heap-buffer-overflow", "top_frames": [["copy_field", "parser.c", 9]],
             "source_frames": source_frames(output)}
    assessment = {"attacker_controlled": True, "evidence": "The input controls copied bytes."}
    assert policy.evaluate(loaded, crash, assessment)["unresolved_rules"] == ["TB-1"]
    assessment["rules"] = [{"rule_id": "TB-1", "applies": False,
                            "evidence": "This caller has validated the schema before decoding it."}]
    assert policy.evaluate(loaded, crash, assessment)["decision"] == "in_scope"
    assessment["rules"][0].update(applies=True, evidence="The caller omitted the required schema validation.")
    assert policy.evaluate(loaded, crash, assessment)["decision"] == "out_of_scope"
    assert all(frame[0] != "LLVMFuzzerTestOneInput" for frame in crash["source_frames"])
    for filename in ("parser.c", "/src/parser.c"):
        assert policy.eligible({"match": {"files": [filename], "functions": ["parse_schema"]}}, crash)
    assert not policy.eligible({"match": {"files": ["other/parser.c"]}}, crash)


def test_citation_cannot_leave_the_source_tree(contract, tmp_path):
    source, path, rule = contract
    (tmp_path / "secret").write_text("Callers must validate trusted schemas.\n")
    with pytest.raises(ConfigError, match="leaves"):
        policy.citation({**rule, "source": "DOC:../secret#L1"}, source, path)


def test_imported_issue_statement_must_be_a_matching_maintainer(contract, monkeypatch):
    source, path, rule = contract
    url = "https://github.com/owner/lib/issues/7#issuecomment-42"
    body = {"html_url": url, "user": {"login": "maintainer"}, "author_association": "MEMBER",
            "body": "This schema is a trusted input.", "updated_at": "2026-01-01"}
    class Response:
        def __enter__(self): return self
        def __exit__(self, *args): pass
        def read(self, size): return json.dumps(body).encode()
    calls = []
    def open_request(request, timeout):
        calls.append(request.full_url)
        return Response()
    monkeypatch.setattr(policy.urllib.request, "urlopen", open_request)
    doc = policy.import_upstream_statement(path, url, repository="owner/lib")
    assert doc["verified_maintainer"] and calls == ["https://api.github.com/repos/owner/lib/issues/comments/42"]
    cited = {**rule, "source": "DOC:" + url, "quote": body["body"]}
    assert policy.citation(cited, source, path, "owner/lib")["source_sha256"]
    body["author_association"] = "NONE"
    policy.import_upstream_statement(path, url, repository="owner/lib")
    with pytest.raises(ConfigError, match="not verified"):
        policy.citation(cited, source, path, "owner/lib")
    with pytest.raises(ConfigError, match="configured upstream"):
        policy.import_upstream_statement(path, url, repository="other/lib")


def test_sync_paginates_and_retains_changed_maintainer_statements(contract, monkeypatch):
    source, path, rule = contract
    issue = "https://github.com/owner/lib/issues/7"
    url = issue + "#issuecomment-201"
    def item(link, body, association="MEMBER"):
        return {"html_url": link, "body": body, "author_association": association,
                "user": {"login": "maintainer"}, "updated_at": "2026-01-01"}
    statement = item(url, "Trusted schema.")
    calls = []
    def fetch(endpoint):
        calls.append(endpoint)
        if endpoint.endswith("/issues/7"):
            return item(issue, "Reporter description.", "NONE")
        if endpoint.endswith("&page=1"):
            return [item(issue + f"#issuecomment-{i}", "reader reply", "NONE") for i in range(1, 101)]
        if endpoint.endswith("&page=2"):
            return [statement]
        if endpoint.endswith("/comments/201"):
            return statement
        raise AssertionError(endpoint)
    monkeypatch.setattr(policy, "_github_json", fetch)
    documents = policy.sync_upstream_statements(path, issue, repository="owner/lib")
    assert [doc["url"] for doc in documents] == [url]
    assert any("page=2" in call for call in calls)
    cited = {**rule, "source": "DOC:" + url, "quote": "Trusted schema."}
    policy.propose_rules(path, "lib", source, [cited])
    policy.review_rule(path, rule["id"], source, accept=True)
    statement["body"] = "Trusted schema. This contract has changed."
    policy.import_upstream_statement(path, url, repository="owner/lib")
    loaded = policy.load_policy(path, source, "lib")
    assert not loaded["active_rules"] and "changed" in loaded["inactive_rules"][0]["reason"]
    history = list((path.parent / "documents/history").rglob("*.json"))
    assert any(json.loads(p.read_text())["body"] == "Trusted schema." for p in history)


def test_deleted_statement_invalidates_rule_without_losing_evidence(contract, monkeypatch):
    source, path, rule = contract
    url = "https://github.com/owner/lib/issues/7#issuecomment-42"
    statement = {"html_url": url, "body": "Trusted schema.", "author_association": "OWNER", "user": {"login": "owner"}}
    monkeypatch.setattr(policy, "_github_json", lambda endpoint: statement)
    policy.import_upstream_statement(path, url, repository="owner/lib")
    policy.propose_rules(path, "lib", source, [{**rule, "source": "DOC:" + url, "quote": statement["body"]}])
    policy.review_rule(path, rule["id"], source, accept=True)
    def missing(endpoint):
        raise policy.urllib.error.HTTPError(url, 404, "Not Found", {}, None)
    monkeypatch.setattr(policy, "_github_json", missing)
    with pytest.raises(ConfigError, match="404"):
        policy.import_upstream_statement(path, url, repository="owner/lib")
    loaded = policy.load_policy(path, source, "lib")
    assert not loaded["active_rules"] and "no longer available" in loaded["inactive_rules"][0]["reason"]
    assert list((path.parent / "documents/history").rglob("*.json"))


@pytest.mark.parametrize("repository", ["", "../..", "https://gitlab.com/group/project", "gitlab.com/group/project"])
def test_unknown_or_unsupported_upstream_is_not_a_successful_empty_search(contract, monkeypatch, repository):
    _, path, _ = contract
    monkeypatch.setattr(policy, "_github_json", lambda *a, **k: pytest.fail("must not search another repository"))
    result = policy.find_existing_issues(path, repository, {"top_frames": [["parse", "p.c", 1]]})
    assert result["error"] and not result["queries"] and not result["candidates"]


def test_existing_issue_lookup_stays_in_the_selected_repository(contract, monkeypatch):
    source, path, rule = contract
    url = "https://github.com/owner/lib/issues/9"
    calls = []
    def fetch(endpoint):
        calls.append(endpoint)
        if endpoint.startswith("search/issues?"):
            query = policy.urllib.parse.parse_qs(policy.urllib.parse.urlsplit(endpoint).query)["q"][0]
            assert query.startswith("repo:owner/lib is:") and '"parse_schema"' in query
            return {"items": [{"html_url": url, "title": "Parser fault", "state": "open"}]}
        return {"html_url": url, "body": "The schema parser copies past the buffer.", "user": {"login": "reporter"}}
    monkeypatch.setattr(policy, "_github_json", fetch)
    crash = {"top_frames": [["parse_schema", "parser.c", 20]]}
    lookup = policy.find_existing_issues(path, "owner/lib", crash)
    assert len(lookup["candidates"]) == 1 and not lookup["error"]
    assert not lookup["candidates"][0]["verified_maintainer"]
    assert policy.evaluate_existing_issues(lookup, [])["unresolved"] == [url]
    assessments = [{"url": url, "same_defect": True, "evidence": "Same copy at parser.c:20."}]
    assert policy.evaluate_existing_issues(lookup, assessments)["matched"][0]["url"] == url
    count = len(calls)
    assert policy.find_existing_issues(path, "owner/lib", crash)["cache_hit"]
    assert len(calls) == count
    monkeypatch.setattr(policy, "_github_json", lambda endpoint: {"items": [{"html_url": "https://github.com/other/lib/issues/9"}]})
    rejected = policy.find_existing_issues(path, "owner/lib", crash, refresh=True)
    assert rejected["error"] and not rejected["candidates"]


def test_published_security_report_is_found_even_when_it_omits_the_stack_symbol(contract, monkeypatch):
    _, path, _ = contract
    unrelated = "https://github.com/owner/lib/issues/7"
    known = "https://github.com/owner/lib/issues/9"
    queries = []
    def fetch(endpoint):
        if endpoint.startswith("search/issues?"):
            query = policy.urllib.parse.parse_qs(policy.urllib.parse.urlsplit(endpoint).query)["q"][0]
            queries.append(query)
            assert query.startswith("repo:owner/lib is:")
            if 'is:pr ' in query:
                return {"items": []}
            if '"stack overflow"' in query:
                return {"items": [{"html_url": known, "title": "Deep entity recursion", "labels": [{"name": "security"}]}]}
            return {"items": [{"html_url": unrelated, "title": "Parser cleanup"}]}
        url = known if endpoint.endswith("/9") else unrelated
        return {"html_url": url, "body": "Reviewed upstream report.", "user": {"login": "reporter"}}
    monkeypatch.setattr(policy, "_github_json", fetch)
    result = policy.find_existing_issues(path, "owner/lib", {
        "crash_class": "stack-overflow", "top_frames": [["private_parser_loop", "parser.c", 20]]}, limit=1)
    assert not result["error"] and [item["url"] for item in result["candidates"]] == [known]
    assert len(queries) == 4 and any('is:pr "stack overflow"' in query for query in queries)
    assert policy.evaluate_existing_issues(result, [])["unresolved"] == [known]


def test_jvm_sanitizer_lookup_keeps_source_symbols_and_searches_known_behavior(contract, monkeypatch):
    _, path, _ = contract
    known = "https://github.com/owner/lib/issues/9"
    queries = []
    def fetch(endpoint):
        if endpoint.startswith("search/issues?"):
            query = policy.urllib.parse.parse_qs(policy.urllib.parse.urlsplit(endpoint).query)["q"][0]
            queries.append(query)
            assert query.startswith("repo:owner/lib is:")
            return {"items": [{"html_url": known, "title": "CVE-2018-1002201 Zip Slip"}]
                    if 'is:issue "zip slip"' in query else []}
        return {"html_url": known, "body": "The archive entry escapes its output directory.",
                "user": {"login": "reporter"}}
    monkeypatch.setattr(policy, "_github_json", fetch)
    kind = "com.code_intelligence.jazzer.api.FuzzerSecurityIssueCritical"
    result = policy.find_existing_issues(path, "owner/lib", {"crash_class": kind,
        "top_frames": [["org.example.FileUtils.copy", "FileUtils.java", 54],
                       ["org.example.ZipUtil$Unpacker.process", "ZipUtil.java", 1163]],
        "output_tail": "Java Exception: " + kind + ": File path traversal: ../escaped\n"})
    assert not result["error"] and [item["url"] for item in result["candidates"]] == [known]
    for term in ("FileUtils.copy", "ZipUtil.Unpacker.process", "path traversal", "directory traversal", "zip slip"):
        assert all(f'repo:owner/lib is:{kind} "{term}"' in queries for kind in ("issue", "pr"))
    assert policy._issue_behavior_terms({"crash_class": "java.lang.OutOfMemoryError"}) == ["out of memory"]
    assert not policy._issue_behavior_terms({"crash_class": "java.lang.RuntimeException",
        "output_tail": "Java Exception: java.lang.RuntimeException: OS Command Injection"})


def test_jvm_property_lookup_uses_the_real_contract_and_bound_predicate(contract, monkeypatch):
    import base64
    import hashlib
    from fbv3.jvm.evidence import fault
    from fbv3.jvm.properties import API_DIR, API_EXCEPTION, api_source, binding
    _, path, _ = contract
    item = {"id": "html_script_embedding", "description": "Output cannot close a script element",
        "citations": ["project/src/main/java/p/Parser.java:10-14"], "check": {"kind": "forbidden_bytes",
        "value_base64": base64.b64encode(b"</script").decode(), "ascii_case_insensitive": True}}
    recipe = {"semantic_properties": [item]}
    trace = "Java Exception: " + API_EXCEPTION + ": FBV3_PROPERTY:html_script_embedding\n" + \
        "\tat fbv3.api.PropertyChecks.check(PropertyChecks.java:39)\n"
    found = fault(trace)
    property = binding(recipe, found, {API_DIR + "/PropertyChecks.java": hashlib.sha256(api_source(recipe).encode()).hexdigest(),
        API_DIR + "/fbv3/api/PropertyChecks.class": "a" * 64})
    known, queries = "https://github.com/owner/lib/issues/9", []
    def fetch(endpoint):
        if endpoint.startswith("search/issues?"):
            query = policy.urllib.parse.parse_qs(policy.urllib.parse.urlsplit(endpoint).query)["q"][0]
            queries.append(query)
            return {"items": [{"html_url": known, "title": "Escape script element endings"}] if 'is:issue "</script"' in query else []}
        return {"html_url": known, "body": "The public parser output can terminate an HTML script element.", "user": {"login": "reporter"}}
    monkeypatch.setattr(policy, "_github_json", fetch)
    crash = {"crash_class": found["class"], "top_frames": found["frames"],
             "output_tail": trace, "semantic_property": property}
    result = policy.find_existing_issues(path, "owner/lib", crash)
    assert not result["error"] and [item["url"] for item in result["candidates"]] == [known]
    assert any('"Parser.java"' in query for query in queries)
    assert any('"html script embedding"' in query for query in queries)
    assert not any("PropertyChecks" in query for query in queries)
    assert policy.eligible({"match": {"files": ["Parser.java"]}}, crash)
    assert not policy.eligible({"match": {"functions": ["p.Parser.parse"]}}, crash)
    with pytest.raises(ConfigError, match="differs from its fault"):
        policy.eligible({"match": {"files": ["Parser.java"]}}, {**crash, "crash_class": "other"})


def test_upstream_search_cache_does_not_hide_failures_or_keep_expired_data(contract, monkeypatch):
    source, path, rule = contract
    clock = [1000]
    monkeypatch.setattr(policy.time, "time", lambda: clock[0])
    calls = []
    def fetch(endpoint):
        calls.append(endpoint)
        return {"items": []}
    monkeypatch.setattr(policy, "_github_json", fetch)
    crash = {"top_frames": [["parse_schema", "parser.c", 20]]}
    policy.find_existing_issues(path, "owner/lib", crash)
    assert len(calls) == 2
    clock[0] += 301
    assert not policy.find_existing_issues(path, "owner/lib", crash).get("cache_hit")
    assert len(calls) == 4
    def failed(endpoint):
        raise OSError("offline")
    monkeypatch.setattr(policy, "_github_json", failed)
    assert policy.find_existing_issues(path, "owner/lib", crash, refresh=True)["error"] == "offline"
    assert policy.find_existing_issues(path, "owner/lib", crash)["cache_hit"]


def test_existing_issue_search_cannot_continue_after_its_deadline(contract, monkeypatch):
    source, path, rule = contract
    clock, calls = [100.0], []
    monkeypatch.setattr(policy.time, "monotonic", lambda: clock[0])
    def fetch(endpoint, *, timeout):
        calls.append((endpoint, timeout))
        clock[0] += 6
        return {"items": []}
    monkeypatch.setattr(policy, "_github_json", fetch)
    result = policy.find_existing_issues(path, "owner/lib", {"top_frames": [["parse_schema", "parser.c", 20]]}, deadline=105.0)
    assert len(calls) == 1 and calls[0][1] == 5
    assert "budget exhausted" in result["error"]
    assert not list((path.parent / "search-cache").glob("*.json"))


@pytest.mark.parametrize("has_candidate", [False, True])
def test_incomplete_upstream_search_retains_evidence_but_cannot_clear_the_gate(contract, monkeypatch, has_candidate):
    _, path, _ = contract
    url = "https://github.com/owner/lib/issues/9"
    def fetch(endpoint):
        if endpoint.startswith("search/issues?"):
            query = policy.urllib.parse.parse_qs(policy.urllib.parse.urlsplit(endpoint).query)["q"][0]
            return {"incomplete_results": "is:issue" in query,
                    "items": [{"html_url": url, "title": "Parser fault"}] if has_candidate else []}
        return {"html_url": url, "body": "A saved upstream report", "user": {"login": "reporter"}}
    monkeypatch.setattr(policy, "_github_json", fetch)
    result = policy.find_existing_issues(path, "owner/lib", {"top_frames": [["parse", "p.c", 1]]})
    assert "incomplete search results" in result["error"]
    assert result["incomplete_queries"] == ['repo:owner/lib is:issue "parse"']
    assert [item["url"] for item in result["candidates"]] == ([url] if has_candidate else [])
    assert not list((path.parent / "search-cache").glob("*.json"))
    from fbv3.triage import verification_checks
    assert not verification_checks({"upstream_lookup": result})["upstream_lookup"]


def test_search_queries_are_shared_across_different_stacks_and_refreshable(contract, monkeypatch):
    _, path, _ = contract
    calls = []
    def fetch(endpoint):
        query = policy.urllib.parse.parse_qs(policy.urllib.parse.urlsplit(endpoint).query)["q"][0]
        calls.append(query)
        return {"items": [], "incomplete_results": False}
    monkeypatch.setattr(policy, "_github_json", fetch)
    first = {"top_frames": [["release", "p.c", 1], ["parse_one", "p.c", 2]]}
    second = {"top_frames": [["release", "p.c", 1], ["parse_two", "p.c", 3]]}
    assert not policy.find_existing_issues(path, "owner/lib", first)["error"]
    assert not policy.find_existing_issues(path, "owner/lib", second)["error"]
    assert len(calls) == 6 and sum('"release"' in query for query in calls) == 2
    assert not policy.find_existing_issues(path, "owner/lib", second, refresh=True)["error"]
    assert len(calls) == 10
    assert not policy.find_existing_issues(path, "owner/lib", second, cache_seconds=0)["error"]
    assert len(calls) == 14


def test_partial_or_tampered_query_cache_is_not_reused(contract, monkeypatch):
    _, path, _ = contract
    calls = []
    def fetch(endpoint):
        calls.append(endpoint)
        return {"items": [], "incomplete_results": len(calls) == 1}
    monkeypatch.setattr(policy, "_github_json", fetch)
    kwargs = dict(cache_seconds=300, refresh=False, deadline=None)
    query = 'repo:owner/lib is:issue "parse"'
    assert policy._cached_issue_search(path, "owner/lib", query, 5, **kwargs)["incomplete_results"]
    assert not list((path.parent / "query-cache").glob("*.json"))
    assert not policy._cached_issue_search(path, "owner/lib", query, 5, **kwargs)["incomplete_results"]
    cache = next((path.parent / "query-cache").glob("*.json"))
    saved = json.loads(cache.read_text())
    saved["result"]["total_count"] = 999
    cache.write_text(json.dumps(saved))
    policy._cached_issue_search(path, "owner/lib", query, 5, **kwargs)
    assert len(calls) == 3


def test_failed_second_search_preserves_the_first_search_issue_links(contract, monkeypatch):
    _, path, _ = contract
    url = "https://github.com/owner/lib/issues/9"
    def fetch(endpoint):
        if endpoint.startswith("search/issues?"):
            query = policy.urllib.parse.parse_qs(policy.urllib.parse.urlsplit(endpoint).query)["q"][0]
            if "is:pr" in query:
                raise OSError("search rate limit")
            return {"items": [{"html_url": url, "title": "Parser fault"}]}
        return {"html_url": url, "body": "An existing report", "user": {"login": "reporter"}}
    monkeypatch.setattr(policy, "_github_json", fetch)
    result = policy.find_existing_issues(path, "owner/lib", {"top_frames": [["parse", "p.c", 1]]})
    assert result["error"] == "search rate limit"
    assert [item["url"] for item in result["candidates"]] == [url]
    assert result["candidates"][0]["body"] == "An existing report"
    assert not list((path.parent / "search-cache").glob("*.json"))


def test_failed_issue_context_retains_the_validated_search_result(contract, monkeypatch):
    _, path, _ = contract
    url = "https://github.com/owner/lib/issues/9"
    def fetch(endpoint):
        if endpoint.startswith("search/issues?"):
            return {"items": [{"html_url": url, "title": "Parser fault", "body": "Search result evidence"}]}
        raise OSError("temporary core API failure")
    monkeypatch.setattr(policy, "_github_json", fetch)
    result = policy.find_existing_issues(path, "owner/lib", {"top_frames": [["parse", "p.c", 1]]})
    assert "temporary core API failure" in result["error"]
    item = result["candidates"][0]
    assert item["url"] == url and item["body"] == "Search result evidence"
    assert item["body_sha256"] == policy._hash(item["body"].encode())
    assert item["context_error"] and not item["verified_maintainer"]
    assert not list((path.parent / "search-cache").glob("*.json"))


def test_empty_upstream_search_uses_distinct_callers_and_separates_cache(contract, monkeypatch):
    _, path, _ = contract
    calls = []
    url = "https://github.com/owner/lib/pull/9"
    def fetch(endpoint):
        if endpoint == "repos/owner/lib/pulls/9":
            return {"html_url": url, "base": {"sha": "a" * 40, "repo": {"full_name": "owner/lib"}},
                    "head": {"sha": "b" * 40}, "changed_files": 0}
        if endpoint.startswith("search/issues?"):
            query = policy.urllib.parse.parse_qs(policy.urllib.parse.urlsplit(endpoint).query)["q"][0]
            calls.append(query)
            return {"items": [{"html_url": url, "title": "Fix parser ownership"}]
                    if 'is:pr "parse_record"' in query else []}
        return {"html_url": url, "body": "Repair ownership", "user": {"login": "author"}}
    monkeypatch.setattr(policy, "_github_json", fetch)
    crash = {"top_frames": [["release", "p.c", 1], ["release", "p.c", 2],
                             ["parse_record", "p.c", 3], ["entry", "p.c", 4]]}
    result = policy.find_existing_issues(path, "owner/lib", crash)
    assert not result["error"] and [item["url"] for item in result["candidates"]] == [url]
    assert calls == [f'repo:owner/lib is:{kind} "{function}"'
                     for function in ("release", "parse_record") for kind in ("issue", "pr")]
    assert policy.find_existing_issues(path, "owner/lib", crash)["cache_hit"]
    other = {"top_frames": [["release", "p.c", 1], ["different", "p.c", 3]]}
    assert not policy.find_existing_issues(path, "owner/lib", other).get("cache_hit")
    assert calls[-1] == 'repo:owner/lib is:pr "different"'


def test_upstream_issue_context_keeps_author_identity_links_and_hashes(contract, monkeypatch):
    _, path, _ = contract
    url = "https://github.com/owner/lib/issues/9"
    calls = []
    def fetch(endpoint):
        calls.append(endpoint)
        if endpoint.startswith("search/issues?"):
            return {"items": [{"html_url": url, "title": "Parser fault", "comments": 2}]}
        if "/comments?" in endpoint:
            return [{"html_url": url + "#issuecomment-1", "body": "The caller transferred ownership twice.",
                     "user": {"login": "maintainer"}, "author_association": "MEMBER"},
                    {"html_url": url + "#issuecomment-2", "body": "Thanks for the explanation.",
                     "user": {"login": "reporter"}, "author_association": "NONE"}]
        return {"html_url": url, "body": "An incomplete stack trace", "user": {"login": "reporter"}}
    monkeypatch.setattr(policy, "_github_json", fetch)
    crash = {"top_frames": [["parse", "p.c", 1]]}
    result = policy.find_existing_issues(path, "owner/lib", crash)
    item = result["candidates"][0]
    assert item["comments_total"] == 2 and not item["comments_truncated"]
    assert [comment["verified_maintainer"] for comment in item["comments"]] == [True, False]
    assert item["comments"][0]["url"].endswith("#issuecomment-1")
    assert all(comment["body_sha256"] == policy._hash(comment["body"].encode()) for comment in item["comments"])
    before = len(calls)
    assert policy.find_existing_issues(path, "owner/lib", crash)["cache_hit"] and len(calls) == before


def test_large_issue_discussion_is_bounded_and_rejects_foreign_comments(contract, monkeypatch):
    _, path, _ = contract
    url = "https://github.com/owner/lib/issues/9"
    calls = []
    def fetch(endpoint):
        page = int(policy.urllib.parse.parse_qs(policy.urllib.parse.urlsplit(endpoint).query)["page"][0])
        calls.append(page)
        return [{"html_url": url + f"#issuecomment-{number}", "body": "x" * 7000 if number == 1 else str(number)}
                for number in range((page - 1) * 100 + 1, min(page * 100, 201) + 1)]
    monkeypatch.setattr(policy, "_github_json", fetch)
    result = policy._issue_comment_context(path, url, "owner/lib", 201)
    assert calls == [1, 2, 3] and result["comments_truncated"]
    assert [item["url"].rsplit("-", 1)[-1] for item in result["comments"]] == ["1", "2", "198", "199", "200", "201"]
    assert result["comments"][0]["body_truncated"] and len(result["comments"][0]["body"]) < 6000
    assert result["comments"][0]["full_body"] == "x" * 7000
    monkeypatch.setattr(policy, "_github_json", lambda endpoint: [{"html_url": "https://github.com/owner/lib/issues/8#issuecomment-1"}])
    with pytest.raises(ConfigError, match="different issue"):
        policy._issue_comment_context(path, url, "owner/lib", 1)


def test_comment_fetch_failure_keeps_the_discovered_issue_link(contract, monkeypatch):
    _, path, _ = contract
    url = "https://github.com/owner/lib/issues/9"
    def fetch(endpoint):
        if endpoint.startswith("search/issues?"):
            return {"items": [{"html_url": url, "title": "Parser fault", "comments": 1}]}
        if "/comments?" in endpoint:
            raise OSError("comment request interrupted")
        return {"html_url": url, "body": "Saved issue body"}
    monkeypatch.setattr(policy, "_github_json", fetch)
    result = policy.find_existing_issues(path, "owner/lib", {"top_frames": [["parse", "p.c", 1]]})
    assert result["error"] == "comment request interrupted"
    assert result["candidates"][0]["url"] == url and result["candidates"][0]["body"] == "Saved issue body"
    assert not list((path.parent / "search-cache").glob("*.json"))


def test_feedback_is_retained_and_reopens_a_finding(tmp_path, monkeypatch):
    from fbv3.store import Store
    from fbv3.policy_cli import refresh_report
    root = tmp_path / "run"
    source = root / "shared/src"
    source.mkdir(parents=True)
    dest = root / "results/findings/f-one"
    dest.mkdir(parents=True)
    (dest / "report.md").write_text("old report")
    (dest / "crash_input.bin").write_bytes(b"saved input")
    store = Store(root)
    store.start_run("test", {"name": "test", "project": "lib", "stages": ["directed"],
        "prebuilt": [{"name": "f", "binary": "f", "asan_out": "/unused"}]})
    cid, _ = store.add_crash("f", "heap-buffer-overflow|parse@p.c:1", "one", crash_class="heap-buffer-overflow", output_tail="")
    store.set_triage("f-one", "f", "confirmed", {"id": "f-one", "project": "lib", "lg": "f",
        "status": "confirmed", "crash_ids": [cid], "report": "results/findings/f-one/report.md"})
    store.end_run("completed")
    refresh_report(store, root)
    original_report = (dest / "report.md").read_text()
    store.close()
    assert cli.main(["feedback", str(root), "f-one", "--decision", "needs_information",
        "--source", "DOC:SECURITY.md#L2", "--message", "Please show the validated public API path.",
        "--policy-dir", str(tmp_path / "policies")]) == 0
    store = Store(root)
    try:
        assert store.triages()[0]["status"] == "needs_review"
        assert len(store.feedback("f-one")) == 1
    finally:
        store.close()
    history = next((root / "results/history").iterdir())
    assert (history / "report.md").read_text() == original_report
    assert (dest / "crash_input.bin").read_bytes() == b"saved input"
    assert "Please show" in (dest / "report.md").read_text()
    assert json.loads((root / "result.json").read_text())["confirmed_bugs"] == 0


def test_feedback_sync_imports_each_text_revision_once(tmp_path, monkeypatch):
    from fbv3.store import Store
    from fbv3.policy_cli import refresh_report
    root = tmp_path / "run"
    (root / "shared/src").mkdir(parents=True)
    dest = root / "results/findings/f-one"
    dest.mkdir(parents=True)
    (dest / "report.md").write_text("original report")
    store = Store(root)
    store.start_run("test", {"name": "test", "project": "lib", "stages": ["directed"],
        "prebuilt": [{"name": "f", "binary": "f", "asan_out": "/unused"}]})
    cid, _ = store.add_crash("f", "heap-buffer-overflow|parse@p.c:1", "one", crash_class="heap-buffer-overflow")
    store.set_triage("f-one", "f", "confirmed", {"id": "f-one", "project": "lib", "lg": "f",
        "status": "confirmed", "crash_ids": [cid], "report": "results/findings/f-one/report.md"})
    store.end_run("completed")
    refresh_report(store, root)
    store.close()
    proxy = policy.proxy_path("lib", directory=str(tmp_path / "policies"))
    policy.write_proxy(proxy, {**policy.read_proxy(proxy, "lib"), "repository": "owner/lib"})
    url = "https://github.com/owner/lib/issues/1#issuecomment-2"
    document = {"url": url, "body": "Please explain the public API path.", "verified_maintainer": True}
    monkeypatch.setattr(policy, "sync_upstream_statements", lambda *a, **k: [dict(document)])
    argv = ["feedback", str(root), "f-one", "--sync-url", "https://github.com/owner/lib/issues/1",
            "--policy-dir", str(tmp_path / "policies")]
    assert cli.main(argv) == 0
    assert cli.main(argv) == 0
    document["body"] += " Include the supported call order."
    assert cli.main(argv) == 0
    store = Store(root)
    try:
        feedback = store.feedback("f-one")
        assert len(feedback) == 2
        assert all(item["decision"] == "needs_information" for item in feedback)
        assert store.triages()[0]["feedback_pending"]
    finally:
        store.close()
    assert len(list((root / "results/history").iterdir())) == 2


def test_upstream_search_includes_pull_requests_when_issues_fill_limit(contract, monkeypatch):
    _, path, _ = contract
    def fetch(endpoint):
        if endpoint.startswith("search/issues?"):
            query = policy.urllib.parse.parse_qs(policy.urllib.parse.urlsplit(endpoint).query)["q"][0]
            kind = "pull" if "is:pr " in query else "issues"
            return {"items": [{"html_url": f"https://github.com/owner/lib/{kind}/{i}"} for i in (range(11, 16) if kind == "pull" else range(1, 6))]}
        number = endpoint.rsplit("/", 1)[-1]
        kind = "pull" if int(number) > 10 else "issues"
        return {"html_url": f"https://github.com/owner/lib/{kind}/{number}", "body": "parser fix", "user": {"login": "author"}}
    monkeypatch.setattr(policy, "_github_json", fetch)
    result = policy.find_existing_issues(path, "owner/lib", {"top_frames": [["parse", "p.c", 1]]})
    assert not result["error"]
    assert len(result["candidates"]) == 5
    assert any("/pull/" in item["url"] for item in result["candidates"])


@pytest.mark.parametrize("symbol,filename,term", [
    ("parser::Reader<std::string>::parse(char const*)", "reader.cpp", "parser::Reader::parse"),
    ("parser::Reader::operator[](unsigned long)", "reader.cpp", "parser::Reader::operator[]"),
    ("parser::Callback::operator()(char const*)", "reader.cpp", "parser::Callback::operator()"),
    ('bad" repo:other/project', "reader.cpp", "reader.cpp"),
    ("org.example.ZipUtil$Unpacker.process", "ZipUtil.java", "ZipUtil.Unpacker.process"),
    ("org.example.Parser.<init>", "Parser.java", "Parser"),
    ('bad" repo:other/project', "Parser.java", "Parser.java"),
])
def test_upstream_search_handles_demangled_symbols_without_changing_repository(contract, monkeypatch, symbol, filename, term):
    _, path, _ = contract
    calls = []
    def fetch(endpoint):
        query = policy.urllib.parse.parse_qs(policy.urllib.parse.urlsplit(endpoint).query)["q"][0]
        calls.append(query)
        return {"items": []}
    monkeypatch.setattr(policy, "_github_json", fetch)
    result = policy.find_existing_issues(path, "owner/lib", {"top_frames": [[symbol, filename, 1]]})
    assert not result["error"]
    assert calls == [f'repo:owner/lib is:{kind} "{term}"' for kind in ("issue", "pr")]


def test_batch_feedback_fetches_shared_issues_once_and_keeps_revisions(tmp_path, monkeypatch, capsys):
    from fbv3.store import Store
    from fbv3.policy_cli import refresh_report
    root = tmp_path / "run"
    (root / "shared/src").mkdir(parents=True)
    store = Store(root)
    store.start_run("test", {"name": "test", "project": "lib", "stages": ["directed"],
        "prebuilt": [{"name": "f", "binary": "f", "asan_out": "/unused"}]})
    for name in ("one", "two"):
        dest = root / "results/findings" / name
        dest.mkdir(parents=True)
        (dest / "report.md").write_text("original")
        cid, _ = store.add_crash(name, "overflow|parse@p.c:1", name, crash_class="overflow")
        store.set_triage(name, name, "confirmed", {"id": name, "project": "lib", "lg": name,
            "status": "confirmed", "crash_ids": [cid], "report": f"results/findings/{name}/report.md"})
    store.end_run("completed")
    refresh_report(store, root)
    store.close()
    proxy = policy.proxy_path("lib", directory=str(tmp_path / "policies"))
    policy.write_proxy(proxy, {**policy.read_proxy(proxy, "lib"), "repository": "owner/lib"})
    url = "https://github.com/owner/lib/issues/1"
    base = ["--policy-dir", str(tmp_path / "policies")]
    for name in ("one", "two"):
        assert cli.main(["feedback", str(root), name, "--track-url", url, *base]) == 0
    calls = []
    body = ["Please explain the public call path."]
    def fetch(proxy, link, **kwargs):
        calls.append(link)
        return [{"url": url + "#issuecomment-2", "body": body[0], "verified_maintainer": True}]
    monkeypatch.setattr(policy, "sync_upstream_statements", fetch)
    capsys.readouterr()
    argv = ["sync-feedback", str(root), "--json", *base]
    assert cli.main(argv) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["issues"] == 1 and result["added"] == 2
    assert set(result["changed_findings"]) == {"one", "two"}
    assert calls == [url]
    assert cli.main(argv) == 0
    assert json.loads(capsys.readouterr().out)["added"] == 0
    body[0] += " Include the supported call order."
    assert cli.main(argv) == 0
    assert json.loads(capsys.readouterr().out)["added"] == 2
    store = Store(root)
    try:
        assert len(store.feedback("one")) == 2
        assert all(r["tracked_upstream"] == [url] for r in store.triages())
    finally:
        store.close()
    assert len(list((root / "results/history").iterdir())) == 4
    assert cli.main(["feedback", str(root), "one", "--track-url", "https://github.com/other/lib/issues/1", *base]) == 2
    capsys.readouterr()
    body[0] += " Please attach the sanitizer trace."
    from fbv3 import policy_cli
    retriages = []
    def complete_retriage(argv):
        retriages.append(argv)
        finding = argv[argv.index("--finding") + 1]
        current = Store(root)
        try:
            rec = next(rec for rec in current.triages() if rec["id"] == finding)
            rec["feedback_pending"] = False
            current.set_triage(finding, rec["lg"], rec["status"], rec)
            refresh_report(current, root)
        finally:
            current.close()
        print("triage progress")
        return 0
    monkeypatch.setattr(cli, "main", complete_retriage)
    args = cli.build_parser().parse_args([*argv, "--retriage"])
    assert policy_cli.cmd_sync_feedback(args) == 0
    captured = capsys.readouterr()
    assert json.loads(captured.out)["retriage_exit"] == 0
    assert "triage progress" in captured.err
    assert {a[a.index("--finding") + 1] for a in retriages} == {"one", "two"}
    assert all(0 < float(a[a.index("--budget") + 1]) <= 20 for a in retriages)
    # A previous invocation may have saved the reply and then run out of time.
    # Identical upstream text must not prevent retrying that pending response.
    current = Store(root)
    rec = next(rec for rec in current.triages() if rec["id"] == "one")
    rec["feedback_pending"] = True
    current.set_triage("one", rec["lg"], rec["status"], rec)
    refresh_report(current, root)
    current.close()
    retriages.clear()
    assert policy_cli.cmd_sync_feedback(args) == 0
    resumed = json.loads(capsys.readouterr().out)
    assert resumed["added"] == 0 and resumed["changed_findings"] == []
    assert resumed["retriage_attempted"] == ["one"] and resumed["pending_findings"] == []
    assert len(retriages) == 1
    # The per-finding command has the same resumable behavior and shares its
    # wall-clock limit with the network fetch and subsequent triage.
    current = Store(root)
    rec = next(rec for rec in current.triages() if rec["id"] == "one")
    rec["feedback_pending"] = True
    current.set_triage("one", rec["lg"], rec["status"], rec)
    refresh_report(current, root)
    current.close()
    retriages.clear()
    single = cli.build_parser().parse_args(["feedback", str(root), "one", "--sync-url", url,
                                           "--retriage", "--budget", "0.5", *base])
    assert policy_cli.cmd_feedback(single) == 0
    assert len(retriages) == 1
    assert 0 < float(retriages[0][retriages[0].index("--budget") + 1]) <= 0.5


def test_upstream_pagination_obeys_shared_deadline(contract, monkeypatch):
    _, path, _ = contract
    now = [10.0]
    calls = []
    issue = "https://github.com/owner/lib/issues/7"
    monkeypatch.setattr(policy.time, "monotonic", lambda: now[0])
    def fetch(endpoint, *, timeout):
        calls.append((endpoint, timeout))
        now[0] += 4
        return {"html_url": issue, "body": "statement", "user": {"login": "author"}}
    monkeypatch.setattr(policy, "_github_json", fetch)
    with pytest.raises(ConfigError, match="budget exhausted"):
        policy.sync_upstream_statements(path, issue, repository="owner/lib", deadline=13)
    assert len(calls) == 1 and calls[0][1] == 3


def test_generation_stages_receive_only_reviewed_current_rules(contract, tmp_path):
    from fbv3.config import Task
    source, proxy, rule = contract
    task = Task.from_dict({"name": "lib", "project": "lib", "stages": ["policy"], "source_dir": str(source),
                           "triage": {"security_proxy": str(proxy)}})
    policy.propose_rules(proxy, "lib", source, [rule])
    assert policy.generation_context(task, source) == ""
    policy.review_rule(proxy, rule["id"], source, accept=True)
    context = policy.generation_context(task, source)
    assert rule["quote"] in context and rule["source"] in context and '"out_of_scope"' in context
    (source / "SECURITY.md").write_text("Changed threat model.\n")
    assert policy.generation_context(task, source) == ""


def test_policy_stage_preserves_analysis_and_keeps_proposals_inactive(contract, tmp_path):
    from types import SimpleNamespace
    from fbv3 import policy_stage
    from fbv3.config import Task
    from fbv3.store import Store
    source, proxy, rule = contract
    root = tmp_path / "run"
    session = root / "session/out"
    session.mkdir(parents=True)
    (session / "policy_candidates.json").write_text(json.dumps({"rules": [rule], "notes": "Read SECURITY.md."}))
    task = Task.from_dict({"name": "lib", "project": "lib", "source_dir": str(source), "stages": ["policy"],
                           "triage": {"security_proxy": str(proxy)}})
    class Pool:
        def run(self, role, **kwargs):
            assert role == "policy_analyst" and kwargs["ctx"]["security_proxy"] == str(proxy)
            return SimpleNamespace(session_id="test", status="completed", out_dir=session)
    workspace = SimpleNamespace(path=lambda rel: source if rel == "src" else root / rel,
                                container="test", root=root)
    store = Store(root)
    store.start_run("lib", task.to_dict())
    result = policy_stage.run(task, store, Pool(), workspace, run_id=store.run_id, run_dir=root)
    assert result["status"] == "completed" and result["proposals"][0]["status"] == "pending_review"
    assert (root / "results/policy/derivation.json").is_file()
    assert not policy.load_policy(proxy, source, "lib")["active_rules"]
    store.close()
