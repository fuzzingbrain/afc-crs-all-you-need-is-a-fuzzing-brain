import json
from pathlib import Path

from fbv3 import cli, report, sarif, triage
from fbv3.store import Store


def evidence():
    check = {"verdict": "pass", "evidence": "checked source", "citations": ["parser.c:7"]}
    return {"verification_version": triage.upstream.VERIFICATION_VERSION,
        "basic_verified": True, "production_verified": True,
        "path_audit": {"principles": {k: check for k in ("P1", "P2", "P3", "P4")}},
        "production_review": {"checks": {k: check for k in triage.upstream.PRODUCTION_CHECKS}},
        "stable_replay": {"passed": True}, "security_gate": {"decision": "in_scope"}}


def add(store, name, **updates):
    signature = "heap-buffer-overflow|parse@parser.c:7|" + name + "@caller.c"
    cid, _ = store.add_crash(name, signature, name, crash_class="heap-buffer-overflow",
                             top_frames=[["parse", "/src/project/lib/parser.c", 7]])
    finding = {**evidence(), "id": name, "project": "p", "lg": name, "status": "confirmed",
        "crash_ids": [cid], "signatures": [signature], "analysis": {"title": "Parser reads beyond input"},
        "report": "results/findings/" + name + "/report.md", **updates}
    store.set_triage(name, name, finding["status"], finding)


def test_sarif_uses_current_evidence_and_keeps_known_findings_out(tmp_path, capsys):
    source = tmp_path / "shared/src/lib/parser.c"
    source.parent.mkdir(parents=True)
    source.write_text("source\n")
    store = Store(tmp_path)
    store.start_run("p", {})
    add(store, "ready")
    add(store, "known", upstream_status="known_issue")
    add(store, "pending", feedback_pending=True)
    add(store, "legacy", verification_version=0)
    add(store, "lookup-failed", upstream_lookup={"error": "rate limit"})
    result = sarif.generate(store, tmp_path)
    entries = result["runs"][0]["results"]
    assert len(entries) == report.summarize(store)["reportable_bugs"] == 1
    assert entries[0]["locations"][0]["physicalLocation"] == {
        "artifactLocation": {"uri": "lib/parser.c"}, "region": {"startLine": 7}}
    assert entries[0]["level"] == "error"
    all_entries = sarif.generate(store, tmp_path, include_all=True)["runs"][0]["results"]
    assert len(all_entries) == 5
    assert len({json.dumps(x["partialFingerprints"], sort_keys=True) for x in all_entries}) == 1
    assert all(x["level"] == "note" for x in all_entries if not x["properties"]["reportable"])
    store.end_run("completed")
    store.close()
    assert cli.main(["sarif", str(tmp_path)]) == 0
    assert json.loads((tmp_path / "results.sarif").read_text()) == result
    capsys.readouterr()
    assert cli.main(["findings", str(tmp_path), "known", "--json"]) == 0
    known = json.loads(capsys.readouterr().out)[0]
    assert known["blocked_by"] == ["new_upstream_issue"]
    assert not known["reportable"] and "upstream disposition" in known["next_step"]
    assert cli.main(["findings", str(tmp_path), "--reportable", "--json"]) == 0
    assert [r["id"] for r in json.loads(capsys.readouterr().out)] == ["ready"]
    assert cli.main(["findings", str(tmp_path), "pending", "--json"]) == 0
    pending = json.loads(capsys.readouterr().out)[0]
    assert pending["blocked_by"] == ["maintainer_feedback"]
    assert "--finding pending" in pending["next_step"]


def test_sarif_paths_are_unambiguous_relative_and_encoded(tmp_path):
    (tmp_path / "one").mkdir()
    (tmp_path / "two").mkdir()
    for name in ("one/p.c", "two/p.c", "one/a #雪.c"):
        (tmp_path / name).write_text("source")
    assert sarif._relative_file("/private/build/p.c", tmp_path) == ""
    assert sarif._relative_file("../../p.c", tmp_path) == ""
    assert sarif._relative_file("C:\\build\\one\\p.c", tmp_path) == "one/p.c"
    loc = sarif._location(["f", "/build/one/a #雪.c", 4], tmp_path)
    assert loc["physicalLocation"]["artifactLocation"]["uri"] == "one/a%20%23%E9%9B%AA.c"
