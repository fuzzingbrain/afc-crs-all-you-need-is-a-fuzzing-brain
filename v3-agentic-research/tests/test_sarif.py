import json

from fbv3 import cli
from fbv3.report import report, sarif
from fbv3.common.store import Store
from report_contract import verification_evidence
from sarif_contract import validate_if_selected


def evidence():
    return verification_evidence()


def add(store, name, **updates):
    signature = "heap-buffer-overflow|parse@parser.c:7|" + name + "@caller.c"
    cid, _ = store.add_crash(name, 1, signature, name, crash_class="heap-buffer-overflow",
                             top_frames=[["parse", "/src/project/lib/parser.c", 7]])
    finding = {**evidence(), "id": name, "project": "p", "harness": name, "status": "confirmed",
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
    add(store, "unverified", verification_version=0)
    add(store, "lookup-failed", upstream_lookup={"error": "rate limit"})
    result = sarif.generate(store, tmp_path)
    validate_if_selected(result)
    entries = result["runs"][0]["results"]
    assert len(entries) == report.summarize(store)["reportable_bugs"] == 1
    assert entries[0]["locations"][0]["physicalLocation"] == {
        "artifactLocation": {"uri": "lib/parser.c"}, "region": {"startLine": 7}}
    assert entries[0]["level"] == "error"
    store.end_run("completed")
    sarif.write(store, tmp_path)
    store.close()
    assert json.loads((tmp_path / "results.sarif").read_text()) == result
    assert cli.main(["findings", str(tmp_path), "known", "--json"]) == 0
    known = json.loads(capsys.readouterr().out)[0]
    assert known["blocked_by"] == ["new_upstream_issue"]
    assert not known["reportable"] and "upstream disposition" in known["next_step"]
    assert cli.main(["findings", str(tmp_path), "--reportable", "--json"]) == 0
    assert [r["id"] for r in json.loads(capsys.readouterr().out)] == ["ready"]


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
