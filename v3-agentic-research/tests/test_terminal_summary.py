import json

from fbv3 import cli, report, terminal_summary
from test_summary_ui import finding


def saved(tmp_path):
    item = finding()
    summary = {"run_id": "abcdef123456789", "name": "project", "status": "completed",
               "vhs": {"total": 16, "with_poc": 10}, "distinct_bugs": 2,
               "triage": {"findings": [item]}}
    (tmp_path / "result.json").write_text(json.dumps(summary))
    return report.load(tmp_path), item


def test_summary_defaults_to_the_terminal_without_writing_html(tmp_path, capsys):
    summary, item = saved(tmp_path)
    assert cli.main(["summary", str(tmp_path)]) == 0
    output = capsys.readouterr().out
    assert "RUN SUMMARY" in output and "| Finding" in output and "H S P R" in output
    assert str(tmp_path / item["report"]) in output
    assert "https://github.com/example/project/pull/12" in output
    assert "Scope still needs review" in output
    assert not (tmp_path / "summary.html").exists()
    assert not (tmp_path / "fbv3.sqlite").exists()
    assert cli.main(["summary", str(tmp_path), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["counts"]["hypotheses"] == 16 and data["counts"]["reportable"] == 0
    assert data["findings"][0]["report"] == str(tmp_path / item["report"])


def test_narrow_tables_keep_copyable_paths_and_links(tmp_path):
    summary, item = saved(tmp_path)
    item = summary["triage"]["findings"][0]
    item["id"] = "target-" + "a" * 80
    item["analysis"] = {"title": "Wide title \u96ea\u96ea\u96ea\x1b[31m\nsecond line"}
    output = terminal_summary.render(summary, width=60)
    assert all(terminal_summary._width(line) <= 60 for line in output.splitlines() if line.startswith(("|", "+")))
    assert item["id"] in output and "\x1b" not in output
    assert str(tmp_path / item["report"]) in output
    assert "https://github.com/example/project/pull/12" in output
    wide = terminal_summary.render(summary, width=120)
    assert "| Upstream" in wide


def test_empty_summary_and_failed_verification_never_claim_success():
    assert "No triaged findings" in terminal_summary.render({})
    data = terminal_summary.data({"triage": {"findings": [{"id": "f", "status": "confirmed"}]}})
    assert data["counts"]["confirmed"] == 1 and data["counts"]["reportable"] == 0
    assert not any(data["findings"][0]["verification"].values())


def test_negative_security_assessment_must_match_the_actual_evidence(tmp_path):
    import copy
    from fbv3 import findings, progress, summary_ui
    from report_contract import verification_evidence
    item = {**verification_evidence(), "id": "parser", "status": "needs_review"}
    impact = item["security_impact"]
    impact["decision"] = "not_security"
    impact["impact_types"] = []
    impact["checks"]["attacker_control"]["verdict"] = "fail"
    impact["checks"]["attacker_control"]["evidence"] = "The retained caller supplies only trusted internal state."
    assert findings.inspect_record(item, tmp_path)["impact"]["label"] == "Assessed as not security"
    for changed in ("input", "bundle", "missing_evidence"):
        altered = copy.deepcopy(item)
        if changed == "input":
            altered["input_sha256"] = "c" * 64
        elif changed == "bundle":
            altered["production_review"]["bundle_sha256"] = "c" * 64
        else:
            altered["security_impact"]["checks"]["attacker_control"]["citations"] = []
        summary = {"triage": {"findings": [altered]}}
        for result in (findings.inspect_record(altered, tmp_path)["impact"],
                       terminal_summary.data(summary)["findings"][0]["impact"],
                       progress._finding(tmp_path, altered)["impact"]):
            assert result["label"] == "Needs independent review" and result["decision"] == "needs_review"
        assert "Assessed as not security" not in summary_ui.render(summary)
        assert "Needs independent review" in summary_ui.render(summary)


def test_summary_identifies_the_recorded_runtime_after_an_upgrade(tmp_path):
    saved(tmp_path)
    path = tmp_path / "results/tool.json"
    path.parent.mkdir()
    recorded = {"version": "0.1.0", "code_sha256": "a" * 64, "python": "3.11.9"}
    path.write_text(json.dumps(recorded))
    summary = report.load(tmp_path)
    assert terminal_summary.data(summary)["tool"] == recorded
    assert "Runtime: FBv3 0.1.0; code aaaaaaaaaaaa; Python 3.11.9" in terminal_summary.render(summary)
    # A moved/exported result can carry its original identity without the file.
    (tmp_path / "result.json").write_text(json.dumps(summary))
    path.write_text("[]")
    assert report.load(tmp_path)["tool"] == recorded
    assert "Runtime:" not in terminal_summary.render({})


def test_archived_summary_uses_windows_host_paths_inside_the_toolbox(monkeypatch):
    monkeypatch.setenv("FBV3_HOST_WORKSPACE", r"C:\Users\researcher\FBv3")
    summary = {"run_dir": "/workspace/reports/scan.tar.gz", "archive_path": "/workspace/reports/scan.tar.gz",
        "program_analysis": {"status": "completed"}, "triage": {"findings": [{"id": "f"}]}}
    value = terminal_summary.data(summary)
    archive = r"C:\Users\researcher\FBv3\reports\scan.tar.gz"
    assert value["run_dir"] == archive
    assert value["findings"][0]["report"] == archive + "!/results/findings/f/report.md"
    assert value["program"]["report"] == archive + "!/results/program/program.md"


def test_known_upstream_issue_is_a_submission_hold_not_a_pending_new_report(tmp_path):
    summary, _ = saved(tmp_path)
    item = summary["triage"]["findings"][0]
    item["upstream_status"] = "known_issue"
    output = terminal_summary.render(summary)
    assert "Submission held: an existing upstream issue or disposition is recorded." in output
    assert "Pending: new report for upstream" not in output
    assert "https://github.com/example/project/pull/12" in output


def test_confirmed_known_security_bug_is_clearly_held_in_the_customer_summary(tmp_path):
    from report_contract import verification_evidence
    item = {**verification_evidence(), "id": "known", "status": "confirmed", "upstream_status": "known_issue"}
    summary = {"run_dir": str(tmp_path), "triage": {"findings": [item]}}
    output = terminal_summary.render(summary)
    assert "Decision: Held; triage confirmed; upstream known_issue" in output
    assert "Security impact: Credible: memory corruption" in output
    assert terminal_summary.data(summary)["findings"][0]["impact"]["verified"]
    del item["security_impact"]["checks"]["feasibility"]
    assert "Credible: memory corruption" not in terminal_summary.render(summary)


def test_resolved_duplicate_does_not_appear_to_need_confirmation(tmp_path):
    from test_sarif import evidence
    item = {**evidence(), "id": "duplicate", "status": "duplicate", "upstream_status": "known_issue",
            "reason": "Same fault as original", "report": "results/findings/duplicate/report.md"}
    summary = {"run_dir": str(tmp_path), "triage": {"findings": [item]}}
    data = terminal_summary.data(summary)
    assert data["findings"][0]["readiness"] == "resolved" and data["remaining_work"]["triage"] == 0
    output = terminal_summary.render(summary)
    assert "Automatic triage resolved: duplicate." in output
    assert "Pending:" not in output and "Submission held:" in output
    item["feedback_pending"] = True
    assert terminal_summary.data(summary)["findings"][0]["readiness"] == "needs_review"
    assert "Pending:" in terminal_summary.render(summary)


def test_entry_point_table_shows_selection_and_copyable_architecture_path(tmp_path):
    function = "pugi::xml_node::append_buffer"
    summary = {"run_dir": str(tmp_path), "language": "c++", "program_analysis": {
        "status": "completed", "analysis": {"candidates": [
            {"function": function, "rank": 1, "selection_reason": "Exercises state across successive appends."},
            {"function": "pugi::xml_document::save", "rank": 2}]},
        "selection": {"targets": [{"function": function}]}}}
    data = terminal_summary.data(summary)
    assert [entry["selected"] for entry in data["program"]["entries"]] == [True, False]
    output = terminal_summary.render(summary, width=60)
    assert "ENTRY POINTS" in output and "Selected: " + function in output
    assert "Exercises state across successive appends." in output
    assert str(tmp_path / "results/program/program.md") in output
    assert all(terminal_summary._width(line) <= 60 for line in output.splitlines() if line.startswith(("|", "+")))


def test_explicit_entry_outside_the_model_ranking_remains_visible():
    summary = {"program_analysis": {"status": "completed", "analysis": {
        "candidates": [{"function": "recommended", "rank": 1}]}, "selection": {
        "source": "user_requested", "targets": [{"function": "chosen", "description": "User's target"}]}}}
    entries = terminal_summary.data(summary)["program"]["entries"]
    assert entries[-1] == {"function": "chosen", "rank": None, "selected": True, "reason": "User's target"}
    output = terminal_summary.render(summary, width=60)
    assert "Selected: chosen" in output and "User's target" in output
    assert "| -    | chosen" in output


def test_hunt_table_distinguishes_coverage_corpus_and_reused_analysis():
    summary = {"logic_groups": [{"lg": "parse", "functions_analysed": 3, "functions_reused": 2,
        "functions_queued": 9, "seeds": 0, "corpus_inputs": 1163,
        "coverage_initial": {"functions_total": 830, "functions_covered": 120},
        "coverage_final": {"functions_covered": 275}}, {"lg": "legacy", "functions_analysed": 0}]}
    targets = terminal_summary.data(summary)["targets"]
    assert targets[0]["corpus_inputs"] == 1163 and targets[0]["agent_seeds"] == 0
    output = terminal_summary.render(summary, width=60)
    assert "HUNT TARGETS" in output and "5/11" in output and "275/830" in output and "1163" in output
    assert all(terminal_summary._width(line) <= 60 for line in output.splitlines() if line.startswith(("|", "+")))


def test_summary_explains_unfinished_work_and_copyable_commands(tmp_path, monkeypatch):
    root = tmp_path / "run with spaces"
    root.mkdir()
    (root / "fbv3.sqlite").touch()
    summary = {"run_dir": str(root), "status": "incomplete", "end_reason": "time budget exhausted",
               "vhs": {"by_status": {"pending_verify": 3, "pending_poc": 1, "poc_failed": 2}},
               "harnesses": [{"status": "failed"}, {"status": "deferred"}], "raw_crashes": {"pending": 4}}
    result = terminal_summary.data(summary)
    assert result["remaining_work"] == {"verification": 3, "poc": 3, "functions": 0, "harnesses": 2, "triage": 0, "raw_inputs": 4}
    commands = [item["command"] for item in result["next_steps"]]
    import shlex
    assert shlex.split(commands[0]) == ["fbv3", "collect-crashes", str(root), "--budget", "20"]
    assert shlex.split(commands[1]) == ["fbv3", "resume", str(root), "--budget", "20"]
    output = terminal_summary.render(summary, width=60)
    assert "WORK REMAINING" in output and "time budget exhausted" in output
    assert all(terminal_summary._width(line) <= 60 for line in output.splitlines() if line.startswith(("|", "+")))
    summary["provider_refusal"] = {"backend": "codex"}
    commands = [item["command"] for item in terminal_summary.data(summary)["next_steps"]]
    assert len(commands) == 1 and shlex.split(commands[0])[1] == "view"
    summary["exported_findings"] = ["finding"]
    assert terminal_summary.data(summary)["next_steps"] == []


def test_summary_offers_retriage_for_saved_incomplete_crash_evidence(tmp_path):
    import shlex
    (tmp_path / "fbv3.sqlite").touch()
    summary = {"run_dir": str(tmp_path), "status": "completed", "triage": {"findings": [
        {"id": "new", "status": "needs_review", "triage_state": "interrupted"},
        {"id": "legacy", "status": "needs_review", "basic_verified": True}]}}
    result = terminal_summary.data(summary)
    assert result["remaining_work"]["triage"] == 2
    assert shlex.split(result["next_steps"][0]["command"]) == ["fbv3", "triage", str(tmp_path), "--budget", "20"]
    summary["operation"] = {"kind": "triage", "status": "running", "running": True}
    assert terminal_summary.data(summary)["next_steps"] == []


def test_saved_crashes_without_reports_offer_the_real_triage_queue(tmp_path):
    import shlex
    from fbv3 import summary_ui
    from fbv3.store import Store
    from report_contract import verification_evidence
    store = Store(tmp_path)
    try:
        store.start_run("parser", {})
        for target, short in (("read", "first"), ("read", "rotated"), ("stream", "same")):
            store.add_crash(target, short, short, crash_class="stack-overflow",
                            cycle=["parse"], top_frames=[["parse", "parser.c", "20"]])
        store.add_crash("read", "separate", "separate", crash_class="heap-buffer-overflow")
        completed = {**verification_evidence(), "id": "stream-same", "status": "duplicate"}
        store.set_triage("stream-same", "stream", "duplicate", completed)
        store.end_run("completed")
        summary = report.summarize(store)
        assert summary["triage"]["untriaged"] == 2
        result = terminal_summary.data(summary)
        assert result["remaining_work"]["triage"] == 2
        assert shlex.split(result["next_steps"][0]["command"]) == [
            "fbv3", "triage", str(tmp_path), "--budget", "20"]
        assert "Reports to verify</dt><dd>2" in summary_ui.render(summary)
        pending = {"id": "read-first", "status": "needs_review", "triage_state": "pending"}
        store.set_triage("read-first", "read", "needs_review", pending)
        summary = report.summarize(store)
        assert summary["triage"]["untriaged"] == 1
        assert terminal_summary.data(summary)["remaining_work"]["triage"] == 2
    finally:
        store.close()


def test_older_results_still_offer_triage_for_unreported_crashes(tmp_path):
    (tmp_path / "fbv3.sqlite").touch()
    summary = {"run_dir": str(tmp_path), "status": "completed", "distinct_bugs": 2}
    result = terminal_summary.data(summary)
    assert result["remaining_work"]["triage"] == 2
    assert "triage" in result["next_steps"][0]["command"]


def test_completed_budget_run_can_continue_unanalysed_functions(tmp_path):
    import shlex
    (tmp_path / "fbv3.sqlite").touch()
    summary = {"run_dir": str(tmp_path), "status": "completed", "logic_groups": [
        {"lg": "parse", "functions_analysed": 3, "functions_reused": 2, "functions_queued": 9}]}
    result = terminal_summary.data(summary)
    assert result["remaining_work"]["functions"] == 6
    assert shlex.split(result["next_steps"][0]["command"]) == ["fbv3", "resume", str(tmp_path), "--budget", "20"]
    output = terminal_summary.render(summary, width=60)
    assert "WORK REMAINING" in output and "Analyse" in output
    assert all(terminal_summary._width(line) <= 60 for line in output.splitlines() if line.startswith(("|", "+")))
    summary.update(status="incomplete", end_reason="one or more report triages did not finish", logic_groups=[])
    assert terminal_summary.data(summary)["next_steps"] == []
    summary["triage"] = {"findings": [{"id": "unfinished", "status": "needs_review", "triage_state": "pending"}]}
    commands = [shlex.split(step["command"])[1] for step in terminal_summary.data(summary)["next_steps"]]
    assert "triage" in commands and "resume" not in commands


def test_summary_counts_upstream_retries_after_technical_verification(tmp_path):
    from test_triage import current_evidence
    from fbv3.triage import triage_priority
    (tmp_path / "fbv3.sqlite").touch()
    records = [
        {**current_evidence(), "id": "feedback", "status": "confirmed", "feedback_pending": True},
        {**current_evidence(), "id": "network", "status": "needs_review", "upstream_lookup": {"error": "rate limit"}},
        {**current_evidence(), "id": "old", "status": "confirmed", "verification_version": 0},
        {**current_evidence(), "id": "scope", "status": "needs_review", "security_gate": {"decision": "needs_review"}},
    ]
    result = terminal_summary.data({"run_dir": str(tmp_path), "status": "completed", "triage": {"findings": records}})
    assert result["remaining_work"]["triage"] == 3
    assert any("triage" in step["command"] for step in result["next_steps"])
    assert triage_priority(records[0]) == 0
    assert triage_priority(records[2]) < triage_priority({**current_evidence(), "status": "confirmed"})
    stale = {**current_evidence(), "status": "confirmed", "upstream_feedback": [{"id": "reply", "message": "edited"}],
             "feedback_resolution": {"answered": [], "unanswered": [], "errors": []}}
    assert triage_priority(stale) == 0
