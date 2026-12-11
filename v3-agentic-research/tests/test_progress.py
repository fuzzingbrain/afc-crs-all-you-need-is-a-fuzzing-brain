"""Users can observe real saved work without changing it or exposing tool arguments."""

import json
import os
import threading
import time

import pytest

from fbv3 import cli, progress
from fbv3.config import ConfigError
from fbv3.runtime.process import identity
from fbv3.store import Store
from fbv3.tools import server


def begin(root):
    store = Store(root)
    store.start_run("project <script>", {"stages": ["analysis", "integrate", "directed"],
        "limits": {"wall_time_seconds": 120}})
    store._x("INSERT INTO run_metadata(key,value) VALUES ('orchestrator_process',?)",
             (json.dumps(identity(os.getpid())),))
    return store


def test_watch_reads_real_database_and_does_not_create_missing_runs(tmp_path, capsys):
    absent = tmp_path / "absent"
    with pytest.raises(ConfigError, match="no run"):
        progress.snapshot(absent)
    assert not absent.exists()
    root = tmp_path / "run"
    store = begin(root)
    try:
        store._x("INSERT INTO run_metadata(key,value) VALUES ('finalization_context',?)",
                 (json.dumps({"stages": ["analysis", "integrate"]}),))
        with store.working("build", "Compile parser with coverage", sanitizer="coverage"):
            assert cli.main(["watch", str(root), "--live", "--once", "--json"]) == 0
            data = json.loads(capsys.readouterr().out)
            assert data["phase"] == "integrate" and data["active"]
            assert data["activities"][0]["label"] == "Compile parser with coverage"
            assert 0 < data["remaining_seconds"] <= 120
        assert not progress.snapshot(root)["activities"]
        assert "activity_finished" in (root / "events.jsonl").read_text()
    finally:
        store.close()


def test_live_and_saved_pages_explain_the_recorded_entry_choice(tmp_path):
    from fbv3 import html_report, summary_ui
    root = tmp_path / "run"
    store = begin(root)
    program = root / "results/program"
    program.mkdir(parents=True)
    analysis = {"status": "completed", "analysis": {"overview": "A stream parser with event and document APIs.",
        "candidates": [{"function": "yaml_parser_parse", "input": "Untrusted YAML bytes",
            "call_path": "yaml_parser_parse -> parser state machine", "selection_reason": "The public event API reaches the parser.",
            "citations": ["include/yaml.h:1432"], "api_constraints": [{"constraint": "Do not mix scan and parse on one parser."}]},
            {"function": "yaml_parser_load", "selection_reason": "The document API reaches composition."}]}}
    selection = {"source": "ranked_analysis", "targets": [{"function": "yaml_parser_parse"}]}
    (program / "analysis.json").write_text(json.dumps(analysis))
    (program / "selection.json").write_text(json.dumps(selection))
    try:
        value = progress.snapshot(root)
        assert value["entry_plan"]["selected_count"] == 1 and value["entry_plan"]["ranked_count"] == 2
        assert "Selected entries: yaml_parser_parse" in progress.render(value)
        saved = {"program_analysis": {**analysis, "selection": selection}, "triage": {"findings": []}}
        for content in (progress.render_html(value), summary_ui.render(saved), html_report.render(saved)):
            assert "Untrusted YAML bytes" in content and "Do not mix scan and parse" in content
            assert "include/yaml.h:1432" in content and "yaml_parser_load" in content
            assert 'href="results/program/program.md"' in content
        analysis["analysis"]["candidates"][0]["input"] = '<img src=x onerror="bad()">'
        assert '<img src=x' not in summary_ui.render({**saved, "program_analysis": {**analysis, "selection": selection}})
    finally:
        store.close()


def test_moved_windows_run_resolves_its_saved_session_on_another_platform(tmp_path):
    root = tmp_path / "moved"
    store = begin(root)
    session = root / "shared/sessions/example"
    session.mkdir(parents=True)
    (session / "activity.json").write_text(json.dumps({"tool": "build_project", "state": "running",
                                                       "started_at": time.time()}))
    store._x("INSERT OR REPLACE INTO run_metadata(key,value) VALUES ('original_directory',?)", (r"C:\work\scan",))
    store.start_session("example", "integrator", "codex", "integrate", "parse", r"C:\work\scan\shared\sessions\example")
    try:
        assert progress.snapshot(root)["sessions"][0]["activity"]["tool"] == "build_project"
        assert progress._safe_session(root, r"C:\work\scan", r"C:\work\outside\secret") is None
    finally:
        store.close()


def test_continuation_keeps_reused_analysis_visible_while_new_work_runs(tmp_path):
    root = tmp_path / "continued"
    store = begin(root)
    try:
        store._x("INSERT INTO run_metadata(key,value) VALUES ('progress:lg:parser',?)",
            (json.dumps({"lg": "parser", "functions_analysed": 3, "functions_reused": 71,
                         "functions_queued": 200}),))
        value = progress.snapshot(root)
        assert value["targets"][0]["analysed"] == 3
        assert "74/271" in progress.render(value)
        assert "74 / 271" in progress.render_html(value)
        assert "71 reused" in progress.render_html(value)
    finally:
        store.close()


def test_large_corpus_sampling_limits_are_visible_to_the_user(tmp_path):
    root = tmp_path / "run"
    store = begin(root)
    try:
        store._x("INSERT INTO run_metadata(key,value) VALUES ('progress:lg:parser',?)",
            (json.dumps({"lg": "parser", "exploration": {"coverage_agent": "ready",
                "corpus_replay": {"selected": 4000, "available": 7000, "replay_complete": False,
                                  "cumulative": True, "cache_reused": True}}}),))
        value = progress.snapshot(root)
        for shown in (progress.render(value), progress.render_html(value)):
            assert "coverage sample 4000/7000 inputs" in shown
            assert "replay time limit reached" in shown
            assert "cumulative measured coverage" in shown
    finally:
        store.close()


@pytest.mark.parametrize("covered", [0, 8])
def test_latest_llvm_measurement_is_not_hidden_by_a_stale_sampler(tmp_path, covered):
    root = tmp_path / "run"
    store = begin(root)
    try:
        store.add_coverage("parser", 10, corpus=12, functions_covered=5)
        current = {"functions_covered": covered, "functions_total": 11,
                   "branches_covered": 19, "branches_total": 40,
                   "expanded_functions_measured":11, "expanded_branches_covered":3, "expanded_branches_total":12}
        item = {"lg": "parser", "coverage_initial": {"functions_covered": 3},
                "coverage_current": current}
        store._x("INSERT INTO run_metadata(key,value) VALUES ('progress:lg:parser',?)",
                 (json.dumps(item),))
        target = progress.snapshot(root)["targets"][0]
        assert target["functions_covered"] == covered
        assert target["functions_total"] == 11 and target["branches_covered"] == 19
        assert target["expanded_branches_covered"] == 3
        assert "Expanded branches parser: 3/12 taken." in progress.render(progress.snapshot(root))
        assert "Expanded: 3 / 12" in progress.render_html(progress.snapshot(root))
        assert target["corpus"] == 12 and target["history"][-1]["functions_covered"] == 5
        item["coverage_final"] = {**current, "functions_covered": 9}
        store._x("UPDATE run_metadata SET value=? WHERE key='progress:lg:parser'", (json.dumps(item),))
        assert progress.snapshot(root)["targets"][0]["functions_covered"] == 9
    finally:
        store.close()


def test_running_tool_is_visible_before_it_returns_without_its_arguments(tmp_path, monkeypatch):
    root = tmp_path / "run"
    store = begin(root)
    session = root / "shared/sessions/example"
    session.mkdir(parents=True)
    store.start_session("example", "integrator", "codex", "integrate", "parse", str(session))
    monkeypatch.setattr(server, "CTX", {"session_dir": str(session)})
    entered, finish = threading.Event(), threading.Event()

    @server.recorded
    def build_project(private_argument):
        entered.set()
        assert finish.wait(5)
        return {"ok": True}

    thread = threading.Thread(target=lambda: build_project("private source and credentials"))
    thread.start()
    try:
        assert entered.wait(5)
        value = progress.snapshot(root)
        assert value["sessions"][0]["activity"]["state"] == "running"
        assert "Compile the project" in progress.working_text(value)
        assert "private source and credentials" not in json.dumps(value)
        assert "&lt;script&gt;" in progress.render_html(value)
        assert '<script>project' not in progress.render_html(value)
    finally:
        finish.set()
        thread.join(timeout=5)
        store.close()
    assert not list((session / "activity").glob("*.json"))
    assert json.loads((session / "activity.json").read_text())["state"] == "completed"


def test_live_status_shows_the_actual_agent_session_limit(tmp_path):
    root = tmp_path / "run"
    store = begin(root)
    session = root / "shared/sessions/example"
    session.mkdir(parents=True)
    store.start_session("example", "finder", "codex", "directed", "parse", str(session))
    (session / "ctx.json").write_text(json.dumps({"session_timeout_s": 72, "private_context": "do not display"}))
    started = store.sessions()[0]["created_at"]
    try:
        value = progress.snapshot(root, now=started + 20)
        active = value["sessions"][0]
        assert active["budget_seconds"] == 72 and active["remaining_seconds"] == 52
        for shown in (progress.render(value), progress.render_html(value)):
            assert "0m 52s until session limit" in shown
            assert "do not display" not in shown
        assert progress.snapshot(root, now=started + 100)["sessions"][0]["remaining_seconds"] == 0
        (session / "ctx.json").write_text('{"session_timeout_s": "unknown"}')
        assert "remaining_seconds" not in progress.snapshot(root)["sessions"][0]
    finally:
        store.close()


@pytest.mark.parametrize("command,label", [
    ("cd /src && CC=clang cmake --build /ws/build --parallel 1", "Compile the project"),
    ("make check PRIVATE_TOKEN=private-value", "Run project tests"),
    ("llvm-cov-18 export /ws/out/coverage/parser", "Measure code coverage"),
    ("rg --line-number private-value /src", "Inspect or prepare source files"),
    ("gdb -batch -ex 'print private-value' ./parser", "Inspect a failure in the debugger"),
])
def test_shell_activity_explains_the_work_without_disclosing_arguments(tmp_path, monkeypatch, command, label):
    root = tmp_path / "run"
    store = begin(root)
    session = root / "shared/sessions/example"
    session.mkdir(parents=True)
    store.start_session("example", "integrator", "codex", "integrate", "parse", str(session))
    monkeypatch.setattr(server, "CTX", {"session_dir": str(session)})
    entered, finish = threading.Event(), threading.Event()
    def execute(*args, **kwargs):
        entered.set()
        assert finish.wait(5)
        return {"exit_code": 0, "timed_out": False, "stdout": "", "stderr": "", "duration_s": 0}
    monkeypatch.setattr(server, "_dexec", execute)
    thread = threading.Thread(target=lambda: server.exec(command))
    thread.start()
    try:
        assert entered.wait(5)
        value = progress.snapshot(root)
        for output in (progress.render(value), progress.render_html(value)):
            assert label in output
            assert "private-value" not in output and command not in output
    finally:
        finish.set()
        thread.join(timeout=5)
        store.close()


def test_publisher_changes_its_page_as_work_changes_and_finishes(tmp_path):
    root = tmp_path / "run"
    store = begin(root)
    publisher = progress.Publisher(root, interval=0.02, console_interval=999).start()
    try:
        initial = json.loads((root / "progress.json").read_text())
        assert initial["active"] and 'id="refresh-toggle"' in (root / "live.html").read_text()
        store._x("INSERT INTO run_metadata(key,value) VALUES ('finalization_context',?)",
                 (json.dumps({"stages": ["directed"]}),))
        store._x("INSERT INTO run_metadata(key,value) VALUES ('progress:lg:parser',?)",
                 (json.dumps({"lg": "parser", "functions_analysed": 3, "functions_queued": 9,
                              "coverage_initial": {"functions_covered": 5, "functions_total": 11}}),))
        store.add_coverage("parser", 1, exec_s=120, corpus=7, functions_covered=6)
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            data = json.loads((root / "progress.json").read_text())
            if (data["phase"] == "directed" and data["targets"]
                    and data["targets"][0]["functions_covered"] == 6):
                break
            time.sleep(0.01)
        else:
            pytest.fail("live page did not receive the new phase and coverage")
        assert data["targets"][0]["analysed"] == 3
        assert data["targets"][0]["functions_covered"] == 6
        assert data["targets"][0]["corpus"] == 7
        (root / "report.md").write_text("# Saved report\n")
        store.end_run("completed")
    finally:
        publisher.close()
        store.close()
    data = json.loads((root / "progress.json").read_text())
    page = (root / "live.html").read_text()
    assert not data["active"] and data["status"] == "completed"
    assert 'id="refresh-toggle"' not in page and 'href="report.md"' in page


def test_live_budget_includes_time_already_spent_in_preflight(tmp_path):
    root = tmp_path / "run"
    store = begin(root)
    try:
        started = store.run()["started_at"]
        store._x("INSERT INTO run_metadata(key,value) VALUES ('deadline_at',?)", (str(started + 30),))
        value = progress.snapshot(root, now=started)
        assert value["elapsed_seconds"] == 0 and value["remaining_seconds"] == 30
        assert value["budget_used_seconds"] == 90
        assert 'value="75.0"' in progress.render_html(value)
    finally:
        store.close()


def test_coverage_trend_uses_bounded_measured_samples_without_inventing_values(tmp_path):
    from fbv3.coverage_chart import render
    root = tmp_path / "run"
    store = begin(root)
    try:
        store._x("INSERT INTO run_metadata(key,value) VALUES ('progress:lg:parser',?)",
                 (json.dumps({"lg": "parser", "coverage_initial": {"functions_total": 100}}),))
        for number in range(75):
            store.add_coverage("parser", number * 15, functions_covered=number + 1, edges=number * 2)
        value = progress.snapshot(root)
        target = value["targets"][0]
        assert len(target["history"]) == 60 and target["history"][0]["functions_covered"] == 16
        html = progress.render_html(value)
        assert 'aria-label="parser: Measured functions, 16 to 75' in html
        assert render({"history": [{"t": 1, "functions_covered": 5}]}) == ""
        fallback = render({"name": '<script>"', "history": [
            {"t": 1, "edges": 4}, {"t": 2, "edges": 7, "functions_covered": None}]})
        assert "Instrumented edges, 4 to 7" in fallback and "<script>" not in fallback
    finally:
        store.close()


def test_saved_live_view_keeps_corpus_counts_and_links_only_local_evidence(tmp_path):
    root = tmp_path / "saved"
    root.mkdir()
    finding = root / "results/findings/parse #1/report.md"
    finding.parent.mkdir(parents=True)
    finding.write_text("# Preserved finding\n")
    (root / "result.json").write_text(json.dumps({"name": "Parser", "status": "completed",
        "logic_groups": [{"lg": "parse", "functions_analysed": 3, "functions_queued": 9,
                          "corpus_inputs": 27, "coverage_final": {"functions_covered": 5,
                              "functions_total": 10, "branches_covered": 8, "branches_total": 20}}],
        "triage": {"findings": [{"id": "parse #1", "status": "needs_review",
            "report": "results/findings/parse #1/report.md", "analysis": {"title": "Saved evidence"}},
            {"id": "outside", "status": "needs_review", "report": "../../../outside.md"}]}}))
    value = progress.snapshot(root)
    assert value["targets"][0]["corpus"] == 27
    assert value["findings"][0]["report"] == str(finding)
    assert not value["findings"][1]["report"]
    terminal, html = progress.render(value), progress.render_html(value)
    assert "Branches hit" in terminal and "8/20" in terminal and str(finding) in terminal
    assert 'href="results/findings/parse%20%231/report.md"' in html
    assert 'href="../../../outside.md"' not in html


def test_live_view_explains_a_provider_refusal_without_hiding_its_message(tmp_path):
    root = tmp_path / "run"
    store = begin(root)
    refusal = {"backend": "codex", "role": "integrator", "message": "Rejected <request>"}
    store._x("INSERT INTO run_metadata(key,value) VALUES ('provider_refusal',?)", (json.dumps(refusal),))
    store.end_run("incomplete", end_reason="provider security refusal")
    try:
        value = progress.snapshot(root)
        assert value["provider_refusal"] == refusal and not value["active"]
        assert "SCAN STOPPED · SECURITY REFUSAL" in progress.render(value)
        assert "Rejected &lt;request&gt;" in progress.render_html(value)
        assert "Scan stopped by the provider" in progress.render_html(value)
    finally:
        store.close()


def test_retriage_is_shown_as_running_while_the_original_scan_stays_completed(tmp_path):
    from fbv3 import operations
    root = tmp_path / "run"
    store = Store(root)
    store.start_run("A scan that originally skipped triage", {"stages": ["directed"], "triage": {"enabled": False}})
    store.end_run("completed")
    operation = operations.start(store, "triage", seconds=120, subject="finding")
    try:
        value = progress.snapshot(root)
        assert value["status"] == "completed" and value["active"]
        assert "triage running · scan completed" in progress.render(value)
        assert "triage running · scan completed" in progress.render_html(value)
        assert "triage" in value["planned_stages"]
        assert 'class="step active"' in progress.render_html(value)
    finally:
        operations.finish(store, operation, "completed")
        store._x("DELETE FROM run_metadata WHERE key='finalization_state'")
        store.close()


def test_crash_collection_progress_is_measured_and_belongs_to_the_active_operation(tmp_path):
    from fbv3 import operations
    root = tmp_path / "run"
    store = Store(root)
    store.start_run("Saved scan", {"stages":["directed"]})
    store.end_run("completed")
    operation = operations.start(store, "collect-crashes", seconds=120)
    try:
        value = {"target":"parser", "total":10, "attempted":4, "replayed":3, "remaining":7}
        assert operations.progress(store, operation, value)
        assert not operations.progress(store, {"id":"old-operation"}, {"replayed":10})
        snapshot = progress.snapshot(root)
        assert snapshot['operation']['progress'] == value
        assert "replayed 3/10 saved inputs; 7 remaining" in progress.working_text(snapshot)
        assert "replayed 3/10 saved inputs; 7 remaining" in progress.render_html(snapshot)
        imported = {"phase":"import", "target":"parser", "total":3843, "imported":64, "remaining":3779}
        assert operations.progress(store, operation, imported)
        snapshot = progress.snapshot(root)
        assert "imported 64/3843 deferred inputs; 3779 remaining" in progress.working_text(snapshot)
        assert "imported 64/3843 deferred inputs; 3779 remaining" in progress.render_html(snapshot)
    finally:
        operations.finish(store, operation, "completed")
        store.close()


def test_live_finding_details_stay_bounded_without_truncating_the_totals(tmp_path):
    from report_contract import verification_evidence
    root = tmp_path / "run"
    store = begin(root)
    try:
        for number in range(103):
            record = {**verification_evidence(), "id": str(number), "status": "confirmed"}
            if number < 101:
                record["upstream_status"] = "known_issue"
            store.set_triage(str(number), "parser", "confirmed", record)
        value = progress.snapshot(root)
        assert len(value["findings"]) == 100
        assert value["counts"]["confirmed"] == 103
        assert value["counts"]["reportable"] == 2
    finally:
        store.close()
