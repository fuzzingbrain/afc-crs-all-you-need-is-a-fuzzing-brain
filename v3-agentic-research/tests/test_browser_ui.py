"""Exercise the local page in a real browser, including automatic file refresh."""

import json
import os
import time
from pathlib import Path

import pytest

from fbv3.progress import Publisher, render_html, snapshot
from fbv3.runtime.process import identity
from fbv3.store import Store

pytestmark = pytest.mark.browser


def test_local_live_page_updates_without_a_server_and_finishes_with_report_links(tmp_path):
    browser_api = pytest.importorskip("playwright.sync_api")
    root = tmp_path / "run"
    store = Store(root)
    store.start_run("Public parser", {"stages": ["analysis", "integrate", "directed"],
                                      "limits": {"wall_time_seconds": 120}})
    store._x("INSERT INTO run_metadata(key,value) VALUES ('orchestrator_process',?)",
             (json.dumps(identity(os.getpid())),))
    publisher = Publisher(root, interval=0.1, console_interval=999).start()
    try:
        with browser_api.sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": 1200, "height": 900})
                requested = []
                page.on("request", lambda request: requested.append(request.url))
                page.goto((root / "live.html").as_uri())
                browser_api.expect(page.get_by_role("heading", name="Prepare", exact=True)).to_be_visible()
                page.get_by_role("button", name="Pause updates", exact=True).click()
                store._x("INSERT INTO run_metadata(key,value) VALUES ('finalization_context',?)",
                         (json.dumps({"stages": ["analysis"]}),))
                store._x("INSERT INTO run_metadata(key,value) VALUES ('progress:lg:parser',?)",
                         (json.dumps({"lg": "parser", "functions_analysed": 3, "functions_queued": 9,
                                      "exploration": {"coverage_agent": "paused", "coverage_pushes": 2, "stagnant_rounds": 2},
                                      "coverage_initial": {"functions_covered": 8, "functions_total": 12},
                                      "coverage_current": {"functions_covered": 9, "functions_total": 12}}),))
                session = root / "shared/sessions/build"
                session.mkdir(parents=True)
                (session / "activity.json").write_text(json.dumps({"tool": "exec", "command_kind": "build",
                    "state": "running", "started_at": time.time() - 45}))
                (session / "ctx.json").write_text(json.dumps({"session_timeout_s": 120}))
                store.start_session("build", "integrator", "claude", "integrate", "parser/coverage", str(session))
                program = root / "results/program"
                program.mkdir(parents=True)
                (program / "analysis.json").write_text(json.dumps({"status": "completed", "analysis": {
                    "overview": "A public byte parser.", "candidates": [{"function": "parse_document",
                    "input": "Untrusted document bytes", "selection_reason": "The public API reaches the decoder.",
                    "public_contract": {"description": "The supported document parser accepts external byte buffers.",
                                        "citations": ["parser.h:20"]},
                    "citations": ["parser.h:20"], "api_constraints": [{"constraint": "Release each returned document."}]}]}}))
                (program / "selection.json").write_text(json.dumps({"source": "ranked_analysis",
                    "targets": [{"function": "parse_document"}]}))
                (program / "program.md").write_text("# Program analysis\n")
                for seconds, covered in ((0, 3), (15, 5), (30, 8)):
                    store.add_coverage("parser", seconds, functions_covered=covered, corpus=covered * 2)
                page.wait_for_timeout(3300)
                browser_api.expect(page.get_by_role("heading", name="Prepare", exact=True)).to_be_visible()
                page.get_by_role("button", name="Resume updates", exact=True).click()
                browser_api.expect(page.get_by_role("heading", name="Understand", exact=True)).to_be_visible(timeout=12000)
                browser_api.expect(page.get_by_role("img", name="parser: Measured functions, 3 to 8 · 0m 30s recorded")).to_be_visible()
                browser_api.expect(page.get_by_role("cell", name="9 / 12", exact=True)).to_be_visible()
                browser_api.expect(page.locator(".agents")).to_contain_text("Compile the project")
                browser_api.expect(page.locator(".agents")).to_contain_text("on this step")
                browser_api.expect(page.locator(".agents")).to_contain_text("until session limit")
                browser_api.expect(page.get_by_role("cell", name="parser Fuzzers running; coverage exploration is backing off before its next attempt", exact=False)).to_be_visible()
                page.get_by_role("button", name="Pause updates", exact=True).click()
                page.locator(".entry-plan summary").click()
                browser_api.expect(page.locator(".entry-plan")).to_contain_text("Release each returned document.")
                browser_api.expect(page.locator(".entry-plan")).to_contain_text("The supported document parser accepts external byte buffers.")
                browser_api.expect(page.get_by_role("link", name="Read the complete program analysis", exact=True)).to_be_visible()
                screenshots = os.environ.get("FBV3_TEST_BROWSER_OUTPUT")
                if screenshots:
                    destination = Path(screenshots)
                    destination.mkdir(parents=True, exist_ok=True)
                    page.screenshot(path=str(destination / "live-desktop.png"), full_page=True)
                page.set_viewport_size({"width": 390, "height": 844})
                assert page.evaluate("document.documentElement.scrollWidth <= document.documentElement.clientWidth")
                if screenshots:
                    page.screenshot(path=str(destination / "live-mobile.png"), full_page=True)
                page.get_by_role("button", name="Resume updates", exact=True).click()
                (root / "report.md").write_text("# Public parser report\n")
                store.end_run("completed")
                publisher.close()
                browser_api.expect(page.get_by_role("link", name="Markdown report", exact=True)).to_be_visible(timeout=12000)
                assert page.get_by_role("button", name="Pause updates", exact=True).count() == 0
                assert all(url.startswith("file:") for url in requested), requested
            finally:
                browser.close()
    finally:
        publisher.close()
        store.close()


def test_stale_local_page_explains_how_to_inspect_work_without_inventing_a_failure(tmp_path):
    browser_api = pytest.importorskip("playwright.sync_api")
    root = tmp_path / "run"
    store = Store(root)
    store.start_run("Slow storage", {"stages": ["directed"]})
    value = snapshot(root)
    value["updated_at"] = time.time() - 30
    page_file = root / "live.html"
    page_file.write_text(render_html(value))
    try:
        with browser_api.sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                page = browser.new_page()
                page.goto(page_file.as_uri())
                notice = page.get_by_role("heading", name="Status updates are delayed", exact=True)
                browser_api.expect(notice).to_be_visible()
                browser_api.expect(page.locator("#status-delay code")).to_contain_text("--live --once")
                assert page.get_by_role("heading", name="Recorded process has stopped", exact=True).count() == 0
                page.get_by_role("button", name="Pause updates", exact=True).click()
                browser_api.expect(notice).to_be_hidden()
                value["updated_at"] = time.time()
                page_file.write_text(render_html(value))
                page.get_by_role("button", name="Resume updates", exact=True).click()
                browser_api.expect(notice).to_be_hidden()
            finally:
                browser.close()
    finally:
        store.close()


def test_customer_can_filter_reportable_held_and_resolved_findings_in_the_local_summary(tmp_path):
    browser_api = pytest.importorskip("playwright.sync_api")
    from fbv3 import summary_ui
    from report_contract import verification_evidence
    def finding(name, **changes):
        return {**verification_evidence(), "id": name, "status": "confirmed",
                "analysis": {"title": name + " parser finding"}, **changes}
    rows = [finding("ready"), finding("known", upstream_status="known_issue"),
            finding("pending", security_impact={}), finding("resolved", status="duplicate")]
    page_file = summary_ui.write({"name": "Review queue", "triage": {"findings": rows}}, tmp_path)
    with browser_api.sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        try:
            page = browser.new_page(viewport={"width": 1200, "height": 900})
            page.goto(page_file.as_uri())
            visible = page.locator("tr[data-finding]:visible")
            browser_api.expect(visible).to_have_count(4)
            for selection, expected in (("ready", "ready parser"), ("held", "known parser"),
                                        ("needs_review", "pending parser"), ("resolved", "resolved parser")):
                page.get_by_role("combobox", name="Show findings", exact=True).select_option(selection)
                browser_api.expect(visible).to_have_count(1)
                browser_api.expect(visible).to_contain_text(expected)
            page.get_by_role("combobox", name="Show findings", exact=True).select_option("held")
            browser_api.expect(visible).to_contain_text("Credible: memory corruption")
            browser_api.expect(visible).to_contain_text("Triage: confirmed")
            screenshots = os.environ.get("FBV3_TEST_BROWSER_OUTPUT")
            if screenshots:
                destination = Path(screenshots)
                destination.mkdir(parents=True, exist_ok=True)
                page.screenshot(path=str(destination / "summary-desktop.png"), full_page=True)
            page.set_viewport_size({"width": 390, "height": 844})
            browser_api.expect(visible).to_have_count(1)
            assert page.evaluate("document.documentElement.scrollWidth <= document.documentElement.clientWidth")
            if screenshots:
                page.screenshot(path=str(destination / "summary-mobile.png"), full_page=True)
        finally:
            browser.close()


def test_customer_can_continue_a_zero_finding_scan_from_its_offline_summary(tmp_path):
    browser_api = pytest.importorskip("playwright.sync_api")
    from fbv3 import summary_ui
    store = Store(tmp_path)
    store.start_run("Parser with unfinished work", {})
    store.end_run("incomplete", "whole-run wall-clock budget exhausted")
    page_file = summary_ui.write({"name": "Parser with unfinished work", "status": "incomplete",
        "end_reason": "whole-run wall-clock budget exhausted", "vhs": {"by_status": {"pending_verify": 2}},
        "logic_groups": [{"lg": "parse_document", "functions_analysed": 3, "functions_reused": 2,
            "functions_queued": 8, "corpus_inputs": 27, "coverage_final": {"functions_covered": 11,
            "functions_total": 14, "branches_covered": 31, "branches_total": 50}}]}, tmp_path)
    store.close()
    with browser_api.sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        try:
            page = browser.new_page(viewport={"width": 1200, "height": 900})
            requests = []
            page.on("request", lambda request: requests.append(request.url))
            page.goto(page_file.as_uri())
            browser_api.expect(page.get_by_role("region", name="Hunt targets")).to_contain_text("11 / 14")
            browser_api.expect(page.get_by_role("region", name="Work remaining")).to_contain_text("Hypotheses to verify")
            browser_api.expect(page.get_by_role("region", name="Next steps").locator("code")).to_contain_text("resume")
            page.get_by_role("combobox", name="Show findings", exact=True).select_option("ready")
            browser_api.expect(page.get_by_role("region", name="Hunt targets")).to_be_visible()
            assert all(url.startswith("file:") for url in requests), requests
            screenshots = os.environ.get("FBV3_TEST_BROWSER_OUTPUT")
            if screenshots:
                destination = Path(screenshots)
                destination.mkdir(parents=True, exist_ok=True)
                page.screenshot(path=str(destination / "unfinished-summary-desktop.png"), full_page=True)
            page.set_viewport_size({"width": 390, "height": 844})
            browser_api.expect(page.get_by_role("region", name="Next steps")).to_be_visible()
            assert page.evaluate("document.documentElement.scrollWidth <= document.documentElement.clientWidth")
            if screenshots:
                page.screenshot(path=str(destination / "unfinished-summary-mobile.png"), full_page=True)
        finally:
            browser.close()
