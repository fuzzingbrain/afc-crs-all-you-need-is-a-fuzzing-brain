"""Opt-in recipient acceptance for a retained, real upstream finding.

The case file is kept outside Git. Its expected revision, sanitizer class,
faulting symbol, and upstream URL must be checked against upstream evidence
before running this test; they are not inferred from FBv3's result.
"""

import hashlib
import json
import os
import re
import subprocess
import tarfile
import uuid
from pathlib import Path

import pytest

from business_helpers import assert_git_source, inspect_archive, run_cli
from sarif_contract import validate_if_selected

pytestmark = pytest.mark.docker


def test_recipient_replays_real_fault_and_verifies_upstream_fix():
    selected = os.environ.get("FBV3_TEST_REPORT_CASE")
    if not selected:
        pytest.skip("set FBV3_TEST_REPORT_CASE to a reviewed external case JSON")
    case_path = Path(selected).resolve(strict=True)
    case = json.loads(case_path.read_text())
    required = {"archive", "archive_sha256", "finding", "source_commit", "crash_class",
                "fault_function", "upstream_url", "patch", "patch_sha256"}
    assert required <= case.keys(), f"missing independent case expectations: {required - case.keys()}"
    assert re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", case["source_commit"])
    archive = (case_path.parent / case["archive"]).resolve(strict=True)
    patch = (case_path.parent / case["patch"]).resolve(strict=True)
    with archive.open("rb") as stream:
        assert hashlib.file_digest(stream, "sha256").hexdigest() == case["archive_sha256"]
    assert hashlib.sha256(patch.read_bytes()).hexdigest() == case["patch_sha256"]
    output = Path(os.environ.get("FBV3_TEST_REPORT_OUTPUT", "runs/report-tests")).resolve()
    root = output / ("recipient-" + uuid.uuid4().hex[:12])
    root.mkdir(parents=True)
    log = root / "commands.log"
    # This independently reviewed archive can predate today's report format.
    delivered = inspect_archive(archive, current_format=False)
    assert delivered["documents"]["results/source.json"]["source_commit"] == case["source_commit"]
    prefix = "results/findings/" + case["finding"] + "/"
    with tarfile.open(archive, "r:gz") as bundle:
        original = bundle.extractfile(prefix + "crash_input.bin").read()
        record = json.load(bundle.extractfile(prefix + "triage.json"))
        text = bundle.extractfile(prefix + "report.md").read().decode("utf-8")
    assert record["status"] == "confirmed" and record["upstream_status"] == "known_issue"
    assert record["crash_class"] == case["crash_class"]
    production_class = case.get("production_crash_class", case["crash_class"])
    assert hashlib.sha256(original).hexdigest() == record["input_sha256"]
    assert case["upstream_url"] in text

    run_cli("verify-report", archive, "--finding", case["finding"], "--json", log_path=log)
    held = run_cli("verify-report", archive, "--finding", case["finding"], "--require-reportable", "--json",
                   log_path=log, expected=None)
    assert held.returncode != 0 and not json.loads(held.stdout)["ok"]
    inspected = json.loads(run_cli("findings", archive, case["finding"], "--json", log_path=log).stdout)[0]
    expected_blockers = ["current_policy"] if record.get("verification_version", 0) < 5 else []
    if record.get("verification_version", 0) < 4:
        expected_blockers.append("security_impact")
    expected_blockers.append("new_upstream_issue")
    assert not inspected["reportable"] and inspected["blocked_by"] == expected_blockers, \
        "the reviewed historical evidence lost an existing gate or skipped the required security-impact migration"

    for mode in ("harness", "production"):
        destination = root / mode
        run_cli("reproduce", archive, "--finding", case["finding"],
            *(["--harness"] if mode == "harness" else []), "--budget", "20", "--timeout", "180",
            "-o", destination, "--json", timeout=1320, log_path=log)
        result = json.loads((destination / "reproduction.json").read_text())
        trace = (destination / "output.log").read_text()
        assert result["matched"] and result["exit_code"] != 0
        expected_class = case["crash_class"] if mode == "harness" else production_class
        assert "ERROR: AddressSanitizer: " + expected_class in trace
        assert re.search(r"\bin " + re.escape(case["fault_function"]) + r"\b", trace)
        if mode == "production":
            assert_git_source(destination / "source/src", case["source_commit"])

    # A user-requested stop after a genuine crash is successful termination,
    # even though deliberate cleanup ends the still-running fuzzer process.
    unpacked = root / "unpacked"
    run_cli("unpack", archive, "-o", unpacked, "--json", log_path=log)
    finding = unpacked / prefix
    recipe = json.loads((finding / "build_recipe.json").read_text())
    toolchain_image = json.loads((root / "production/reproduction.json").read_text())["image"]["reference"]
    runner_image = json.loads((root / "harness/reproduction.json").read_text())["image"]["reference"]
    seeds = root / "known-input"
    seeds.mkdir()
    (seeds / "input").write_bytes(original)
    stopped = root / "stop-after-crash"
    run_cli("scan", "--project", record["project"], "--image", toolchain_image,
        "--runner-image", runner_image, "--prebuilt", finding / "runtime",
        "--binary", recipe["binary"], "--sanitizer", recipe["sanitizer"],
        "--src", root / "production/source/src", "--corpus", seeds,
        "--mode", "baseline", "--no-triage", "--profile", "small", "--sessions", "1",
        "--set", "directed.stop_on_crashes=1", "--budget", "20", "--duration", "60", "-o", stopped,
        timeout=240, log_path=log)
    result = json.loads((stopped / "result.json").read_text())
    assert result["status"] == "completed" and not result["sessions"]["total"]
    assert result["logic_groups"][0]["crashes"] >= 1
    assert not result["logic_groups"][0].get("fuzzer_errors")
    assert any(path.is_file() and path.read_bytes() == original
               for path in stopped.glob("lg/*/fuzz/global/corpus/*")), "the supplied real seed was lost"
    # The fuzzer may mutate a seed or discover another reproducer first. Bind
    # the new report to its actual fault and input, rather than requiring the
    # random first crash to preserve the supplied seed byte for byte.
    fresh_crashes = {}
    for saved in (stopped / "results/findings").glob("*/triage.json"):
        item = json.loads(saved.read_text())
        trace = (saved.parent / "sanitizer.log").read_text()
        if (item.get("crash_class") == case["crash_class"]
                and re.search(r"\bin " + re.escape(case["fault_function"]) + r"\b", trace)):
            data = (saved.parent / "crash_input.bin").read_bytes()
            assert hashlib.sha256(data).hexdigest() == item["input_sha256"]
            assert any(path.read_bytes() == data for path in (stopped / "results/raw-crashes").rglob("*.bin"))
            fresh_crashes[saved.parent.name] = data
    assert fresh_crashes, "the fresh scan did not retain the independently known real fault"
    all_findings = root / "all-findings.sarif"
    run_cli("sarif", stopped, "--all", "-o", all_findings, log_path=log)
    sarif = json.loads(all_findings.read_text())
    assert sarif["runs"][0]["results"], "the actual crash is missing from SARIF"
    validate_if_selected(sarif)

    # The fresh scan's standalone script must survive export and extraction;
    # recipients should not need FBv3's installation path to execute it.
    fresh_archive = root / "fresh-report.tar.gz"
    run_cli("export", stopped, "-o", fresh_archive, log_path=log)
    inspect_archive(fresh_archive)
    fresh = root / "fresh-recipient"
    run_cli("unpack", fresh_archive, "-o", fresh, "--json", log_path=log)
    scripts = [script for script in (fresh / "results/findings").glob("*/replay.sh")
               if script.parent.name in fresh_crashes
               and (script.parent / "crash_input.bin").read_bytes() == fresh_crashes[script.parent.name]]
    assert scripts, "a real saved crash has no standalone replay"
    for script in scripts:
        assert (script.parent / "sanitizer-seccomp.json").is_file()
        assert (script.parent / "MOBY-LICENSE").is_file()
        replayed = subprocess.run(["bash", str(script)], cwd=root, capture_output=True,
                                  text=True, timeout=180)
        assert replayed.returncode != 0
        assert "ERROR: AddressSanitizer: " + case["crash_class"] in replayed.stdout + replayed.stderr

    destination = root / "fix"
    run_cli("verify-fix", archive, "--finding", case["finding"], "--patch", patch,
        "--budget", "20", "--timeout", "180", "--attempts", "3", "-o", destination,
        "--json", timeout=1320, log_path=log)
    result = json.loads((destination / "fix-verification.json").read_text())
    assert result["candidate_passes"] and result["baseline"]["matched"]
    assert result["patch_sha256"] == case["patch_sha256"]
    assert len(result["attempts"]) == 3
    assert "ERROR: AddressSanitizer: " + production_class in (destination / "baseline/output.log").read_text()
    for number, attempt in enumerate(result["attempts"], 1):
        assert attempt["exit_code"] == 0 and attempt["phase"] == "run" and not attempt["incomplete_reason"]
        text = (destination / f"patched-{number}/output.log").read_text()
        assert "ERROR: AddressSanitizer:" not in text and "runtime error:" not in text
    assert hashlib.sha256(patch.read_bytes()).hexdigest() == case["patch_sha256"]
