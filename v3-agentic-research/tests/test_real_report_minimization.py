"""Opt-in minimization of an independently replayed upstream crash input."""

import hashlib
import json
import os
import re
import tarfile
import uuid
from pathlib import Path

import pytest

from business_helpers import assert_git_source, run_cli, silent_claude

pytestmark = pytest.mark.docker


def test_recipient_minimizes_a_real_fault_without_rewriting_reviewed_evidence(monkeypatch):
    selected = os.environ.get("FBV3_TEST_REPORT_CASE")
    if not selected:
        pytest.skip("set FBV3_TEST_REPORT_CASE to a reviewed external case JSON")
    case_path = Path(selected).resolve(strict=True)
    case = json.loads(case_path.read_text())
    if "minimization_input" not in case:
        pytest.skip("the reviewed case has no independently replayed minimization input")
    archive = (case_path.parent / case["archive"]).resolve(strict=True)
    input_path = (case_path.parent / case["minimization_input"]).resolve(strict=True)
    original = input_path.read_bytes()
    assert hashlib.sha256(original).hexdigest() == case["minimization_input_sha256"]
    with archive.open("rb") as stream:
        assert hashlib.file_digest(stream, "sha256").hexdigest() == case["archive_sha256"]
    output = Path(os.environ.get("FBV3_TEST_REPORT_OUTPUT", "runs/report-tests")).resolve()
    root = output / ("minimizer-" + uuid.uuid4().hex[:12])
    root.mkdir(parents=True)
    log = root / "commands.log"
    unpacked = root / "report"
    with tarfile.open(archive, "r:gz") as bundle:
        bundle.extractall(unpacked, filter="data")
    finding = unpacked / "results/findings" / case["finding"]
    recipe = json.loads((finding / "build_recipe.json").read_text())
    record = json.loads((finding / "triage.json").read_text())
    for mode in ("harness", "production"):
        run_cli("reproduce", unpacked, "--finding", case["finding"],
            *(["--harness"] if mode == "harness" else []), "--time-limit", "20m", "--timeout", "180s",
            "-o", root / mode, "--json", timeout=1320, log_path=log)
    runner_image = json.loads((root / "harness/reproduction.json").read_text())["image"]["reference"]
    toolchain_image = json.loads((root / "production/reproduction.json").read_text())["image"]["reference"]
    source = root / "production/source/src"
    assert_git_source(source, case["source_commit"])
    seeds = root / "seeds"
    seeds.mkdir()
    (seeds / "independently-replayed-input").write_bytes(original)
    scan = root / "scan"
    monkeypatch.setenv("PATH", str(silent_claude(root / "silent-claude")) + os.pathsep + os.environ["PATH"])
    run_cli("scan", "--project", record["project"], "--image", toolchain_image,
        "--runner-image", runner_image, "--prebuilt", finding / "runtime", "--binary", recipe["binary"],
        "--sanitizer", recipe["sanitizer"], "--src", source, "--corpus", seeds,
        "--language", "c", "--mode", "baseline", "--backend", "claude", "--profile", "small", "--time-limit", "90s", "-o", scan,
        timeout=300, log_path=log, expected=None)
    matches = [path.parent for path in (scan / "results/findings").glob("*/crash_input.bin")
               if path.read_bytes() == original]
    assert len(matches) == 1, "the fresh scan did not preserve the independently replayed input"
    before = hashlib.sha256((scan / "result.json").read_bytes()).hexdigest()
    minimized = root / "minimized"
    run_cli("minimize", scan, "--finding", matches[0].name, "--timeout", "30s", "--time-limit", "20m",
            "-o", minimized, "--json", timeout=180, log_path=log)
    result = json.loads((minimized / "minimization.json").read_text())
    candidate = (minimized / "minimized.bin").read_bytes()
    assert result["reduced"] and result["matched"] and not result["production_verified"]
    assert (minimized / "original.bin").read_bytes() == original
    assert len(candidate) < len(original)
    assert hashlib.sha256(candidate).hexdigest() == result["candidate_sha256"]
    assert len(result["attempts"]) == 3
    location = re.compile(r"\bin " + re.escape(case["fault_function"]) + r"\s+(\S+:\d+):\d+")
    initial = (minimized / "original-replay.log").read_text()
    initial_location = location.search(initial)
    assert initial_location, "the original sanitizer trace does not locate the reviewed fault"
    for number in range(1, 4):
        trace = (minimized / f"candidate-replay-{number}.log").read_text()
        assert "ERROR: AddressSanitizer: " + case["crash_class"] in trace
        assert location.search(trace).group(1) == initial_location.group(1)
    assert hashlib.sha256((scan / "result.json").read_bytes()).hexdigest() == before
    with archive.open("rb") as stream:
        assert hashlib.file_digest(stream, "sha256").hexdigest() == case["archive_sha256"]
