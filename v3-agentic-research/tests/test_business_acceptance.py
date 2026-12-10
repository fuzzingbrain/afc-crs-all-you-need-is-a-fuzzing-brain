"""User journeys through the installed CLI and unchanged upstream zlib."""

from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import signal
import sqlite3
import subprocess
import sys
import tarfile
import time
import uuid
from pathlib import Path

import pytest

from business_helpers import assert_git_source, inspect_archive, run_cli
from fbv3.build.builder import build_harness
from fbv3.sandbox import docker
from fbv3.sandbox.workspace import Workspace

pytestmark = pytest.mark.docker

IMAGE = os.environ.get("FBV3_TEST_IMAGE", "fbv3-test-zlib")
REVISION = "e3dc0a85b7032e98380dec011bc8f2c2ee0d8fca"
INCOMPATIBLE_IMAGE = os.environ.get("FBV3_TEST_INCOMPATIBLE_IMAGE",
    "alpine@sha256:6baf43584bcb78f2e5847d1de515f23499913ac9f12bdf834811a3145eb11ca1")


@pytest.mark.parametrize("backend", ["codex", "claude"])
def test_provider_refusal_stops_the_public_scan_without_fallback(tmp_path, monkeypatch, backend):
    if not docker.image_exists(IMAGE):
        if os.environ.get("FBV3_TEST_IMAGE"):
            pytest.fail(f"required Docker test image is unavailable: {IMAGE}")
        pytest.skip(f"{IMAGE} is not pulled")
    monkeypatch.setenv("FBV3_RESOURCE_PROFILE", "small")
    run_id = "refusal-" + uuid.uuid4().hex[:12]
    owned_runs = [run_id]
    try:
        workspace = Workspace(root=tmp_path / "workspace", run_id=run_id).layout()
        source = workspace.extract_source(IMAGE) / "zlib"
        assert_git_source(source, REVISION)
        commands = tmp_path / "provider-calls.jsonl"
        providers = tmp_path / "providers"
        providers.mkdir()
        # Exercise the actual subprocess protocol with an independently fixed
        # provider error. The real provider is never asked to induce a refusal.
        program = '''import json, os, sys, time
from pathlib import Path
name = Path(sys.argv[0]).name
args = sys.argv[1:]
if args == ["login", "status"]:
    print("Logged in using ChatGPT")
elif args == ["auth", "status", "--json"]:
    print(json.dumps({"loggedIn": True, "authMethod": "oauth", "subscriptionType": "test"}))
elif args == ["--version"]:
    print("codex-cli 0.174.0" if name == "codex" else "2.1.339")
else:
    with open(os.environ["FBV3_TEST_PROVIDER_CALLS"], "a") as out:
        out.write(json.dumps({"backend": name, "args": args}) + "\\n")
    message = "This content was flagged for possible cybersecurity risk."
    event = {"type": "error", "message": message} if name == "codex" else {
        "type": "result", "is_error": True, "result": message}
    print(json.dumps(event), flush=True)
    time.sleep(30)
'''
        for name in ("codex", "claude"):
            executable = providers / name
            executable.write_text(f"#!{sys.executable}\n" + program)
            executable.chmod(0o755)
        env = {**os.environ, "PATH": str(providers) + os.pathsep + os.environ.get("PATH", ""),
               "FBV3_TEST_PROVIDER_CALLS": str(commands)}
        run = tmp_path / "refused scan"
        shown = run_cli("scan", "--project", "zlib", "--image", IMAGE, "--src", source,
            "--stage", "analysis", "--backend", backend, "--profile", "small", "--sessions", "1",
            "--budget", "20", "-o", run, cwd=tmp_path, env=env, timeout=120,
            log_path=tmp_path / "commands.log", expected=1)
        result = json.loads((run / "result.json").read_text())
        owned_runs.append(result["run_id"])
        assert result["status"] == "incomplete" and "provider security refusal" in result["end_reason"]
        assert result["provider_refusal"]["backend"] == backend
        assert result["sessions"]["total"] == 1
        assert result["sessions"]["by_status"].get("content_filtered") == 1
        assert [json.loads(line)["backend"] for line in commands.read_text().splitlines()] == [backend]
        assert "SCAN STOPPED" in shown.stdout and "Existing evidence" in shown.stdout
        assert "flagged for possible cybersecurity risk" in (run / "report.md").read_text()
        assert_git_source(run / "shared/src", REVISION)
        archive = tmp_path / "refusal report.tar.gz"
        run_cli("export", run, "-o", archive, cwd=tmp_path)
        assert inspect_archive(archive)["documents"]["result.json"]["provider_refusal"]["backend"] == backend
    finally:
        for owned in owned_runs:
            docker.kill_run_containers(owned)


@pytest.mark.parametrize("operation", ["cancel", "recover", "recover_legacy"])
def test_customer_can_stop_a_live_scan_and_continue_saved_work(tmp_path, monkeypatch, operation):
    if not docker.image_exists(IMAGE):
        if os.environ.get("FBV3_TEST_IMAGE"):
            pytest.fail(f"required Docker test image is unavailable: {IMAGE}")
        pytest.skip(f"{IMAGE} is not pulled")
    monkeypatch.setenv("FBV3_RESOURCE_PROFILE", "small")
    fixture_id = "cancel-" + uuid.uuid4().hex[:12]
    unrelated_id = fixture_id + "-unrelated"
    owned_runs = [fixture_id, unrelated_id]
    process = None
    run = tmp_path / "active scan"
    log = tmp_path / "commands.log"
    try:
        workspace = Workspace(root=tmp_path / "workspace", run_id=fixture_id).layout()
        source_root = workspace.extract_source(IMAGE)
        source = source_root / "zlib"
        assert_git_source(source, REVISION)
        harness = source_root / "compress_fuzzer.c"
        built = build_harness(builder_image=IMAGE, overlay="/src/compress_fuzzer.c",
            source=harness.read_text(), build_dir=tmp_path / "build", run_id=fixture_id,
            sanitizer="address", timeout_s=180, memory_mb=1024, cpus=1)
        assert built.ok, built.feedback()
        sentinel = docker.run(["docker", "run", "--rm", "-d", "--network", "none", "--entrypoint", "sleep",
            *docker.label_args(unrelated_id, "acceptance-sentinel"), *docker.resource_args(128, 1, 64),
            IMAGE, "120"], timeout=30)
        assert sentinel.returncode == 0, sentinel.stderr.decode(errors="replace")
        sentinel_id = sentinel.stdout.decode().strip()
        seeds = tmp_path / "seeds"
        seeds.mkdir()
        original = b"preserve this customer's corpus" * 20
        (seeds / "customer-input").write_bytes(original)
        argv = ["timeout", "180", sys.executable, "-m", "fbv3", "scan", "--project", "zlib",
            "--image", IMAGE, "--prebuilt", built.out_dir, "--binary", "compress_fuzzer",
            "--src", str(source), "--harness", str(harness), "--corpus", str(seeds),
            "--mode", "baseline", "--no-triage", "--profile", "small", "--sessions", "1",
            "--budget", "20", "--duration", "120", "-o", str(run)]
        with log.open("w") as output:
            process = subprocess.Popen(argv, cwd=tmp_path, stdout=output, stderr=subprocess.STDOUT,
                                       start_new_session=True)
            fuzzer_log = run / "lg/compress_fuzzer/fuzz/global/fuzzer.log"
            deadline = time.monotonic() + 60
            while time.monotonic() < deadline:
                if fuzzer_log.is_file() and "INFO: Loaded" in fuzzer_log.read_text(errors="replace"):
                    break
                assert process.poll() is None, log.read_text()[-3000:]
                time.sleep(0.1)
            else:
                pytest.fail("the real fuzzer never started: " + log.read_text()[-3000:])
            with sqlite3.connect("file:" + str(run / "fbv3.sqlite") + "?mode=ro", uri=True) as db:
                active_id, active_status = db.execute("SELECT id,status FROM runs ORDER BY started_at DESC LIMIT 1").fetchone()
                owner = json.loads(db.execute("SELECT value FROM run_metadata WHERE key='orchestrator_process'").fetchone()[0])
            owned_runs.append(active_id)
            assert active_status == "running"
            live = json.loads(run_cli("watch", run, "--live", "--once", "--json",
                                      cwd=tmp_path, timeout=30).stdout)
            assert live["active"] and live["phase"] == "directed"
            assert live["run_id"] == active_id and live["remaining_seconds"] > 0
            assert (run / "live.html").is_file() and (run / "progress.json").is_file()
            if operation == "cancel":
                cancelled = json.loads(run_cli("cancel", run, "--wait", "30", "--json",
                                              cwd=tmp_path, timeout=60).stdout)
                assert cancelled["requested"] and cancelled["status"] == "cancelled"
                assert process.wait(timeout=30) == 1, log.read_text()[-3000:]
                expected_status = "cancelled"
            else:
                # The PID comes from this test's newly created, still-running
                # child. A hard exit leaves cleanup and finalization to recover.
                os.kill(owner["pid"], signal.SIGKILL)
                assert process.wait(timeout=30) != 0
                if operation == "recover_legacy":
                    # Older releases only saved a group after it finished.
                    # Recreate that metadata layout without changing any
                    # upstream source, runtime, corpus, or process evidence.
                    with sqlite3.connect(run / "fbv3.sqlite") as db:
                        row = db.execute("SELECT value FROM run_metadata WHERE key='finalization_context'").fetchone()
                        context = json.loads(row[0])
                        context["logic_groups"] = []
                        db.execute("UPDATE run_metadata SET value=? WHERE key='finalization_context'",
                                   (json.dumps(context),))
                recovered = json.loads(run_cli("recover", run, "--json", cwd=tmp_path, timeout=90).stdout)
                assert recovered["recovered"] and recovered["status"] == "incomplete"
                assert recovered["removed_containers"] >= 1
                expected_status = "incomplete"
        result = json.loads((run / "result.json").read_text())
        assert result["status"] == expected_status and not result["sessions"]["total"]
        assert not list(run.glob(".fbv3-reserve-*")), "stopped hunts retained their disk reserve"
        assert result["logic_groups"][0]["binary"] == "compress_fuzzer"
        assert result["logic_groups"][0]["corpus_inputs"] >= 1
        assert not result["logic_groups"][0].get("fuzzer_errors")
        remaining = docker.run(["docker", "ps", "-aq", "--filter", f"label=fbv3.run={active_id}"], timeout=30)
        assert remaining.returncode == 0 and not remaining.stdout.strip()
        alive = docker.run(["docker", "inspect", "--format", "{{.State.Running}}", sentinel_id], timeout=30)
        assert alive.returncode == 0 and alive.stdout.strip() == b"true"
        archive = tmp_path / "cancelled report.tar.gz"
        run_cli("export", run, "-o", archive, cwd=tmp_path)
        assert inspect_archive(archive)["documents"]["result.json"]["status"] == expected_status
        continued = tmp_path / "continued scan"
        run_cli("resume", run, "--mode", "baseline", "--no-triage", "--budget", "20",
            "--duration", "90", "-o", continued, cwd=tmp_path, timeout=240)
        resumed = json.loads((continued / "result.json").read_text())
        owned_runs.append(resumed["run_id"])
        assert resumed["status"] == "completed" and resumed["parent_run_id"] == active_id
        corpus = continued / "lg/compress_fuzzer/fuzz/global/corpus"
        assert any(path.is_file() and path.read_bytes() == original for path in corpus.iterdir())
        assert_git_source(continued / "shared/src", REVISION)
    finally:
        if process is not None and process.poll() is None:
            os.killpg(process.pid, signal.SIGTERM)
            try:
                process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=15)
        for owned in owned_runs:
            docker.kill_run_containers(owned)


@pytest.mark.parametrize(("sanitizer", "engine", "runtime_symbol"), [
    ("undefined", "libfuzzer", b"__ubsan_handle_"),
    ("memory", "libfuzzer", b"__msan_init"),
    ("address", "afl", b"__asan_init"),
])
def test_prebuilt_runtime_selection_survives_scan_and_resume(tmp_path, monkeypatch,
                                                            sanitizer, engine, runtime_symbol):
    if not docker.image_exists(IMAGE):
        if os.environ.get("FBV3_TEST_IMAGE"):
            pytest.fail(f"required Docker test image is unavailable: {IMAGE}")
        pytest.skip(f"{IMAGE} is not pulled")
    monkeypatch.setenv("FBV3_RESOURCE_PROFILE", "small")
    run_id = "runtime-" + uuid.uuid4().hex[:12]
    owned_runs = [run_id]
    log = tmp_path / "commands.log"
    try:
        workspace = Workspace(root=tmp_path / "workspace", run_id=run_id).layout()
        source_root = workspace.extract_source(IMAGE)
        source = source_root / "zlib"
        assert_git_source(source, REVISION)
        harness = source_root / "compress_fuzzer.c"
        built = build_harness(builder_image=IMAGE, overlay="/src/compress_fuzzer.c",
            source=harness.read_text(), build_dir=tmp_path / "build", run_id=run_id,
            sanitizer=sanitizer, engine=engine, timeout_s=180, memory_mb=1024, cpus=1)
        assert built.ok, built.feedback()
        binary = Path(built.out_dir) / "compress_fuzzer"
        assert runtime_symbol in binary.read_bytes(), "the real binary has the wrong sanitizer runtime"
        dictionary = 'customer_token="fbv3_customer_seed"\n'
        (binary.parent / (binary.name + ".dict")).write_text(dictionary)
        if engine == "afl":
            assert (binary.parent / "afl-fuzz").is_file()
        seed = tmp_path / "seeds"
        seed.mkdir()
        (seed / "customer-input").write_bytes(b"ordinary compression input" * 16)
        run = tmp_path / "scan"
        # This journey checks real runtime and dictionary preservation. The
        # target budget also includes copying the saved binary and preparing
        # its container, which can exceed eight seconds on a mounted drive.
        # Separate undersized-budget tests cover interrupted startup.
        duration = "30"
        scanned = run_cli("scan", "--project", "zlib", "--image", IMAGE, "--prebuilt", binary.parent,
            "--binary", binary.name, "--sanitizer", sanitizer, "--set", f"engine={engine}",
            "--src", source, "--harness", harness, "--entry", "compress2", "--corpus", seed,
            "--mode", "baseline", "--no-triage", "--profile", "small", "--sessions", "1",
            "--budget", "20", "--duration", duration, "-o", run, cwd=tmp_path,
            timeout=240, log_path=log, expected=None)
        result = json.loads((run / "result.json").read_text())
        owned_runs.append(result["run_id"])
        execution = run / "lg/compress_fuzzer/fuzz/global"
        assert scanned.returncode == 0 and result["status"] == "completed", (
            scanned.stdout[-2000:] + scanned.stderr[-1000:] +
            (execution / "fuzzer.log").read_text(errors="replace")[-4000:])
        assert not result["sessions"]["total"]
        assert result["logic_groups"][0]["sanitizer"] == sanitizer
        if engine == "afl":
            stats = list((execution / "afl_out").rglob("fuzzer_stats"))
            assert stats, "AFL did not produce its own execution statistics"
            fields = dict(line.split(":", 1) for line in stats[0].read_text().splitlines() if ":" in line)
            fields = {key.strip(): value.strip() for key, value in fields.items()}
            assert int(fields["execs_done"]) > 0
            trace = (execution / "fuzzer.log").read_text(errors="replace")
            assert "Loaded 1 extra tokens" in trace, "AFL did not load the saved dictionary"
        else:
            trace = (execution / "fuzzer.log").read_text(errors="replace")
            assert "INFO: Loaded" in trace, "libFuzzer never initialized the real target"
            assert "Dictionary: 1 entries" in trace, "libFuzzer did not load the saved dictionary"
        continued = tmp_path / "continued"
        run_cli("resume", run, "--mode", "baseline", "--no-triage", "--budget", "20",
            "--duration", "90", "-o", continued, cwd=tmp_path, timeout=240, log_path=log)
        resumed = json.loads((continued / "result.json").read_text())
        owned_runs.append(resumed["run_id"])
        assert resumed["status"] == "completed" and resumed["parent_run_id"] == result["run_id"]
        assert resumed["logic_groups"][0]["sanitizer"] == sanitizer
        assert runtime_symbol in (continued / "lg/compress_fuzzer/out/address/compress_fuzzer").read_bytes()
        assert (continued / "lg/compress_fuzzer/out/address/compress_fuzzer.dict").read_text() == dictionary
        trace = (continued / "lg/compress_fuzzer/fuzz/global/fuzzer.log").read_text(errors="replace")
        assert ("Loaded 1 extra tokens" if engine == "afl" else "Dictionary: 1 entries") in trace
    finally:
        for owned in owned_runs:
            docker.kill_run_containers(owned)


def test_incompatible_runner_cannot_be_reported_as_a_successful_scan(tmp_path, monkeypatch):
    for image, required in ((IMAGE, "FBV3_TEST_IMAGE"),
                            (INCOMPATIBLE_IMAGE, "FBV3_TEST_INCOMPATIBLE_IMAGE")):
        if not docker.image_exists(image):
            if os.environ.get(required):
                pytest.fail(f"required Docker test image is unavailable: {image}")
            pytest.skip(f"{image} is not pulled")
    monkeypatch.setenv("FBV3_RESOURCE_PROFILE", "small")
    run_id = "bad-runtime-" + uuid.uuid4().hex[:12]
    owned_runs = [run_id]
    try:
        workspace = Workspace(root=tmp_path / "workspace", run_id=run_id).layout()
        source_root = workspace.extract_source(IMAGE)
        source = source_root / "zlib"
        assert_git_source(source, REVISION)
        harness = source_root / "compress_fuzzer.c"
        built = build_harness(builder_image=IMAGE, overlay="/src/compress_fuzzer.c",
            source=harness.read_text(), build_dir=tmp_path / "build", run_id=run_id,
            sanitizer="address", timeout_s=180, memory_mb=1024, cpus=1)
        assert built.ok, built.feedback()
        # Docker itself establishes the independent failure: this unchanged
        # glibc executable cannot load in the pinned musl-only image.
        direct = docker.run_container(["docker", "run", "--rm", "--network", "none", "--entrypoint", "",
            *docker.label_args(run_id, "acceptance-oracle"), *docker.resource_args(512, 1, 128),
            *docker.bind_mount(Path(built.out_dir), "/out", "ro"), INCOMPATIBLE_IMAGE,
            "/out/compress_fuzzer", "-runs=1"], timeout=30)
        assert direct.returncode != 0
        assert b"no such file or directory" in (direct.stdout + direct.stderr).lower()
        run = tmp_path / "failed scan"
        shown = run_cli("scan", "--project", "zlib", "--image", IMAGE,
            "--runner-image", INCOMPATIBLE_IMAGE, "--prebuilt", built.out_dir,
            "--binary", "compress_fuzzer", "--src", source, "--harness", harness,
            "--mode", "baseline", "--no-triage", "--profile", "small", "--sessions", "1",
            "--budget", "20", "--duration", "60", "-o", run, cwd=tmp_path,
            timeout=120, log_path=tmp_path / "commands.log", expected=1)
        result = json.loads((run / "result.json").read_text())
        owned_runs.append(result["run_id"])
        assert result["status"] == "incomplete" and "fuzzer" in result["end_reason"]
        failure = result["logic_groups"][0]["fuzzer_errors"][0]
        assert failure["exit_code"] == direct.returncode
        assert "no such file or directory" in Path(failure["log"]).read_text().lower()
        assert failure["log"] in shown.stdout
        assert result["logic_groups"][0]["elapsed_s"] < 30, "a dead target consumed its whole budget"
        assert (run / "report.md").is_file() and (run / "results.sarif").is_file()
        archive = tmp_path / "failed scan.tar.gz"
        run_cli("export", run, "-o", archive, cwd=tmp_path)
        delivered = inspect_archive(archive)
        assert failure["report_log"] in delivered["names"]
        assert (run / failure["report_log"]).read_bytes() == Path(failure["log"]).read_bytes()
    finally:
        for owned in owned_runs:
            docker.kill_run_containers(owned)


def test_continuation_keeps_the_original_image_when_its_tag_moves(tmp_path, monkeypatch):
    for selected in (IMAGE, INCOMPATIBLE_IMAGE):
        if not docker.image_exists(selected):
            pytest.skip(f"{selected} is not pulled")
    monkeypatch.setenv("FBV3_RESOURCE_PROFILE", "small")
    run_id = "image-resume-" + uuid.uuid4().hex[:12]
    alias = "fbv3-acceptance-" + uuid.uuid4().hex[:12] + ":selected"
    owned_runs = [run_id]
    log = tmp_path / "commands.log"
    try:
        original_image = docker.run(["docker", "image", "inspect", "--format", "{{.Id}}", IMAGE], timeout=30)
        assert original_image.returncode == 0
        original_id = original_image.stdout.decode().strip()
        tagged = docker.run(["docker", "image", "tag", IMAGE, alias], timeout=30)
        assert tagged.returncode == 0, tagged.stderr.decode(errors="replace")
        workspace = Workspace(root=tmp_path / "workspace", run_id=run_id).layout()
        source_root = workspace.extract_source(IMAGE)
        source = source_root / "zlib"
        assert_git_source(source, REVISION)
        harness = source_root / "compress_fuzzer.c"
        built = build_harness(builder_image=IMAGE, overlay="/src/compress_fuzzer.c",
            source=harness.read_text(), build_dir=tmp_path / "build", run_id=run_id,
            sanitizer="address", timeout_s=180, memory_mb=1024, cpus=1)
        assert built.ok, built.feedback()
        run = tmp_path / "original"
        run_cli("scan", "--project", "zlib", "--image", alias, "--prebuilt", built.out_dir,
            "--binary", "compress_fuzzer", "--src", source, "--harness", harness,
            "--mode", "baseline", "--no-triage", "--profile", "small", "--sessions", "1",
            "--budget", "20", "--duration", "30", "-o", run, cwd=tmp_path, timeout=240, log_path=log)
        first = json.loads((run / "result.json").read_text())
        owned_runs.append(first["run_id"])
        assert first["status"] == "completed" and not first["crashes"]
        assert "INFO: Loaded" in (run / "lg/compress_fuzzer/fuzz/global/fuzzer.log").read_text()
        # Only this test's private alias changes; the upstream source and both
        # immutable local images are untouched.
        changed = docker.run(["docker", "image", "tag", INCOMPATIBLE_IMAGE, alias], timeout=30)
        assert changed.returncode == 0, changed.stderr.decode(errors="replace")
        continued = tmp_path / "continued"
        run_cli("resume", run, "--mode", "baseline", "--no-triage", "--budget", "20",
            # Importing the saved real corpus is part of this target budget.
            "--duration", "90", "-o", continued, cwd=tmp_path, timeout=240, log_path=log)
        second = json.loads((continued / "result.json").read_text())
        owned_runs.append(second["run_id"])
        assert second["status"] == "completed" and second["parent_run_id"] == first["run_id"]
        assert "INFO: Loaded" in (continued / "lg/compress_fuzzer/fuzz/global/fuzzer.log").read_text()
        environment = json.loads((continued / "results/runtime-environment.json").read_text())
        assert environment["complete"] is True
        assert environment["runner"]["id"] == original_id
        assert environment["toolchain"]["id"] == original_id
        assert_git_source(continued / "shared/src", REVISION)
    finally:
        for owned in owned_runs:
            docker.kill_run_containers(owned)
        docker.run(["docker", "image", "rm", alias], timeout=30)


def test_prebuilt_user_can_scan_move_resume_and_deliver_without_an_agent(tmp_path, monkeypatch):
    if not docker.image_exists(IMAGE):
        if os.environ.get("FBV3_TEST_IMAGE"):
            pytest.fail(f"required Docker test image is unavailable: {IMAGE}")
        pytest.skip(f"{IMAGE} is not pulled")
    monkeypatch.setenv("FBV3_RESOURCE_PROFILE", "small")
    run_id = "business-" + uuid.uuid4().hex[:12]
    fixture = tmp_path / "original inputs"
    log = tmp_path / "commands.log"
    owned_runs = [run_id]
    try:
        workspace = Workspace(root=fixture / "workspace", run_id=run_id).layout()
        source_root = workspace.extract_source(IMAGE)
        source = source_root / "zlib"
        assert_git_source(source, REVISION)
        harness = source_root / "compress_fuzzer.c"
        builds = {}
        for sanitizer in ("address", "coverage"):
            built = build_harness(builder_image=IMAGE, overlay="/src/compress_fuzzer.c",
                source=harness.read_text(), build_dir=fixture / sanitizer, run_id=run_id,
                sanitizer=sanitizer, timeout_s=180, memory_mb=1024, cpus=1)
            assert built.ok, built.feedback()
            builds[sanitizer] = Path(built.out_dir)
        seed = fixture / "seeds"
        seed.mkdir()
        known_input = b"A real caller's compressible input. " * 20
        (seed / "customer-input").write_bytes(known_input)
        # A busy Docker Desktop can spend the whole target budget starting a
        # container. Forward every real Docker command; add only that latency.
        docker_command = shutil.which("docker")
        assert docker_command
        delayed = tmp_path / "slow-docker"
        delayed.mkdir()
        shim = delayed / "docker"
        shim.write_text(f"#!{sys.executable}\nimport os, sys, time\n"
                        "kind = 'fbv3.kind=' + os.environ.get('FBV3_TEST_DELAY_KIND', 'workspace')\n"
                        "if len(sys.argv) > 1 and sys.argv[1] == 'run' and kind in sys.argv:\n"
                        "    time.sleep(float(os.environ.get('FBV3_TEST_DELAY_SECONDS', '2')))\n"
                        f"os.execv({docker_command!r}, [{docker_command!r}, *sys.argv[1:]])\n")
        shim.chmod(0o755)
        slow_environment = {**os.environ, "PATH": str(delayed) + os.pathsep + os.environ.get("PATH", "")}
        short = tmp_path / "one-second scan"
        attempt = run_cli("scan", "--project", "zlib", "--image", IMAGE,
            "--prebuilt", builds["address"], "--binary", "compress_fuzzer",
            "--coverage-build", builds["coverage"], "--src", source, "--harness", harness,
            "--entry", "compress2", "--corpus", seed, "--mode", "baseline", "--no-triage",
            "--profile", "small", "--sessions", "1", "--budget", "20", "--duration", "1",
            "-o", short, cwd=tmp_path, timeout=120, log_path=log, expected=None, env=slow_environment)
        short_result = json.loads((short / "result.json").read_text())
        preparation = [json.loads(line) for line in (short / "events.jsonl").read_text().splitlines()]
        labels = {item.get("label") for item in preparation if item.get("event") == "activity_started"}
        assert "Prepare compress_fuzzer fuzzing workspace" in labels and "Import compress_fuzzer seed corpus" in labels
        owned_runs.append(short_result["run_id"])
        if short_result["status"] == "completed":
            actual_log = short / "lg/compress_fuzzer/fuzz/global/fuzzer.log"
            assert attempt.returncode == 0 and actual_log.is_file() and "INFO: Loaded" in actual_log.read_text(), (
                "the scan claimed success without starting its fuzzer")
        else:
            assert attempt.returncode == 1 and short_result["status"] == "incomplete"
            assert "budget" in short_result["end_reason"]
        delayed_fuzzer = tmp_path / "slow fuzzer startup"
        attempt = run_cli("scan", "--project", "zlib", "--image", IMAGE,
            "--prebuilt", builds["address"], "--binary", "compress_fuzzer", "--src", source,
            "--corpus", seed, "--mode", "baseline", "--no-triage", "--profile", "small",
            "--sessions", "1", "--budget", "20", "--duration", "8", "-o", delayed_fuzzer,
            cwd=tmp_path, timeout=120, log_path=log, expected=None,
            env={**slow_environment, "FBV3_TEST_DELAY_KIND": "fuzzer", "FBV3_TEST_DELAY_SECONDS": "20"})
        delayed_result = json.loads((delayed_fuzzer / "result.json").read_text())
        owned_runs.append(delayed_result["run_id"])
        assert attempt.returncode == 1 and delayed_result["status"] == "incomplete", (
            "the scan claimed success while its Docker client was still starting")
        assert "budget" in delayed_result["end_reason"]
        remaining = docker.run(["docker", "ps", "-aq", "--filter",
                                "label=fbv3.run=" + delayed_result["run_id"]], timeout=30)
        assert remaining.returncode == 0 and not remaining.stdout.strip()
        run = tmp_path / "first scan"
        # This successful journey also requires a fresh LLVM export. Leave
        # room for Docker startup and shutdown on a busy host; the deliberately
        # undersized budgets above still exercise the incomplete-run contract.
        run_cli("scan", "--project", "zlib", "--image", IMAGE, "--runner-image", IMAGE,
            "--prebuilt", builds["address"], "--binary", "compress_fuzzer",
            "--coverage-build", builds["coverage"], "--src", source, "--harness", harness,
            "--entry", "compress2", "--corpus", seed, "--mode", "baseline", "--no-triage",
            "--profile", "small", "--sessions", "1", "--budget", "20", "--duration", "60",
            "-o", run, cwd=tmp_path, timeout=240, log_path=log)
        first = json.loads((run / "result.json").read_text())
        owned_runs.append(first["run_id"])
        assert first["status"] == "completed" and not first["sessions"]["total"]
        assert first["source"]["source_commit"] == REVISION
        assert_git_source(run / "shared/src", REVISION)
        assert (run / "lg/compress_fuzzer/out/address/compress_fuzzer").is_file()
        measured = tmp_path / "independent coverage"
        measured.mkdir()
        (measured / "input").write_bytes(known_input)
        replay = docker.run_container(["docker", "run", "--rm", "--network", "none", "--entrypoint", "bash",
            *docker.label_args(run_id, "acceptance-oracle"), *docker.resource_args(1024, 1, 512),
            "--user", docker.uid_gid(), *docker.bind_mount(run / "lg/compress_fuzzer/out/coverage", "/out", "ro"),
            *docker.bind_mount(measured, "/work", "rw"), IMAGE, "-c",
            'set -eu; LLVM_PROFILE_FILE=/work/customer.profraw /out/compress_fuzzer -runs=1 /work/input '
            '> /work/replay.log 2>&1; llvm-profdata merge -num-threads=1 /work/customer.profraw '
            '-o /work/customer.profdata; llvm-cov export -num-threads=1 -skip-expansions '
            '-instr-profile=/work/customer.profdata /out/compress_fuzzer > /work/coverage.json'], timeout=90)
        assert replay.returncode == 0, replay.stderr.decode(errors="replace")
        raw_coverage = json.loads((measured / "coverage.json").read_text())
        assert any(row["name"] == "compress2" and row["count"] > 0
                   for unit in raw_coverage["data"] for row in unit["functions"])
        # Compare our exploration feedback with the real compiler's branch
        # records, independently of FBv3's saved summary or ranking code.
        # This pinned zlib implements compress2 as a branch-free wrapper;
        # compress2_z is the actual checked compression loop it calls.
        compiler_rows = [row for unit in raw_coverage["data"] for row in unit["functions"]
                         if row["name"] == "compress2_z"]
        compiler_branches = {(*branch[:4], direction): branch[direction] > 0
            for row in compiler_rows for branch in row["branches"] if branch[6] == 0
            for direction in (4, 5)}
        from fbv3.fuzz.coverage import parse_export
        indexed = next(row for row in parse_export(raw_coverage) if row.name == "compress2_z")
        assert indexed.branches_total == len(compiler_branches) > 0
        assert indexed.branches_covered == sum(compiler_branches.values()) > 0
        actual_lines = {coordinate[0] for coordinate, hit in compiler_branches.items() if not hit}
        assert actual_lines <= set(indexed.uncovered_lines)
        measured_final = first["logic_groups"][0]["coverage_final"]
        assert 0 < measured_final["branches_covered"] <= measured_final["branches_total"]
        measured_names = set()
        for key in ("coverage_initial", "coverage_final"):
            measured_names.update(first["logic_groups"][0].get(key, {}).get("covered_names", []))
        assert "compress2" in measured_names
        corpus = run / "lg/compress_fuzzer/fuzz/global/corpus"
        assert any(p.is_file() and p.read_bytes() == known_input for p in corpus.iterdir())
        before = hashlib.sha256((run / "result.json").read_bytes()).hexdigest()

        # A customer moves the evidence and removes the original build inputs.
        # Continuation must stand on the saved source, runtime, and corpus.
        moved = tmp_path / "moved evidence"
        run.rename(moved)
        fixture.rename(tmp_path / "original inputs unavailable")
        continued = tmp_path / "continued scan"
        run_cli("resume", moved, "--mode", "baseline", "--no-triage", "--budget", "20",
            "--duration", "90", "-o", continued, cwd=tmp_path, timeout=300, log_path=log)
        second = json.loads((continued / "result.json").read_text())
        owned_runs.append(second["run_id"])
        assert second["status"] == "completed" and second["parent_run_id"] == first["run_id"]
        assert not second["sessions"]["total"]
        assert_git_source(continued / "shared/src", REVISION)
        assert hashlib.sha256((moved / "result.json").read_bytes()).hexdigest() == before
        corpus = continued / "lg/compress_fuzzer/fuzz/global/corpus"
        assert any(p.is_file() and p.read_bytes() == known_input for p in corpus.iterdir())

        archive = tmp_path / "customer report.tar.gz"
        private = continued / "shared/sessions/unpublished/auth.json"
        private.parent.mkdir(parents=True, exist_ok=True)
        private.write_text('{"token":"business-acceptance-do-not-export"}\n')
        run_cli("export", continued, "-o", archive, cwd=tmp_path, log_path=log)
        delivered = inspect_archive(archive)
        assert not any("unpublished" in name for name in delivered["names"])
        assert delivered["documents"]["results/source.json"]["source_commit"] == REVISION
        assert delivered["documents"]["result.json"]["run_id"] == second["run_id"]
        run_cli("verify-bundle", archive, "--json", cwd=tmp_path, log_path=log)
        # The recipient has only the archive. No live run directory is needed.
        shutil.rmtree(continued)
        shown = run_cli("summary", archive, "--json", cwd=tmp_path, log_path=log)
        assert json.loads(shown.stdout)["run_id"] == second["run_id"]

        # Transit corruption must fail independently of the manifest producer.
        corrupted = tmp_path / "damaged report.tar.gz"
        with tarfile.open(archive, "r:gz") as original, tarfile.open(corrupted, "w:gz") as changed:
            for member in original:
                stream = original.extractfile(member) if member.isfile() else None
                if member.name == "report.md":
                    data = stream.read() + b"\nchanged in transit\n"
                    member.size = len(data)
                    stream = io.BytesIO(data)
                changed.addfile(member, stream)
        run_cli("verify-bundle", corrupted, "--json", cwd=tmp_path, log_path=log, expected=2)
        run_cli("summary", corrupted, cwd=tmp_path, log_path=log, expected=2)
    finally:
        for owned in owned_runs:
            docker.kill_run_containers(owned)
