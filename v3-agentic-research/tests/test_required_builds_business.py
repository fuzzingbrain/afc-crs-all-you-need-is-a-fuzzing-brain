"""A real compiler failure must return to the harness repair round."""

import json
import os
import threading
import time
import uuid
from pathlib import Path

import pytest

from business_helpers import assert_git_source
from fbv3.build.workspace_build import build_workspace
from fbv3.config import Target, Task
from fbv3.harness.integrate import Integration
from fbv3.harness.pipeline import HarnessStage
from fbv3.runtime.session import SessionResult
from fbv3.sandbox import docker
from fbv3.sandbox.workspace import Workspace
from fbv3.store import Store
from fbv3.tools import server

pytestmark = pytest.mark.docker
IMAGE = os.environ.get("FBV3_TEST_IMAGE", "fbv3-test-zlib")
REVISION = "e3dc0a85b7032e98380dec011bc8f2c2ee0d8fca"


def test_real_coverage_compiler_error_repairs_the_recipe_and_keeps_all_builds(tmp_path, monkeypatch):
    from fbv3.build import evidence as build_evidence
    if not docker.image_exists(IMAGE):
        if os.environ.get("FBV3_TEST_IMAGE"):
            pytest.fail(f"required Docker test image is unavailable: {IMAGE}")
        pytest.skip(f"{IMAGE} is not pulled")
    monkeypatch.setenv("FBV3_RESOURCE_PROFILE", "small")
    identifier = "required-builds-" + uuid.uuid4().hex[:12]
    ws = Workspace(tmp_path / "shared", run_id=identifier).layout()
    store = Store(tmp_path / "run")
    store.start_run("required-builds", {})
    saved_context = dict(server.CTX)
    try:
        source = ws.extract_source(IMAGE)
        assert_git_source(source / "zlib", REVISION)
        recipe = (source / "build.sh").read_text()
        code = (source / "compress_fuzzer.c").read_text()
        # A malformed compiler option models a recipe regression. The pinned
        # upstream source and harness are unchanged, and the real compiler
        # provides the failure oracle.
        broken = recipe.replace("set -euo pipefail", "set -euo pipefail\n"
            'if [ "$SANITIZER" = coverage ]; then\n'
            '  "$CC" -fbv3-invalid-coverage-option -c "$SRC/zlib/adler32.c" -o "$OUT/fail.o"\nfi')
        assert broken != recipe
        initial = {}
        for sanitizer in ("address", "coverage"):
            built = build_workspace(base_image=IMAGE, source_dir=source, build_sh=recipe,
                harness_files={"compress_fuzzer.c": code}, build_dir=ws.path("initial/" + sanitizer),
                sanitizer=sanitizer, run_id=identifier, timeout_s=180, memory_mb=1024, cpus=1,
                expected_binary="compress_fuzzer")
            assert built.ok, built.feedback()
            initial[sanitizer] = built.out_dir
        integrated = Integration("integrate", "integrated", binary="compress_fuzzer",
            source_path=str(source / "compress_fuzzer.c"), builds=initial, build_sh=recipe,
            harness_path="compress_fuzzer.c", source_dir=str(source))
        task = Task.from_dict({"name": "required-builds", "project": "zlib", "source_dir": str(source),
            "stages": ["harness"], "builder_image": IMAGE, "runner_image": IMAGE,
            "resource_profile": "small",
            "limits": {"wall_time_seconds": 1200}, "integrate": {"base_image": IMAGE},
            "lgs": [{"entry_functions": ["compress2"]}],
            "harness": {"research": False, "max_rounds": 2, "smoke_seconds": 2,
                        "min_edges": 1, "min_exec_s": 1, "sanitizers": ["address", "undefined"]}})
        ws.start(IMAGE, memory_mb=1024, cpus=1, pids=256)

        class RecordedProvider:
            stopped = threading.Event()
            deadline = time.monotonic() + 1200
            rounds = 0
            calls = []

            def run(self, role, **kwargs):
                self.calls.append(role)
                session = ws.path("sessions/" + str(len(self.calls)))
                (session / "out").mkdir(parents=True)
                if role == "harness":
                    self.rounds += 1
                    if self.rounds == 2:
                        assert "-fbv3-invalid-coverage-option" in kwargs["task"]
                    server.CTX.clear()
                    server.CTX.update(kwargs["ctx"], session_dir=str(session), session_id=session.name,
                                      role=role, tools=list(kwargs["tools"]))
                    result = server.build_harness(code, build_sh=broken if self.rounds == 1 else recipe)
                    assert result["ok"], result
                    assert server.submit_harness("Exercise the unchanged public compress2 API")["ok"]
                elif role == "reviewer":
                    (session / "out/review.json").write_text(json.dumps({"verdict": "accept"}))
                else:
                    pytest.fail("unexpected provider role: " + role)
                return SessionResult(session.name, role, "codex", "completed", session_dir=str(session))

        provider = RecordedProvider()
        result = HarnessStage(task, store, provider, ws, run_id=identifier,
                              run_dir=tmp_path / "run", integration=integrated).run_target(
                                  Target("compress2", binary="compress_fuzzer"))
        assert result.status == "accepted" and result.rounds == 2
        assert set(result.builds) == {"address", "coverage", "undefined"}
        for sanitizer, output in result.builds.items():
            recorded = build_evidence.read(Path(output), "compress_fuzzer")
            assert recorded["sanitizer"] == sanitizer
            assert (Path(recorded["directory"]) / "build.sh").read_text() == recipe
            assert recorded["compiled_marker"].encode() in (Path(output) / "compress_fuzzer").read_bytes()
        assert provider.calls == ["harness", "reviewer", "harness", "reviewer"]
        assert (Path(result.source_path).parent / "build.sh").read_text() == recipe
        assert (source / "build.sh").read_text() == recipe
        assert_git_source(source / "zlib", REVISION)
        assert [row["verdict"] for row in store.harness_rounds("compress2")] == ["required_build_failed", "accept"]
        first_log = ws.path("builds/compress2/required-1/coverage/build.log").read_text(errors="replace")
        assert "-fbv3-invalid-coverage-option" in first_log

        measured = tmp_path / "independent-coverage"
        measured.mkdir()
        (measured / "input").write_bytes(b"A caller's compressible bytes." * 30)
        replay = docker.run_container(["docker", "run", "--rm", "--network", "none", "--entrypoint", "bash",
            *docker.label_args(identifier, "acceptance-oracle"), *docker.resource_args(1024, 1, 256),
            "--user", docker.uid_gid(), *docker.bind_mount(result.builds["coverage"], "/out", "ro"),
            *docker.bind_mount(measured, "/work"), IMAGE, "-c",
            'set -eu; LLVM_PROFILE_FILE=/work/input.profraw /out/compress_fuzzer -runs=1 /work/input '
            '> /work/replay.log 2>&1; llvm-profdata merge -num-threads=1 /work/input.profraw '
            '-o /work/input.profdata; llvm-cov export -num-threads=1 -skip-expansions '
            '-instr-profile=/work/input.profdata /out/compress_fuzzer > /work/coverage.json'], timeout=90)
        assert replay.returncode == 0, replay.stderr.decode(errors="replace")
        exported = json.loads((measured / "coverage.json").read_text())
        assert any(row["name"] == "compress2" and row["count"] > 0
                   for unit in exported["data"] for row in unit["functions"])
    finally:
        server.CTX.clear()
        server.CTX.update(saved_context)
        ws.stop()
        docker.kill_run_containers(identifier)
        store.close()
