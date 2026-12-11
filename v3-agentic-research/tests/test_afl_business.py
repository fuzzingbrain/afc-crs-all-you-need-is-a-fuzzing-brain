"""Real AFL seed exchange against unchanged pinned upstream zlib."""

import ctypes
import errno
import hashlib
import json
import os
import select
import sys
import time
import uuid
from pathlib import Path
from types import SimpleNamespace

import pytest

from fbv3.build.builder import build_harness
from fbv3.build.afl_context import prepare, selection_hash
from fbv3.fuzz.fuzzer import Fuzzer, FuzzerSpec, CONTEXT_EVENT
from fbv3.sandbox import docker

pytestmark = pytest.mark.docker


def test_real_afl_context_worker_replays_and_measures_its_generated_input(tmp_path, monkeypatch):
    from fbv3.directed.context import ContextStore, canonical, digest, file_digest
    from fbv3.build import evidence as build_evidence
    from fbv3.directed.guidance import RuntimeGuidance
    from fbv3.fuzz.isolated_coverage import IsolatedCoverage
    from fbv3.fuzz.runtime_identity import record as record_runtime
    from fbv3.locks import file_lock
    from fbv3.sandbox.image import ensure_image
    from fbv3.sandbox.workspace import Workspace, copy_runtime_bundle
    from fbv3.store import Store
    from fbv3.tools import context_guidance
    image = os.environ.get("FBV3_TEST_IMAGE", "fbv3-test-zlib")
    if not docker.image_exists(image):
        if os.environ.get("FBV3_TEST_IMAGE"):
            pytest.fail(f"required Docker test image is unavailable: {image}")
        pytest.skip(f"{image} is not pulled")
    monkeypatch.setenv("FBV3_RESOURCE_PROFILE", "small")
    run_id = "afl-context-replay-" + uuid.uuid4().hex[:12]
    code = (Path(__file__).parents[1] / "docker/test-zlib-harness.c").read_text()
    builds = {}
    for sanitizer, engine in (("address", "afl"), ("coverage", "libfuzzer")):
        result = build_harness(builder_image=image, overlay="/src/compress_fuzzer.c", source=code,
            build_dir=tmp_path / sanitizer, run_id=run_id, engine=engine, sanitizer=sanitizer,
            timeout_s=180, memory_mb=1024, cpus=1)
        assert result.ok, result.feedback()
        builds[sanitizer] = Path(result.out_dir)
        recorded = build_evidence.read(builds[sanitizer], result.binary)
        assert recorded["sanitizer"] == sanitizer and recorded["engine"] == engine
        assert recorded["binary_sha256"] == file_digest(builds[sanitizer] / result.binary)
        assert recorded["compiled_marker"].encode() in (builds[sanitizer] / result.binary).read_bytes()
        assert (Path(recorded["directory"]) / "build.log").read_text() == Path(result.log_path).read_text()
        assert (Path(recorded["directory"]) / "build.sh").is_file()
    ws = Workspace(tmp_path / "workspace", run_id=run_id).layout()
    for sanitizer, output in builds.items():
        copy_runtime_bundle(output, ws.path("out/" + sanitizer), "compress_fuzzer")
        assert build_evidence.read(ws.path("out/" + sanitizer), "compress_fuzzer")["binary_sha256"] == file_digest(output / "compress_fuzzer")
    ws.extract_llvm_tools(image)
    ws.path("fuzz/global/corpus").mkdir(parents=True)
    runtimes = record_runtime(ws.root,"compress_fuzzer")["builds"]
    manifest = {"sanitizer_sha256":runtimes["address"]["binary_sha256"],
                "coverage_sha256":runtimes["coverage"]["binary_sha256"],
                "sanitizer_runtime_sha256":runtimes["address"]["runtime_sha256"],
                "coverage_runtime_sha256":runtimes["coverage"]["runtime_sha256"]}
    evidence = ContextStore(ws.root, digest(canonical(manifest).encode()))
    evidence.initialize(manifest)
    events = Store(tmp_path / "run")
    worker = RuntimeGuidance.__new__(RuntimeGuidance)
    worker.ws, worker.store, worker.manifest, worker.afl_target = ws, evidence, manifest, True
    worker.run = SimpleNamespace(lg=SimpleNamespace(name="zlib", binary="compress_fuzzer"),
        cfg=SimpleNamespace(per_input_timeout_s=2), _monitor=None, store=events)
    worker._left = lambda: 100
    ws.start(ensure_image(), memory_mb=1024, cpus=1, pids=512)
    try:
        worker.measurement_ws = IsolatedCoverage.from_workspace(ws, memory_mb=768, cpus=1, pids=128)
        # A corpus replay may hold this lock for minutes. Its private LLVM
        # profile must not prevent the exact-input evidence needed by an agent.
        with file_lock(ws.path("coverage/.fbv3-export.lock"), "real concurrent corpus export"):
            parent = worker.measure(b"valid zlib input")
            assert parent["evidence"]["runtime"] == runtimes["coverage"]
            server = SimpleNamespace(CTX={"coverage_bin":"/ws/out/coverage/compress_fuzzer",
                "context_coverage_image":worker.measurement_ws.image, "run_id":run_id,
                "session_id":"coverage-tool", "probe_memory_mb":768, "probe_cpus":1, "probe_pids":128},
                _ws_root=lambda:ws.root, _to_host=ws.to_host, _to_container=ws.to_container,
                _tool_timeout=lambda seconds:seconds)
            tool_seed = context_guidance.ensure_seed(server, evidence, b"tool-generated zlib input")
            assert tool_seed["evidence"]["input_sha256"] == digest(b"tool-generated zlib input")
            assert tool_seed["evidence"]["runner"]["image"] == worker.measurement_ws.image
        assert parent["evidence"]["runner"]["image"] == worker.measurement_ws.image
        assert parent["evidence"]["input_sha256"] == digest(b"valid zlib input")
        filename, spans = next((name, lines) for name, lines in parent["evidence"]["lines"].items()
                               if name.endswith("compress.c") and lines)
        context = evidence.add_context({"kind":"path", "location":{"file":filename,"line":spans[0][0]}})
        key = evidence.add_mutator(context, {"code":"def mutate(seed): return seed + b'!'"})
        result = worker._execute(evidence.mutators()[0], evidence.context(context), parent)
        evidence.record_attempt(key, parent["hash"], result)
        assert result.get("exit_code") == 0 and "error" not in result, result
        assert result["sanitizer_runtime"] == runtimes["address"]
        from fbv3.fuzz.target_witness import read as read_execution
        witness = read_execution(evidence.root / "execution-witnesses", result["execution_witness"],
            input_path=evidence.input_path(result["child_sha256"]), manifest=manifest)
        assert witness["exit_code"] == 0 and witness["execution_complete"] and witness["mutator_id"] == key
        assert evidence.publish(tmp_path / "published-context")["included_execution_witnesses"] == 1
        assert evidence.input_path(result["child_sha256"]).read_bytes() == b"valid zlib input!"
        assert evidence.seed(result["child_sha256"])["evidence"]["input_sha256"] == result["child_sha256"], \
            "the real LLVM replay did not measure the generated bytes"
        assert result["runner"]["hash_randomization"] == 0
    finally:
        ws.stop()
        events.close()
        docker.kill_run_containers(run_id)


def test_real_afl_executes_context_mutation_stage(tmp_path, monkeypatch):
    image = os.environ.get("FBV3_TEST_IMAGE", "fbv3-test-zlib")
    if not docker.image_exists(image):
        if os.environ.get("FBV3_TEST_IMAGE"):
            pytest.fail(f"required Docker test image is unavailable: {image}")
        pytest.skip(f"{image} is not pulled")
    monkeypatch.setenv("FBV3_RESOURCE_PROFILE", "small")
    run_id = "afl-context-" + uuid.uuid4().hex[:12]
    selected = os.environ.get("FBV3_TEST_AFL_BUILD")
    if selected:
        build = Path(selected).resolve(strict=True)
    else:
        result = build_harness(builder_image=image, overlay="/src/compress_fuzzer.c",
            source=(Path(__file__).parents[1] / "docker/test-zlib-harness.c").read_text(),
            build_dir=tmp_path / "build", run_id=run_id, engine="afl", timeout_s=180,
            memory_mb=1024, cpus=1)
        assert result.ok, result.feedback()
        build = Path(result.out_dir)
    context, corpus = tmp_path / "context", tmp_path / "corpus"
    (context / "inputs").mkdir(parents=True)
    assert prepare(context, image, run_id=run_id, timeout_s=60)
    corpus.mkdir()
    data = b"independently selected zlib input" * 3
    sha = hashlib.sha256(data).hexdigest()
    (context / "inputs" / sha).write_bytes(data)
    (context / "seeds.tsv").write_text(f"9 {sha}\n")
    (context / "energy.tsv").write_text(f"9 {selection_hash(data):x} {len(data)}\n")
    (corpus / "initial").write_bytes(b"x")
    fuzzer = Fuzzer(FuzzerSpec(name="zlib-context", image=image, build_out=build,
        binary="compress_fuzzer", corpus=corpus, crashes=tmp_path / "execution/crashes",
        engine="afl", context_dir=context, max_total_time=20, memory_mb=768, cpus=1), run_id=run_id)
    try:
        fuzzer.start()
        deadline = time.monotonic() + 35
        while fuzzer.running() and time.monotonic() < deadline:
            if "FBV3_CONTEXT_AFL active" in fuzzer.log.read_text(errors="replace"):
                break
            time.sleep(0.1)
        assert fuzzer.initialized(), fuzzer.log.read_text(errors="replace")[-4000:]
        assert "FBV3_CONTEXT_AFL active" in fuzzer.log.read_text(errors="replace")
        assert sha in (fuzzer.spec.crashes / CONTEXT_EVENT).read_text().splitlines()
    finally:
        fuzzer.stop()
        docker.kill_run_containers(run_id)


@pytest.mark.skipif(sys.platform != "linux", reason="independent Linux inotify read oracle")
@pytest.mark.parametrize("observation", ("file_open", "peer_cursor"))
def test_real_afl_consumes_late_inputs_and_preserves_its_discovered_corpus(tmp_path, monkeypatch, observation):
    image = os.environ.get("FBV3_TEST_IMAGE", "fbv3-test-zlib")
    if not docker.image_exists(image):
        if os.environ.get("FBV3_TEST_IMAGE"):
            pytest.fail(f"required Docker test image is unavailable: {image}")
        pytest.skip(f"{image} is not pulled")
    monkeypatch.setenv("FBV3_RESOURCE_PROFILE", "small")
    run_id = "afl-exchange-" + uuid.uuid4().hex[:12]
    selected = os.environ.get("FBV3_TEST_AFL_BUILD")
    if selected:
        build = Path(selected).resolve(strict=True)
    else:
        result = build_harness(builder_image=image, overlay="/src/compress_fuzzer.c",
            source=(Path(__file__).parents[1] / "docker/test-zlib-harness.c").read_text(),
            build_dir=tmp_path / "build", run_id=run_id, engine="afl", timeout_s=180,
            memory_mb=1024, cpus=1)
        assert result.ok, result.feedback()
        build = Path(result.out_dir)
    assert (build / "afl-fuzz").is_file() and b"__asan_init" in (build / "compress_fuzzer").read_bytes()
    corpus = tmp_path / "live corpus"
    corpus.mkdir()
    (corpus / "initial").write_bytes(b"x")
    spec = FuzzerSpec(name="zlib-exchange", image=image, build_out=build, binary="compress_fuzzer",
        corpus=corpus, crashes=tmp_path / "execution/crashes", engine="afl",
        max_total_time=45, memory_mb=768, cpus=1)
    fuzzer = Fuzzer(spec, run_id=run_id)
    descriptor = -1
    observed = False
    oracle = "inotify"
    paused = False
    try:
        fuzzer.start()
        deadline = time.monotonic() + 30
        while fuzzer.running() and not fuzzer.initialized() and time.monotonic() < deadline:
            time.sleep(0.1)
        assert fuzzer.initialized(), fuzzer.log.read_text(errors="replace")[-4000:]
        # Freeze only this test's engine while its live-corpus bridge publishes
        # the seed. Then watch the actual AFL peer input before unpausing.
        assert docker.run(["docker", "pause", fuzzer.container], timeout=30).returncode == 0
        paused = True
        pending = tmp_path / "pending input"
        payload = bytes(range(256)) * 32 + b"late directed seed" * 100
        pending.write_bytes(payload)
        # A supplied file can legitimately retain an old modification time.
        os.utime(pending, (1, 1))
        pending.rename(corpus / "late-input")
        deadline = time.monotonic() + 15
        peers = []
        while time.monotonic() < deadline and not peers:
            peers = [path for path in (spec.crashes.parent / "afl_out").glob("*/queue/id:*")
                     if path.is_file() and path.read_bytes() == payload]
            if not peers:
                time.sleep(0.1)
        assert len(peers) == 1, "the late input never reached an AFL-compatible peer queue"
        libc = ctypes.CDLL(None, use_errno=True)
        libc.inotify_init1.argtypes = [ctypes.c_int]
        libc.inotify_add_watch.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
        descriptor = libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC) if observation == "file_open" else -1
        # AFL opens inputs read-only and mmaps them. Mmap access does not
        # generate IN_ACCESS, so observe the actual open after publication.
        watched = descriptor >= 0 and libc.inotify_add_watch(descriptor, os.fsencode(peers[0]), 0x20) >= 0
        if not watched:
            if observation == "file_open":
                error = ctypes.get_errno()
                assert error in (errno.ENOSPC, errno.EMFILE, errno.ENFILE), error
            if descriptor >= 0:
                os.close(descriptor)
                descriptor = -1
            # Shared Linux machines can exhaust their per-user inotify quota.
            # AFL itself writes this 32-bit next-input cursor after its peer
            # synchronization pass. An unchanged, readable, nonempty 10 KiB
            # input below AFL's size limit must be processed before it advances.
            oracle = "afl_peer_cursor"
        peer_id = int(peers[0].name.split(":", 1)[1].split(",", 1)[0])
        cursor = spec.crashes.parent / "afl_out/default/.synced" / peers[0].parent.parent.name
        def consumed():
            try:
                value = cursor.read_bytes()
                return len(value) == 4 and int.from_bytes(value, "little") > peer_id
            except FileNotFoundError:
                return False
        assert not consumed(), "the paused engine already consumed the supposedly late input"
        assert docker.run(["docker", "unpause", fuzzer.container], timeout=30).returncode == 0
        paused = False
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            if descriptor >= 0 and select.select([descriptor], [], [], 0.1)[0]:
                observed = bool(os.read(descriptor, 4096))
                break
            # DrvFS can accept an inotify watch without forwarding opens
            # performed through a Docker bind mount. AFL's own persisted
            # cursor remains independent proof that this peer input was read.
            if consumed():
                observed = True
                if descriptor >= 0:
                    oracle = "afl_peer_cursor"
                break
            if not fuzzer.running():
                break
            if descriptor < 0:
                time.sleep(0.1)
    finally:
        if paused:
            docker.run(["docker", "unpause", fuzzer.container], timeout=30)
        if descriptor >= 0:
            os.close(descriptor)
        fuzzer.stop()
        docker.kill_run_containers(run_id)
    assert observed, "the real AFL engine never read an input published after startup"
    (tmp_path / "late-input-observation.json").write_text(json.dumps({
        "oracle": oracle, "peer_id": peer_id, "input_sha256": hashlib.sha256(payload).hexdigest(),
        "cursor_advanced": consumed()}))
    queue = list((spec.crashes.parent / "afl_out").glob("*/queue/id:*"))
    assert len(queue) > 1, "AFL did not retain any newly discovered test cases"
    saved = {hashlib.sha256(path.read_bytes()).digest() for path in corpus.iterdir() if path.is_file()}
    assert all(hashlib.sha256(path.read_bytes()).digest() in saved for path in queue if path.is_file()), \
        "AFL-discovered inputs would be lost from the saved corpus and a later continuation"
