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

import pytest

from fbv3.build.builder import build_harness
from fbv3.build.afl_context import prepare, selection_hash
from fbv3.fuzz.fuzzer import Fuzzer, FuzzerSpec
from fbv3.sandbox import docker

pytestmark = pytest.mark.docker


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
