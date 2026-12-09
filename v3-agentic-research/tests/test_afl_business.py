"""Real AFL seed exchange against unchanged pinned upstream zlib."""

import ctypes
import hashlib
import os
import select
import sys
import time
import uuid
from pathlib import Path

import pytest

from fbv3.build.builder import build_harness
from fbv3.fuzz.fuzzer import Fuzzer, FuzzerSpec
from fbv3.sandbox import docker

pytestmark = pytest.mark.docker


@pytest.mark.skipif(sys.platform != "linux", reason="independent Linux inotify read oracle")
def test_real_afl_consumes_late_inputs_and_preserves_its_discovered_corpus(tmp_path, monkeypatch):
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
        descriptor = libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
        assert descriptor >= 0, ctypes.get_errno()
        # AFL opens inputs read-only and mmaps them. Mmap access does not
        # generate IN_ACCESS, so observe the actual open after publication.
        assert libc.inotify_add_watch(descriptor, os.fsencode(peers[0]), 0x20) >= 0, ctypes.get_errno()
        assert docker.run(["docker", "unpause", fuzzer.container], timeout=30).returncode == 0
        paused = False
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            if select.select([descriptor], [], [], 0.1)[0]:
                observed = bool(os.read(descriptor, 4096))
                break
            if not fuzzer.running():
                break
    finally:
        if paused:
            docker.run(["docker", "unpause", fuzzer.container], timeout=30)
        if descriptor >= 0:
            os.close(descriptor)
        fuzzer.stop()
        docker.kill_run_containers(run_id)
    assert observed, "the real AFL engine never read an input published after startup"
    queue = list((spec.crashes.parent / "afl_out").glob("*/queue/id:*"))
    assert len(queue) > 1, "AFL did not retain any newly discovered test cases"
    saved = {hashlib.sha256(path.read_bytes()).digest() for path in corpus.iterdir() if path.is_file()}
    assert all(hashlib.sha256(path.read_bytes()).digest() in saved for path in queue if path.is_file()), \
        "AFL-discovered inputs would be lost from the saved corpus and a later continuation"
