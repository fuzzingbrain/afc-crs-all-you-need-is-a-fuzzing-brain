"""Tests that really build and really run containers.

Excluded by default (``addopts = -m 'not docker and not agent'``); run them
with ``pytest -m docker``. They need docker and one OSS-Fuzz project image:

    docker build -f docker/test-zlib.Dockerfile -t fbv3-test-zlib .
    FBV3_TEST_IMAGE=fbv3-test-zlib pytest -m docker

No agent and no network: these cover the machinery an agent drives.
"""

from __future__ import annotations

import os
import threading
import time
import uuid
from pathlib import Path

import pytest

from fbv3.build.builder import build_harness
from fbv3.sandbox import docker, image
from fbv3.sandbox.workspace import Workspace

IMAGE = os.environ.get("FBV3_TEST_IMAGE", "fbv3-test-zlib")
OVERLAY = os.environ.get("FBV3_TEST_OVERLAY", "/src/compress_fuzzer.c")
RUN_ID = "test-" + uuid.uuid4().hex[:8]

HARNESS = """
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "zlib.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 2) return 0;
  uLongf dlen = (uLongf)size * 2 + 64;
  Bytef *dest = (Bytef *)malloc(dlen);
  if (dest == NULL) return 0;
  int level = data[0] % 10;
  if (compress2(dest, &dlen, data + 1, (uLong)(size - 1), level) == Z_OK) {
    uLongf back = (uLongf)size;
    Bytef *orig = (Bytef *)malloc(back + 1);
    if (orig != NULL) {
      uncompress(orig, &back, dest, dlen);
      free(orig);
    }
  }
  free(dest);
  return 0;
}
"""

pytestmark = pytest.mark.docker


@pytest.fixture(scope="module", autouse=True)
def _requires_image():
    if not docker.image_exists(IMAGE):
        if os.environ.get("FBV3_TEST_IMAGE"):
            pytest.fail(f"required Docker test image is unavailable: {IMAGE}")
        pytest.skip(f"{IMAGE} is not pulled")
    yield
    docker.kill_run_containers(RUN_ID)


def build(tmp_path, source, overlay=OVERLAY, **kw):
    return build_harness(builder_image=IMAGE, overlay=overlay, source=source,
                         build_dir=tmp_path / "build", run_id=RUN_ID, timeout_s=1800,
                         memory_mb=6144, cpus=2.0, **kw)


def test_the_projects_own_build_compiles_a_candidate_harness(tmp_path):
    res = build(tmp_path, HARNESS)
    assert res.ok, res.feedback()
    assert res.binary and (tmp_path / "build" / "out" / res.binary).is_file()
    assert res.binary in res.binaries


def test_sanitizer_address_layout_is_allowed_without_disabling_seccomp():
    # This is the kernel operation used by current MSan runtimes on high-ASLR
    # hosts. Check the real syscall, independently of generated argv strings.
    probe = '''import ctypes, pathlib
libc = ctypes.CDLL(None, use_errno=True)
libc.personality.argtypes = [ctypes.c_ulong]
libc.personality.restype = ctypes.c_int
old = libc.personality(0xffffffff)
assert old >= 0, ctypes.get_errno()
assert libc.personality(old | 0x40000) >= 0, ctypes.get_errno()
assert libc.personality(old) >= 0, ctypes.get_errno()
status = pathlib.Path('/proc/self/status').read_text()
assert 'Seccomp:\\t2' in status, status
print('sanitizer address layout initialized; seccomp active')
'''
    result = docker.run_container(["docker", "run", "--rm", "--network", "none",
        "--entrypoint", "python3", "--user", docker.uid_gid(),
        *docker.label_args(RUN_ID, "sanitizer-oracle"), *docker.resource_args(256, 1, 128),
        *docker.sanitizer_args(), IMAGE, "-c", probe], timeout=30)
    assert result.returncode == 0, (result.stderr + result.stdout).decode(errors="replace")
    assert b"seccomp active" in result.stdout


def test_small_machine_ceilings_reach_the_real_container_cgroup(monkeypatch):
    monkeypatch.setenv("FBV3_RESOURCE_PROFILE", "small")
    monkeypatch.setenv("FBV3_DOCKER_MEMORY_MB", "768")
    monkeypatch.setenv("FBV3_DOCKER_CPUS", "0.5")
    probe = '''set -eu
if test -f /sys/fs/cgroup/memory.max; then
  cat /sys/fs/cgroup/memory.max
  cat /sys/fs/cgroup/memory.swap.max
  cat /sys/fs/cgroup/cpu.max
  cat /sys/fs/cgroup/pids.max
else
  cat /sys/fs/cgroup/memory/memory.limit_in_bytes
  total=$(cat /sys/fs/cgroup/memory/memory.memsw.limit_in_bytes)
  memory=$(cat /sys/fs/cgroup/memory/memory.limit_in_bytes)
  echo $((total - memory))
  printf '%s %s\\n' "$(cat /sys/fs/cgroup/cpu/cpu.cfs_quota_us)" "$(cat /sys/fs/cgroup/cpu/cpu.cfs_period_us)"
  cat /sys/fs/cgroup/pids/pids.max
fi'''
    result = docker.run_container(["docker", "run", "--rm", "--network", "none", "--entrypoint", "sh",
        *docker.label_args(RUN_ID, "resource-oracle"), *docker.resource_args(8192, 4, 128),
        IMAGE, "-c", probe], timeout=30)
    assert result.returncode == 0, result.stderr.decode(errors="replace")
    memory, swap, cpu, pids = result.stdout.decode().splitlines()
    quota, period = map(int, cpu.split())
    assert int(memory) == 768 * 1024 * 1024
    assert int(swap) == 0 and quota / period == 0.5 and int(pids) == 128


def test_source_integrator_build_smoke_and_single_input_tools(tmp_path, monkeypatch):
    from fbv3.tools import server
    monkeypatch.setenv("FBV3_RESOURCE_PROFILE", "small")
    ws = Workspace(root=tmp_path / "ws", run_id=RUN_ID).layout()
    source = ws.extract_source(IMAGE)
    session = ws.path("sessions/source-integrator")
    (session / "work").mkdir(parents=True)
    (session / "out").mkdir()
    (session / "work/input.bin").write_bytes(b"\x06hello from zlib")
    ws.start(IMAGE, memory_mb=768, cpus=1, pids=256)
    try:
        monkeypatch.setattr(server, "CTX", {"container": ws.container, "ws_root": str(ws.root),
            "run_id": RUN_ID, "session_id": "integrator-probe", "session_dir": str(session),
            "builds_dir": str(ws.path("builds/integrate")), "source_dir": str(source), "base_image": IMAGE,
            "build_memory_mb": 1024, "build_cpus": 1, "probe_memory_mb": 768, "smoke_rss_limit_mb": 512})
        script = (source / "build.sh").read_text().replace("make -j2", "make -j1")
        built = server.build_project(script, "compress_fuzzer.c", HARNESS, "compress_fuzzer")
        assert built["ok"], built
        smoked = server.smoke_test(seconds=5)
        assert smoked["verdict"] in ("ok", "slow") and smoked["rss_limit_mb"] == 512, smoked
        replay = server.run_harness(input_path="/ws/sessions/source-integrator/work/input.bin")
        assert replay["ok"] and replay["exit_code"] == 0 and not replay["crashed"], replay
        assert server.submit_build(entry_function="compress2")["ok"]
        assert (session / "out/build.json").is_file() and (session / "out/last_smoke.json").is_file()
        # A later harness round uses the same source recipe. Its replacement
        # source must remain restartable even if the orchestrator then exits.
        from fbv3.harness.integrate import read_initial_build
        server.CTX.update(build_sh=script, harness_path="compress_fuzzer.c",
                          expected_binary="compress_fuzzer", entry_function="compress2")
        repaired = server.build_harness(HARNESS)
        assert repaired["ok"], repaired
        saved = read_initial_build(session / "out/last_build.json")
        assert saved["build_sh"] == script and saved["harness_code"] == HARNESS
        assert saved["entry_function"] == "compress2"
        assert server.run_harness(input_path="/ws/sessions/source-integrator/work/input.bin")["exit_code"] == 0
    finally:
        ws.stop()


def test_small_profile_builds_and_runs_real_zlib(tmp_path, monkeypatch):
    from fbv3.fuzz.symbols import linked_functions
    monkeypatch.setenv("FBV3_RESOURCE_PROFILE", "small")
    monkeypatch.setenv("FBV3_DOCKER_MEMORY_MB", "1024")
    monkeypatch.setenv("FBV3_DOCKER_CPUS", "1")
    checked = docker.run_container(["docker", "run", "--rm", "--network", "none", "--entrypoint", "bash",
        *docker.label_args(RUN_ID, "build"), *docker.resource_args(1024, 1), *docker.build_environment(8192, 4),
        IMAGE, "-c", docker.BUILD_PREFIX + 'test "$(nproc)" = 1 && test "$(nproc --all)" = 1 && test "$MAKEFLAGS" = -j1'], timeout=60)
    assert checked.returncode == 0, checked.stderr.decode(errors="replace")
    res = build(tmp_path, HARNESS)
    assert res.ok, res.feedback()
    replay = docker.run_container(["docker", "run", "--rm", "--network", "none", "--entrypoint", "",
        *docker.label_args(RUN_ID, "fuzzer"), *docker.resource_args(768, 1),
        *docker.bind_mount(res.out_dir, "/out", "ro"), IMAGE, "/out/" + res.binary,
        "-runs=20", "-rss_limit_mb=384"], timeout=60)
    assert replay.returncode == 0 and b"DONE" in replay.stdout + replay.stderr
    class BinaryWorkspace:
        def exec(self, argv, *, timeout):
            return docker.run_container(["docker", "run", "--rm", "--network", "none", "--entrypoint", "",
                *docker.label_args(RUN_ID, "symbols"), *docker.resource_args(768, 1),
                *docker.bind_mount(res.out_dir, "/out", "ro"), IMAGE, *argv], timeout=timeout)

        def to_host(self, _path):
            raise ValueError("source remains in the builder image")

    rows, error = linked_functions(BinaryWorkspace(), binary="/out/" + res.binary, timeout_s=60)
    assert not error
    assert any(row.name == "compress2" and row.file.endswith("/compress.c") and row.start_line > 0 for row in rows)


def test_real_coverage_requires_the_selected_zlib_entry_to_execute(tmp_path, monkeypatch):
    from fbv3.harness.integrate import instrumented_functions
    from fbv3.harness.reachability import check_entry
    from fbv3.harness.smoke import script
    monkeypatch.setenv("FBV3_RESOURCE_PROFILE", "small")
    result = build(tmp_path, HARNESS, sanitizer="coverage")
    assert result.ok, result.feedback()
    kwargs = dict(image=IMAGE, cov_out=tmp_path / "build/out", binary=result.binary,
                  run_id=RUN_ID, timeout_s=120, memory_mb=1024, cpus=1)
    rows, error = instrumented_functions(**kwargs)
    empty = check_entry(rows, "compress2", error=error)
    assert not error and empty["located"] and not empty["passed"]
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    (corpus / "valid").write_bytes(b"\x05hello hello hello")
    work = tmp_path / "smoke-work"
    work.mkdir()
    replay = docker.run_container(["docker", "run", "--rm", "--network", "none", "--entrypoint", "bash",
        *docker.label_args(RUN_ID, "fuzzer"), *docker.resource_args(768, 1),
        "--user", docker.uid_gid(), "-e", "HOME=/tmp",
        "-e", "LLVM_PROFILE_FILE=/work/smoke-%p.profraw",
        *docker.bind_mount(result.out_dir, "/out", "ro"), *docker.bind_mount(corpus, "/seeds", "ro"),
        *docker.bind_mount(work, "/work", "rw"), IMAGE, "-c",
        script("/out/" + result.binary, "/work/corpus", 5, "/seeds")], timeout=60)
    assert replay.returncode == 0, replay.stderr.decode(errors="replace")
    assert (work / "corpus/initial-0").read_bytes() == b"\x05hello hello hello"
    rows, error = instrumented_functions(**kwargs, corpus_dir=work / "corpus")
    assert check_entry(rows, "compress2", error=error)["passed"]
    assert (corpus / "valid").read_bytes() == b"\x05hello hello hello"


def test_standalone_coverage_replays_every_input_with_bounded_profile_storage():
    """The kernel limits storage; LLVM's execution counts prove every replay."""
    import json

    from fbv3.fuzz.coverage import export_script

    # Z_SOLO is upstream's supported example configuration: it exercises the
    # actual compressor and inflater without writing gzip files over inputs.
    setup = '''set -eu
cp -a /src/zlib/. /scratch/
cd /scratch
export CC=clang CFLAGS="-O0 -g -fprofile-instr-generate -fcoverage-mapping"
./configure --static >/dev/null
make -j1 libz.a >/dev/null
clang $CFLAGS -DZ_SOLO -I. test/example.c libz.a -o /scratch/example
mkdir /scratch/corpus
for i in $(seq 1 120); do : > /scratch/corpus/$i; done
'''
    result = docker.run_container(["docker", "run", "--rm", "--network", "none",
        "--entrypoint", "bash", *docker.label_args(RUN_ID, "bounded-coverage"),
        *docker.resource_args(768, 1, 128),
        "--tmpfs", "/scratch:rw,exec,size=128m,mode=1777",
        "--tmpfs", "/profiles:rw,size=256k,mode=1777", IMAGE, "-lc",
        setup + export_script("/scratch/example", "/scratch/corpus", "/profiles/replay",
                              max_inputs=96, replay_seconds=120)], timeout=240)
    assert result.returncode == 0, result.stderr.decode(errors="replace")
    functions = [function for item in json.loads(result.stdout)["data"] for function in item["functions"]]
    main = next(function for function in functions if function["name"] == "main")
    assert main["count"] == 97, "coverage lost a replay or exceeded the requested input limit"
    assert any(function["name"] == "deflate" and function["count"] > 0 for function in functions)


def test_short_coverage_replays_advance_through_real_zlib_inputs():
    import json
    import shlex
    from fbv3.fuzz.coverage import export_script

    setup = '''set -eu
cp -a /src/zlib/. /scratch/
cd /scratch
export CC=clang CFLAGS="-O0 -g -fprofile-instr-generate -fcoverage-mapping"
./configure --static >/dev/null
make -j1 libz.a >/dev/null
clang $CFLAGS -DZ_SOLO -I. test/example.c libz.a -o /scratch/example
mkdir /scratch/corpus
python3 -c 'from pathlib import Path; [(Path("/scratch/corpus") / str(i)).touch() for i in range(4000)]'
'''
    for label in ("first", "second"):
        script = export_script("/scratch/example", "/scratch/corpus", "/profiles/replay-" + label,
                               max_inputs=4000, replay_seconds=2)
        setup += "bash -lc " + shlex.quote(script) + f" >/scratch/{label}.json 2>/scratch/{label}.log\n"
        setup += f"cp /profiles/selection-*.json /scratch/{label}-selection.json\n"
    setup += '''python3 - <<'PY'
import json
from pathlib import Path
result={}
for label in ('first','second'):
    exported=json.loads(Path('/scratch/'+label+'.json').read_text())
    functions=[f for item in exported['data'] for f in item['functions']]
    meta=next(json.loads(line.partition('=')[2]) for line in Path('/scratch/'+label+'.log').read_text().splitlines() if line.startswith('FBV3_COVERAGE_REPLAY='))
    state=json.loads(Path('/scratch/'+label+'-selection.json').read_text())
    result[label]={'replay':meta,'main':next(f['count'] for f in functions if f['name']=='main'),
        'deflate':next(f['count'] for f in functions if f['name']=='deflate'),
        'acknowledged':[name for name,record in state['files'].items() if record[4]==meta['generation']]}
print(json.dumps(result))
PY
'''
    replay = docker.run_container(["docker", "run", "--rm", "--network", "none", "--entrypoint", "bash",
        *docker.label_args(RUN_ID, "coverage-fairness"), *docker.resource_args(768, 1, 128),
        "--tmpfs", "/scratch:rw,exec,size=128m,mode=1777", "--tmpfs", "/profiles:rw,size=32m,mode=1777",
        IMAGE, "-lc", setup], timeout=180)
    assert replay.returncode == 0, replay.stderr.decode(errors="replace")
    results = json.loads(replay.stdout)
    for item in results.values():
        metadata = item["replay"]
        # Selection itself must fit the short replay window. LLVM's counts
        # and the persisted acknowledgements independently prove that every
        # reported execution happened, even when the smaller batch finishes.
        assert metadata["available"] == 4000
        assert 0 < metadata["replayed"] <= metadata["selected"] <= 32
        assert metadata["replay_complete"] == (metadata["replayed"] == metadata["selected"])
        assert metadata["batch_replay"]["status"] in ("no_driver", "budget_exhausted")
        assert metadata["individual_replay"]["attempted"] == metadata["replayed"]
        assert metadata["individual_replay"]["clean_exits"] == metadata["replayed"]
        assert item["main"] == metadata["replayed"] + 1 and item["deflate"] > 0
        assert len(item["acknowledged"]) == metadata["replayed"]
    assert not set(results["first"]["acknowledged"]) & set(results["second"]["acknowledged"])


def test_full_cache_filesystem_preserves_the_previous_real_coverage_profile(tmp_path):
    """A real ENOSPC during cross-filesystem publication cannot truncate evidence."""
    import json
    import shlex

    from fbv3.fuzz.coverage import export_script

    result = build(tmp_path, HARNESS, sanitizer="coverage")
    assert result.ok, result.feedback()
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    (corpus / "input").write_bytes(b"\x05hello hello hello")
    replay = export_script("/cov/" + result.binary, "/corpus", "/cache/replay",
                           max_inputs=1, replay_seconds=30, cumulative=True, scratch_root="/tmp")
    command = "set -eu\nbash -lc " + shlex.quote(replay) + " >/tmp/first.json 2>/tmp/first.log\n"
    command += '''python3 - <<'PY'
import hashlib, os
from pathlib import Path
cache, = Path('/cache').glob('profile-*.profdata')
assert cache.stat().st_size > 8192
Path('/tmp/expected-cache').write_text(hashlib.sha256(cache.read_bytes()).hexdigest())
info = os.statvfs('/cache')
remaining = info.f_bavail * info.f_frsize - 8192
assert remaining > 0
with open('/cache/filler', 'wb') as out:
    while remaining:
        size = min(remaining, 16384)
        out.write(b'x' * size)
        remaining -= size
    out.flush()
    os.fsync(out.fileno())
PY
'''
    command += "bash -lc " + shlex.quote(replay) + " >/tmp/second.json 2>/tmp/second.log\n"
    command += '''python3 - <<'PY'
import hashlib, json
from pathlib import Path
cache, = Path('/cache').glob('profile-*.profdata')
assert hashlib.sha256(cache.read_bytes()).hexdigest() == Path('/tmp/expected-cache').read_text()
assert not list(Path('/cache').glob('profile-*-stage.*'))
assert all('pending' not in json.loads(path.read_text()) for path in Path('/cache').glob('selection-*.json'))
exported = json.loads(Path('/tmp/second.json').read_text())
assert any(f['name'] == 'compress2' and f['count'] > 0 for unit in exported['data'] for f in unit['functions'])
log = Path('/tmp/second.log').read_text()
metadata = next(json.loads(line.partition('=')[2]) for line in log.splitlines() if line.startswith('FBV3_COVERAGE_REPLAY='))
assert metadata['cache_reused'] and not metadata['cache_saved'] and metadata['replay_complete']
assert 'No space left on device' in log
print(json.dumps(metadata))
PY
'''
    checked = docker.run_container(["docker", "run", "--rm", "--network", "none", "--entrypoint", "bash",
        *docker.label_args(RUN_ID, "coverage-cache-full"), "--user", docker.uid_gid(), "-e", "HOME=/tmp",
        *docker.resource_args(1024, 1, 128), "--tmpfs", "/cache:rw,size=256k,mode=1777",
        *docker.bind_mount(result.out_dir, "/cov", "ro"), *docker.bind_mount(corpus, "/corpus", "ro"),
        IMAGE, "-lc", command], timeout=120)
    assert checked.returncode == 0, (checked.stderr + checked.stdout).decode(errors="replace")
    assert not json.loads(checked.stdout)["cache_saved"]


def test_large_late_corpus_input_opens_a_real_zlib_coverage_path(tmp_path):
    """The level-zero compressor is reached only by the full late input."""
    import hashlib
    import json

    from fbv3.fuzz.coverage import export_script, parse_export
    from fbv3.harness.integrate import _OneOff

    harness = HARNESS.replace("if (size < 2)", "if (size < 8193)").replace("data[0] % 10", "data[size - 1] % 10")
    result = build(tmp_path, harness, sanitizer="coverage")
    assert result.ok, result.feedback()
    corpus = tmp_path / "customer corpus"
    corpus.mkdir()
    for number in range(6):
        (corpus / f"seed-{number}").write_bytes(bytes([65 + number]) * 8192 + b"\x06")
    probe = _OneOff(IMAGE, result.out_dir, RUN_ID, corpus, 1024, 1)
    def measure(name):
        replay = probe.exec(["bash", "-lc", export_script("/cov/" + result.binary, "/corpus",
            "/ws/coverage/" + name, max_inputs=2, replay_seconds=60, cumulative=True,
            scratch_root="/tmp")], timeout=120)
        assert replay.returncode == 0, replay.stderr.decode(errors="replace")
        metadata = next(json.loads(line.partition("=")[2]) for line in replay.stderr.decode().splitlines()
                        if line.startswith("FBV3_COVERAGE_REPLAY="))
        return {row.name: row.execution_count for row in parse_export(json.loads(replay.stdout))}, metadata
    try:
        before, first = measure("first")
        assert before["deflate_slow"] > 0 and before["deflate_stored"] == 0
        assert first["selected"] == 2 and first["available"] == 6 and first["replay_complete"]
        original_sha = hashlib.sha256((Path(result.out_dir) / result.binary).read_bytes()).hexdigest()
        assert first["binary_sha256"] == original_sha and first["cache_saved"] and not first["cache_reused"]
        late = corpus / "late-input"
        original = b"A" * 12000 + b"\x00"
        late.write_bytes(original)
        os.utime(late, (1, 1))
        after, second = measure("second")
        assert after["deflate_stored"] > 0, "coverage omitted or truncated the full late input"
        assert second["selected"] == 2 and second["available"] == 7 and second["max_size"] == len(original)
        assert second["replay_complete"] and late.read_bytes() == original
        assert second["cache_reused"] and second["binary_sha256"] == original_sha
        for path in corpus.glob("seed-*"):
            path.unlink()
        reduced, third = measure("reduced")
        assert third["selected"] == 1 and third["cache_reused"]
        assert reduced["deflate_slow"] > 0 and reduced["deflate_stored"] > 0, "corpus rotation lost previous execution evidence"
        caches = list(probe.prof.glob("profile-*.profdata"))
        assert len(caches) == 1
        caches[0].write_bytes(b"interrupted or incompatible saved profile")
        repaired, fourth = measure("repair")
        assert not fourth["cache_reused"] and fourth["cache_saved"]
        assert repaired["deflate_slow"] == 0 and repaired["deflate_stored"] > 0
        # A rebuilt harness remains a valid caller of unchanged upstream zlib.
        # Its old profile must not be reused, even at the same container path.
        rebuilt = build(tmp_path / "rebuilt", harness.replace("data[size - 1] % 10", "0"), sanitizer="coverage")
        assert rebuilt.ok and rebuilt.binary == result.binary, rebuilt.feedback()
        probe.cov_out = Path(rebuilt.out_dir).resolve()
        rebuilt_sha = hashlib.sha256((probe.cov_out / rebuilt.binary).read_bytes()).hexdigest()
        assert rebuilt_sha != original_sha
        fresh, fifth = measure("rebuilt")
        assert fifth["binary_sha256"] == rebuilt_sha and not fifth["cache_reused"] and fifth["generation"] == 1
        assert fresh["deflate_slow"] == 0 and fresh["deflate_stored"] > 0
        assert len(list(probe.prof.glob("profile-*.profdata"))) == 1
        blocked_cache, = probe.prof.glob("profile-*.profdata")
        blocked_cache.unlink()
        blocked_cache.mkdir()
        uncached, sixth = measure("cache-unavailable")
        assert not sixth["cache_saved"] and not sixth["cache_reused"]
        assert uncached["deflate_stored"] > 0, "an unavailable optional cache discarded valid measured coverage"
    finally:
        probe.cleanup()


def test_continuation_retains_real_zlib_execution_without_old_corpus(tmp_path):
    import json
    from types import SimpleNamespace
    from fbv3.continuation import _preserve_coverage
    from fbv3.fuzz.coverage import export_script, parse_export
    from fbv3.sandbox.workspace import copy_runtime_bundle

    result = build(tmp_path, HARNESS, sanitizer="coverage")
    assert result.ok, result.feedback()
    old, new = tmp_path / "finished", tmp_path / "continued"
    prior = old / "lg/compress"
    current = new / "lg/compress"
    for workspace in (prior, current):
        copy_runtime_bundle(Path(result.out_dir), workspace / "out/coverage", result.binary)
        (workspace / "fuzz/global/corpus").mkdir(parents=True)
        (workspace / "coverage").mkdir()
    (prior / "fuzz/global/corpus/old").write_bytes(b"\x06" + b"customer input " * 100)
    (current / "fuzz/global/corpus/new").write_bytes(b"\x00" + b"different input " * 100)

    def measure(workspace):
        replay = docker.run_container(["docker", "run", "--rm", "--network", "none", "--entrypoint", "bash",
            "--user", docker.uid_gid(), "-e", "HOME=/tmp", *docker.label_args(RUN_ID, "coverage-continuation"),
            *docker.resource_args(768, 1), *docker.bind_mount(workspace, "/ws"), IMAGE, "-lc",
            export_script("/ws/out/coverage/" + result.binary, "/ws/fuzz/global/corpus",
                          "/ws/coverage/replay", replay_seconds=60, cumulative=True)], timeout=120)
        assert replay.returncode == 0, replay.stderr.decode(errors="replace")
        metadata = next(json.loads(line.partition("=")[2]) for line in replay.stderr.decode().splitlines()
                        if line.startswith("FBV3_COVERAGE_REPLAY="))
        return {row.name: row.execution_count for row in parse_export(json.loads(replay.stdout))}, metadata

    before, first = measure(prior)
    assert before["deflate_slow"] > 0 and before["deflate_stored"] == 0 and first["cache_saved"]
    groups = [SimpleNamespace(name="compress", binary=result.binary, coverage_out=current / "out/coverage")]
    retained = _preserve_coverage(old, new, groups)
    assert retained["compress"]["binary_sha256"] == first["binary_sha256"]
    after, second = measure(current)
    assert second["cache_reused"] and second["available"] == 1
    assert after["deflate_slow"] > 0 and after["deflate_stored"] > 0
    assert not (current / "fuzz/global/corpus/old").exists()


def test_continued_zlib_replay_prioritizes_the_unfinished_input(tmp_path):
    import json
    from types import SimpleNamespace
    from fbv3.continuation import _preserve_coverage
    from fbv3.fuzz.corpus import import_directories
    from fbv3.fuzz.corpus_history import ImportHistory
    from fbv3.fuzz.coverage import export_script, parse_export
    from fbv3.sandbox.workspace import copy_runtime_bundle

    result = build(tmp_path, HARNESS, sanitizer="coverage")
    assert result.ok, result.feedback()
    old, new = tmp_path / "finished", tmp_path / "continued"
    prior, current = old / "lg/compress", new / "lg/compress"
    for workspace in (prior, current):
        copy_runtime_bundle(Path(result.out_dir), workspace / "out/coverage", result.binary)
        (workspace / "fuzz/global/corpus").mkdir(parents=True)
        (workspace / "coverage").mkdir()
    corpus = prior / "fuzz/global/corpus"
    (corpus / "older").write_bytes(b"\x06" + b"customer input " * 100)
    (corpus / "newer").write_bytes(b"\x00" + b"customer input " * 100)

    def measure(workspace):
        replay = docker.run_container(["docker", "run", "--rm", "--network", "none", "--entrypoint", "bash",
            "--user", docker.uid_gid(), "-e", "HOME=/tmp", *docker.label_args(RUN_ID, "coverage-history"),
            *docker.resource_args(768, 1), *docker.bind_mount(workspace, "/ws"), IMAGE, "-lc",
            export_script("/ws/out/coverage/" + result.binary, "/ws/fuzz/global/corpus",
                          "/ws/coverage/replay", max_inputs=1, replay_seconds=30, cumulative=True)], timeout=90)
        assert replay.returncode == 0, replay.stderr.decode(errors="replace")
        metadata = next(json.loads(line.partition("=")[2]) for line in replay.stderr.decode().splitlines()
                        if line.startswith("FBV3_COVERAGE_REPLAY="))
        return {row.name: row.execution_count for row in parse_export(json.loads(replay.stdout))}, metadata

    before, first = measure(prior)
    assert before["deflate_stored"] > 0 and before["deflate_slow"] == 0
    groups = [SimpleNamespace(name="compress", binary=result.binary, coverage_out=current / "out/coverage")]
    retained = _preserve_coverage(old, new, groups)
    assert retained["compress"]["schedule_generation"] == first["generation"]
    history = ImportHistory(current, result.binary)
    assert import_directories([corpus], current / "fuzz/global/corpus", observed=history.observe) == 2
    assert history.publish() == 1
    after, second = measure(current)
    assert second["cache_reused"] and second["generation"] == first["generation"] + 1 and second["replayed"] == 1
    assert after["deflate_stored"] > 0 and after["deflate_slow"] > 0


def test_real_standalone_build_distinguishes_failure_from_clean_execution(tmp_path):
    from fbv3.triage import prepare_reproducer_bundle, run_reproducer
    bundle, source = tmp_path / "bundle", tmp_path / "source"
    bundle.mkdir()
    source.mkdir()
    artifact = tmp_path / "input.bin"
    artifact.write_bytes(b"valid input")
    (bundle / "app.c").write_text('#include "zlib.h"\nint main(void) { return zlibVersion()[0] != \'1\'; }\n')
    (bundle / "build.sh").write_text('set -eu\ncp -R /src/zlib "$FBV3_OUTPUT/zlib"\n'
        'cd "$FBV3_OUTPUT/zlib"\n./configure --static\nmake -j1 libz.a\n'
        'cc -I. "$FBV3_BUNDLE/app.c" libz.a -o "$FBV3_OUTPUT/app"\n')
    (bundle / "run.sh").write_text('exec "$FBV3_OUTPUT/app"\n')
    assert prepare_reproducer_bundle(bundle, artifact)
    kwargs = dict(image=IMAGE, source=source, artifact=artifact, bundle=bundle,
                  expected={"crash_class": "heap-buffer-overflow", "top_frames": []},
                  run_id=RUN_ID, timeout_s=120, memory_mb=1024, cpus=1)
    complete = run_reproducer(**kwargs, out=tmp_path / "complete")
    assert complete["exit_code"] == 0 and complete["phase"] == "run"
    assert not complete["matched"] and not complete["incomplete_reason"]
    (bundle / "build.sh").write_text('exit 2\n')
    failed = run_reproducer(**kwargs, out=tmp_path / "failed")
    assert failed["exit_code"] == 2 and failed["phase"] == "build"
    assert not failed["matched"] and "build phase" in failed["incomplete_reason"]


def test_a_compile_error_keeps_the_line_numbers_the_agent_wrote(tmp_path):
    broken = HARNESS.replace("free(dest);\n  return 0;", "no_such_function(dest);\n  return 0;")
    res = build(tmp_path, broken)
    assert not res.ok and not res.infra
    assert "no_such_function" in res.log_excerpt
    # The marker injection must not shift the reported line.
    wanted = broken.splitlines().index("  no_such_function(dest);") + 1
    assert f":{wanted}:" in res.log_excerpt


def test_an_overlay_the_build_ignores_is_not_a_success(tmp_path):
    """A build.sh that never compiles the overlay must not pass as a build."""
    res = build(tmp_path, HARNESS, overlay="/src/not_a_build_target.c")
    assert not res.ok
    assert "not compiled by build.sh" in res.error or res.infra


def test_the_workspace_container_runs_commands_and_stays_inside_the_workspace(tmp_path):
    tag = image.ensure_image()
    ws = Workspace(root=tmp_path / "ws", run_id=RUN_ID).layout()
    (ws.path("src") / "hello.c").write_text("int main(void) { return 0; }\n")
    ws.start(tag, memory_mb=2048, cpus=1.0, pids=512)
    try:
        assert ws.exec(["bash", "-lc", "cat /src/hello.c"], timeout=60).stdout.decode().startswith("int main")
        # /ws is writable, the source is not, and there is no network.
        assert ws.exec(["bash", "-lc", "echo x > /ws/logs/x && cat /ws/logs/x"],
                       timeout=60).returncode == 0
        assert ws.exec(["bash", "-lc", "echo x > /src/hello.c"], timeout=60).returncode != 0
        assert ws.exec(["bash", "-lc", "echo x > /ws/crashes/rewrite.bin"], timeout=60).returncode != 0
        assert ws.exec(["bash", "-lc", "getent hosts github.com"], timeout=60).returncode != 0
        for tool in ("gdb", "rg", "python3", "nm"):
            assert ws.exec(["bash", "-lc", f"command -v {tool}"], timeout=60).returncode == 0, tool
    finally:
        ws.stop()
    assert "fbv3-ws" in (tmp_path / "ws" / "logs" / "container.json").read_text()


@pytest.mark.parametrize("engine", ("libfuzzer", "afl"))
def test_reach_probe_uses_real_debugger_fallback_for_the_zlib_builder(tmp_path, monkeypatch, engine):
    from fbv3.sandbox.workspace import copy_runtime_bundle
    from fbv3.tools import server
    image.ensure_image()
    result = build(tmp_path, HARNESS, engine=engine)
    assert result.ok, result.feedback()
    ws = Workspace(root=tmp_path / "ws", run_id=RUN_ID).layout()
    copy_runtime_bundle(Path(result.out_dir), ws.path("out/address"), result.binary)
    session = ws.path("sessions/reviewer-debugger")
    (session / "work").mkdir(parents=True)
    (session / "out").mkdir()
    (session / "work/input.bin").write_bytes(b"\x06hello from zlib")
    ws.start(IMAGE, memory_mb=1024, cpus=1, pids=512)
    try:
        if ws.exec(["sh", "-c", "command -v gdb"], timeout=30).returncode == 0:
            pytest.skip("the selected builder already supplies gdb")
        monkeypatch.setattr(server, "CTX", {"container": ws.container, "ws_root": str(ws.root),
            "run_id": RUN_ID, "session_id": "debug-probe", "session_dir": str(session),
            "target_bin": "/ws/out/address/" + result.binary, "harness_names": [result.binary],
            "probe_memory_mb": 1024, "probe_cpus": 1, "probe_pids": 512})
        probe = server.reach_probe("compress2", input_path="/ws/sessions/reviewer-debugger/work/input.bin")
        assert probe["ok"] and probe["debugger"] == "fallback", probe
        assert probe["reachability"] == "reached" and "compress2" in probe["hit"], probe
        assert not probe["run_crashed"] and server._to_host(probe["gdb_log"]).is_file()
        import hashlib, json
        witness = json.loads(server._to_host(probe["witness"]).read_text())
        assert witness["identity_unchanged"] and witness["input_sha256"] == hashlib.sha256(b"\x06hello from zlib").hexdigest()
        from fbv3.triage import bundle_fingerprint
        assert witness["runtime_sha256"] == bundle_fingerprint(ws.path("out/address"))
        assert probe["input"].startswith("/ws/state/reach-probes/inputs/")
        assert ws.exec(["sh", "-c", "test ! -w \"$1\"", "probe", probe["input"]], timeout=10).returncode == 0
        for retained in (probe["witness"], probe["gdb_log"]):
            assert ws.exec(["sh", "-c", "test ! -w \"$1\"", "probe", retained], timeout=10).returncode == 0
        execution = server.run_target(input_path="/ws/sessions/reviewer-debugger/work/input.bin")
        assert execution["ok"] and execution["execution_complete"] and not execution["crashed"], execution
        assert execution["input_sha256"] == probe["input_sha256"]
        assert execution["runtime_sha256"] == witness["runtime_sha256"]
        for key in ("input", "witness", "output_log"):
            path = server._to_host(execution[key])
            digest_key = "input_sha256" if key == "input" else key + "_sha256"
            assert hashlib.sha256(path.read_bytes()).hexdigest() == execution[digest_key]
            assert ws.exec(["sh", "-c", "test ! -w \"$1\"", "execution", execution[key]], timeout=10).returncode == 0
        (session / "work/short.bin").write_bytes(b"x")
        missed = server.reach_probe("compress2", input_path="/ws/sessions/reviewer-debugger/work/short.bin")
        assert missed["reachability"] == "not_reached" and not missed["inconclusive"], missed
        unknown = server.reach_probe("fbv3_no_such_zlib_function", input_path="/ws/sessions/reviewer-debugger/work/input.bin")
        assert unknown["reachability"] == "inconclusive" and not unknown["breakpoint_set"], unknown
        left = docker.run(["docker", "ps", "-aq", "--filter", f"label=fbv3.run={RUN_ID}",
                           "--filter", "label=fbv3.session=debug-probe"], timeout=30)
        assert not left.stdout.strip()
    finally:
        ws.stop()


def test_session_cleanup_leaves_other_work_in_the_same_run_running():
    tag = image.ensure_image()
    containers = []
    try:
        for session in ("one", "two"):
            created = docker.run(["docker", "run", "-d", "--network", "none",
                *docker.resource_args(128, 1, 64), *docker.label_args(RUN_ID, "build", session),
                tag, "sleep", "120"], timeout=30)
            assert created.returncode == 0, created.stderr.decode()
            containers.append(created.stdout.decode().strip())
        assert docker.kill_session_containers(RUN_ID, "one") == 1
        assert docker.run(["docker", "inspect", containers[0]], timeout=30).returncode != 0
        alive = docker.run(["docker", "inspect", "--format", "{{.State.Running}}", containers[1]], timeout=30)
        assert alive.returncode == 0 and alive.stdout.strip() == b"true"
    finally:
        if containers:
            docker.run(["docker", "rm", "-f", "-v", *containers], timeout=60)


def test_cancelling_a_foreground_replay_removes_its_real_container():
    tag = image.ensure_image()
    stopped = threading.Event()
    observed = []
    def cancel_when_started():
        until = time.monotonic() + 15
        while time.monotonic() < until:
            found = docker.run(["docker", "ps", "-q", "--filter", f"label=fbv3.run={RUN_ID}",
                                "--filter", "label=fbv3.session=cancel-probe"], timeout=5)
            if found.stdout.strip():
                observed.append(found.stdout.decode().strip())
                break
            time.sleep(0.1)
        stopped.set()
    watcher = threading.Thread(target=cancel_when_started, daemon=True)
    watcher.start()
    try:
        result = docker.run_container(["docker", "run", "--rm", "--network", "none",
            *docker.resource_args(128, 1, 64), *docker.label_args(RUN_ID, "repro", "cancel-probe"),
            tag, "sleep", "120"], timeout=30, stopped=stopped)
        assert observed and result.returncode == 124
        assert docker.run(["docker", "inspect", observed[0]], timeout=10).returncode != 0
    finally:
        stopped.set()
        watcher.join(timeout=20)
        docker.kill_session_containers(RUN_ID, "cancel-probe")


def test_cancelling_a_source_build_preserves_its_log_and_removes_container(tmp_path):
    from fbv3.build.workspace_build import build_workspace
    stopped = threading.Event()
    observed = []
    build_dir = tmp_path / "build"
    def cancel_when_started():
        until = time.monotonic() + 15
        while time.monotonic() < until:
            found = docker.run(["docker", "ps", "-q", "--filter", f"label=fbv3.run={RUN_ID}",
                                "--filter", "label=fbv3.session=cancel-build"], timeout=5)
            log = build_dir / "out/.fbv3_build.log"
            if found.stdout.strip() and log.is_file() and b"build started" in log.read_bytes():
                observed.append(found.stdout.decode().strip())
                break
            time.sleep(0.1)
        stopped.set()
    source = tmp_path / "source"
    source.mkdir()
    watcher = threading.Thread(target=cancel_when_started, daemon=True)
    watcher.start()
    try:
        result = build_workspace(base_image=IMAGE, source_dir=source,
            build_sh="#!/bin/bash\necho 'build started'\nsleep 120\n",
            harness_files={"fuzz.c": HARNESS}, build_dir=build_dir,
            run_id=RUN_ID, session_id="cancel-build", timeout_s=30,
            memory_mb=256, cpus=1, stopped=stopped)
        assert observed and not result.ok and result.infra == "timeout"
        assert "build started" in Path(result.log_path).read_text()
        assert docker.run(["docker", "inspect", observed[0]], timeout=10).returncode != 0
    finally:
        stopped.set()
        watcher.join(timeout=20)
        docker.kill_session_containers(RUN_ID, "cancel-build")


def test_real_bind_mount_accepts_colons_commas_quotes_and_unicode(tmp_path):
    tag = image.ensure_image()
    root = tmp_path / 'workspace:comma," 中文'
    ws = Workspace(root=root, run_id=RUN_ID).layout()
    ws.path("src/input.txt").write_text("exact input\n")
    ws.start(tag, memory_mb=256, cpus=1, pids=64)
    try:
        result = ws.exec(["cat", "/src/input.txt"], timeout=10)
        assert result.returncode == 0 and result.stdout == b"exact input\n"
        assert ws.exec(["bash", "-c", "echo bad > /src/input.txt"], timeout=10).returncode != 0
    finally:
        ws.stop()


def test_a_generated_input_is_produced_inside_the_container(tmp_path):
    """The path create_seed / create_poc take: generator code -> bytes on disk."""
    tag = image.ensure_image()
    ws = Workspace(root=tmp_path / "ws", run_id=RUN_ID).layout()
    ws.start(tag, memory_mb=2048, cpus=1.0, pids=512)
    try:
        work = ws.path("logs")
        (work / "gen.py").write_text("def generate(n):\n    return bytes([n]) * (n * 4)\n")
        res = ws.exec(["python3", "/opt/fbv3/gen_runner.py", "/ws/logs/gen.py", "3", "/ws/logs/out"],
                      timeout=120)
        import json

        report = json.loads(res.stdout.decode().strip().splitlines()[-1])
        assert report["ok"] and [i["size"] for i in report["inputs"]] == [4, 8, 12]
        assert (ws.path("logs/out") / "2.bin").read_bytes() == b"\x02" * 8
    finally:
        ws.stop()


def test_the_runtime_bundle_runs_the_built_target(tmp_path):
    """A real zlib target still runs after its required data asset is bundled."""
    import json
    from fbv3.fuzz.fuzzer import reproduce
    from fbv3.sandbox.workspace import copy_runtime_bundle

    res = build(tmp_path, HARNESS + '''
#include <stdio.h>
int LLVMFuzzerInitialize(int *argc, char ***argv) {
  (void)argc; (void)argv;
  char magic[4];
  FILE *fp = fopen("/out/share/fbv3-runtime.dat", "rb");
  if (!fp) abort();
  size_t got = fread(magic, 1, sizeof(magic), fp);
  fclose(fp);
  if (got != sizeof(magic) || memcmp(magic, "FBv3", 4)) abort();
  return 0;
}
''')
    assert res.ok, res.feedback()
    source_out = tmp_path / "build/out"
    (source_out / "share").mkdir()
    (source_out / "share/fbv3-runtime.dat").write_bytes(b"FBv3")
    (source_out / f"{res.binary}.runtime.json").write_text(json.dumps({
        "format": "fbv3-runtime-v1", "files": ["share/fbv3-runtime.dat"]}))
    out = copy_runtime_bundle(tmp_path / "build" / "out", tmp_path / "bundle", res.binary)
    assert out.is_file() and out.stat().st_mode & 0o111
    (tmp_path / "input.bin").write_bytes(b"\x05hello hello hello")
    report, exit_code = reproduce(image=IMAGE, build_out=tmp_path / "bundle", binary=res.binary,
                                  artifact=tmp_path / "input.bin", run_id=RUN_ID, timeout_s=300)
    assert "Running 1 inputs" in report or "Executed" in report
    assert "AddressSanitizer" not in report  # a correct harness on a valid input
    assert exit_code == 0


def test_installation_smoke_checks_the_real_compiler_and_fuzzer(tmp_path):
    from fbv3.installation import smoke_toolchain
    assert "AddressSanitizer/libFuzzer" in smoke_toolchain(IMAGE, directory=tmp_path)
    assert not list(tmp_path.glob(".fbv3-doctor-*"))


def test_owned_container_cleanup_removes_only_its_anonymous_volumes(tmp_path):
    import json

    run_id = RUN_ID + "-volume-" + uuid.uuid4().hex[:8]
    named = "fbv3-test-" + uuid.uuid4().hex
    containers, anonymous = [], []
    created = docker.run(["docker", "volume", "create", "--label", "fbv3.run=" + run_id, named], timeout=30)
    assert created.returncode == 0, created.stderr.decode(errors="replace")
    try:
        for session in ("first", "second"):
            result = docker.run(["docker", "create", "--pull=never", "--network", "none",
                *docker.label_args(run_id, "volume-cleanup", session_id=session),
                *docker.resource_args(256, 0.5, 64), "-v", "/probe-anonymous",
                "-v", named + ":/probe-named", IMAGE, "true"], timeout=60)
            assert result.returncode == 0, result.stderr.decode(errors="replace")
            cid = result.stdout.decode().strip()
            containers.append(cid)
            inspected = docker.run(["docker", "inspect", "--format", "{{json .Mounts}}", cid], timeout=30)
            mounts = json.loads(inspected.stdout)
            anonymous.append(next(row["Name"] for row in mounts if row["Destination"] == "/probe-anonymous"))
        assert len(set(anonymous)) == 2
        assert docker.kill_session_containers(run_id, "first") == 1
        assert docker.run(["docker", "volume", "inspect", anonymous[0]], timeout=30).returncode != 0
        assert docker.run(["docker", "inspect", containers[1]], timeout=30).returncode == 0
        assert docker.run(["docker", "volume", "inspect", anonymous[1]], timeout=30).returncode == 0
        assert docker.kill_run_containers(run_id) == 1
        assert docker.run(["docker", "volume", "inspect", anonymous[1]], timeout=30).returncode != 0
        assert docker.run(["docker", "volume", "inspect", named], timeout=30).returncode == 0
        (tmp_path / "acceptance.json").write_text(json.dumps({"image": IMAGE,
            "run_id": run_id, "anonymous_volumes_removed": anonymous,
            "named_volume_preserved": named, "unrelated_session_preserved": True}, indent=2) + "\n")
    finally:
        if containers:
            docker.run(["docker", "rm", "-f", "-v", *containers], timeout=60)
        docker.run(["docker", "volume", "rm", *anonymous, named], timeout=60)
