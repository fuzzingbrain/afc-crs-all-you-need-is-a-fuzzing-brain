import json
import time

import pytest

from fbv3 import cli, collect_crashes, crash_inputs, report, triage
from fbv3.config import ConfigError, Task
from fbv3.fuzz import fuzzer
from fbv3.store import Store
from harness_helpers import finished

ASAN = """==7==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1234
    #0 0x4f1a2b in parse /src/parse.c:42:9
SUMMARY: AddressSanitizer: heap-buffer-overflow /src/parse.c:42:9
"""


def previous(root, monkeypatch, profile="standard"):
    task = Task.from_dict({"name": "parse", "project": "p", "source_dir": str(root / "shared/src"),
        "stages": ["harness", "directed"], "lgs": [{"entry_functions": ["parse"]}], "resource_profile": profile})
    store = Store(root)
    store.start_run(task.name, task.to_dict())
    source = root / "shared/src"
    source.mkdir(parents=True)
    (source / "parse.c").write_text("/* source */\n")
    group = root / "harnesses/parser"
    runtime = group / "out/address"
    runtime.mkdir(parents=True)
    (runtime / "fuzz").write_bytes(b"runtime")
    (group / "harness").mkdir()
    (group / "harness/fuzz.c").write_text("/* harness */\n")
    crashes = group / "fuzz/global/crashes"
    crashes.mkdir(parents=True)
    (crashes / "crash-first").write_bytes(b"trigger")
    store.save_harness(finished("parser", "fuzz", runtime, sources=[group / "harness/fuzz.c"], root=group / "harness"))
    store.end_run("incomplete", "budget exhausted")
    store.close()
    monkeypatch.setattr(triage, "_image_ref", lambda image, **kw: {"id": "image-id", "reference": "image-id", "requested": image})
    monkeypatch.setattr(fuzzer, "reproduce", lambda **kw: (ASAN, 1))
    return group, runtime


def test_saved_small_profile_applies_during_raw_crash_collection(tmp_path, monkeypatch):
    from fbv3.sandbox import docker
    monkeypatch.delenv("FBV3_RESOURCE_PROFILE", raising=False)
    root = tmp_path / "run"
    previous(root, monkeypatch, profile="small")
    def replay(**kw):
        assert docker.effective_limits(4096, 2) == (1024, 1)
        return ASAN, 1
    monkeypatch.setattr(fuzzer, "reproduce", replay)
    assert collect_crashes.collect(root, budget=1)["replayed"] == 1
    assert docker.effective_limits(4096, 2)[0] == 4096


def test_collects_late_inputs_and_preserves_a_complete_report_bundle(tmp_path, monkeypatch):
    root = tmp_path / "run"
    group, _ = previous(root, monkeypatch)
    result = collect_crashes.collect(root, budget=1)
    assert result["replayed"] == result["new_findings"] == 1
    assert result["pending"] == 0
    assert report.load(root)["reportable_bugs"] == 0
    assert report.load(root)["raw_crashes"] == {"total": 1, "pending": 0}
    finding = next((root / "results/findings").iterdir())
    assert (finding / "crash_input.bin").read_bytes() == b"trigger"
    assert (finding / "runtime/fuzz").read_bytes() == b"runtime"
    assert json.loads((finding / "triage.json").read_text())["status"] == "needs_review"
    assert collect_crashes.collect(root, budget=1)["replayed"] == 0
    assert collect_crashes.collect(root, budget=1, retry_all=True)["replayed"] == 1
    assert (group / "fuzz/global/crashes/crash-first").is_file()


def test_expired_monitor_archives_without_starting_replay(tmp_path, monkeypatch):
    root = tmp_path / "run"
    group, runtime = previous(root, monkeypatch)
    monkeypatch.setattr(fuzzer, "reproduce", lambda **kw: pytest.fail("replay started after deadline"))
    store = Store(root)
    raw = root / "results/raw-crashes/parser-v1"
    monitor = fuzzer.CrashMonitor(harness="parser", version=1, store=store, image="builder", build_out=runtime,
        binary="fuzz", harness_names=["fuzz"], save_dir=group / "crashes", raw_dir=raw,
        deadline=time.monotonic() - 1)
    monitor.watch("global", group / "fuzz/global/crashes")
    monitor.scan()
    monitor.stop(drain=False)
    assert store.crashes() == []
    assert not list(raw.glob("*.bin"))
    assert crash_inputs.deferred_count(raw) == 1
    assert report.load(root)["raw_crashes"] == {"total": 1, "pending": 1, "unimported": 1}
    assert (group / "fuzz/global/crashes/crash-first").read_bytes() == b"trigger"
    assert (raw / "runtime/fuzz").is_file()
    store.close()


def test_crash_burst_is_retained_without_copying_each_input_at_shutdown(tmp_path, monkeypatch):
    root = tmp_path / "run"
    group, runtime = previous(root, monkeypatch)
    watched = group / "fuzz/global/crashes"
    expected = {"crash-first": b"trigger"}
    for number in range(300):
        name, data = f"crash-{number:04d}", number.to_bytes(4, "big")
        (watched / name).write_bytes(data)
        expected[name] = data
    store = Store(root)
    raw = root / "results/raw-crashes/parser-v1"
    monitor = fuzzer.CrashMonitor(harness="parser", version=1, store=store, image="builder", build_out=runtime,
        binary="fuzz", harness_names=["fuzz"], save_dir=group / "crashes", raw_dir=raw,
        deadline=time.monotonic() - 1)
    monitor.watch("global", watched)
    with monkeypatch.context() as scoped:
        scoped.setattr(crash_inputs, "preserve", lambda *a, **kw: pytest.fail("per-input copy at shutdown"))
        scoped.setattr(fuzzer, "reproduce", lambda **kw: pytest.fail("replay after deadline"))
        monitor.scan()
        monitor.stop(drain=False)
    assert watched.is_symlink()
    assert crash_inputs.deferred_count(raw) == len(expected)
    index, batch = next(crash_inputs.deferred_batches(raw))
    assert {item["name"] for item in batch["entries"]} == expected.keys()
    assert {p.name: p.read_bytes() for p in (index.parent / "inputs").iterdir()} == expected
    store.close()

    result = collect_crashes.collect(root, budget=1)
    assert result["replayed"] == len(expected) and result["new_findings"] == 1
    assert result["pending"] == 0 and crash_inputs.deferred_count(raw) == 0
    assert len(list(raw.glob("*.bin"))) == len(expected)
    assert collect_crashes.collect(root, budget=1)["replayed"] == 0


def test_deferred_import_is_resumable_and_rejects_changed_paths(tmp_path, monkeypatch):
    import threading
    from fbv3.budget import BudgetExpired
    raw, watched = tmp_path / "raw", tmp_path / "crashes"
    watched.mkdir()
    for name in ("crash-a", "crash-b"):
        (watched / name).write_bytes(name.encode())
    crash_inputs.defer_directory(raw, watched, source="global", harness="p", binary="fuzz",
                                 excluded=set(), prefixes=("crash-",))
    stopped = threading.Event()
    original = crash_inputs.preserve
    progress = []
    def first(*args, **kwargs):
        value = original(*args, **kwargs)
        stopped.set()
        return value
    with monkeypatch.context() as scoped:
        scoped.setattr(crash_inputs, "preserve", first)
        with pytest.raises(BudgetExpired):
            crash_inputs.import_deferred(raw, harness="p", binary="fuzz", stopped=stopped, on_progress=progress.append)
    assert progress == [{'phase':'import','imported':0,'total':2,'remaining':2},
                        {'phase':'import','imported':1,'total':2,'remaining':1}]
    assert crash_inputs.deferred_count(raw) == 1
    index, value = next(crash_inputs.deferred_batches(raw))
    path = index.parent / "inputs" / value["entries"][value["imported"]]["name"]
    data = path.read_bytes()
    path.unlink()
    path.symlink_to(tmp_path / "outside")
    with pytest.raises(ValueError, match="input changed"):
        crash_inputs.import_deferred(raw, harness="p", binary="fuzz")
    path.unlink()
    path.write_bytes(data)
    progress.clear()
    assert crash_inputs.import_deferred(raw, harness="p", binary="fuzz", on_progress=progress.append) == 1
    assert progress == [{'phase':'import','imported':0,'total':1,'remaining':1},
                        {'phase':'import','imported':1,'total':1,'remaining':0}]
    assert crash_inputs.deferred_count(raw) == 0


def test_deferred_originals_survive_verified_export_and_unpack(tmp_path, monkeypatch):
    from fbv3.bundles import export_bundle, verify_bundle
    from fbv3.policy_cli import refresh_report
    from fbv3.unpack import unpack
    root = tmp_path / "run"
    group, runtime = previous(root, monkeypatch)
    raw = root / "results/raw-crashes/parser-v1"
    crash_inputs.preserve_runtime(raw, build_out=runtime, binary="fuzz", image="builder")
    crash_inputs.defer_directory(raw, group / "fuzz/global/crashes", source="global", harness="parser",
                                 binary="fuzz", excluded=set(), prefixes=fuzzer.CRASH_PREFIXES)
    store = Store(root)
    store.run_id = store._rows("SELECT id FROM runs ORDER BY started_at DESC LIMIT 1")[0]["id"]
    refresh_report(store, root)
    store.close()
    archive = export_bundle(root, tmp_path / "reports.tar.gz")
    assert verify_bundle(archive)["files"] > 0
    restored = tmp_path / "restored"
    unpack(archive, restored)
    saved = restored / "results/raw-crashes/parser-v1"
    assert crash_inputs.deferred_count(saved) == 1
    assert crash_inputs.import_deferred(saved, harness="parser", binary="fuzz") == 1
    assert next(saved.glob("*.bin")).read_bytes() == b"trigger"


@pytest.mark.parametrize("name", ["../outside", "/outside", "C:outside", "a\\\\b", "bad\0name", ".", ""])
def test_deferred_index_rejects_unsafe_names(tmp_path, name):
    raw, watched = tmp_path / "raw", tmp_path / "crashes"
    watched.mkdir()
    (watched / "crash-a").write_bytes(b"data")
    crash_inputs.defer_directory(raw, watched, source="global", harness="p", binary="fuzz",
                                 excluded=set(), prefixes=("crash-",))
    index, record = next(crash_inputs.deferred_batches(raw))
    record["entries"][0]["name"] = name
    crash_inputs.write(index, record)
    with pytest.raises(ValueError, match="invalid deferred crash batch"):
        crash_inputs.import_deferred(raw, harness="p", binary="fuzz")


def test_interrupted_replay_is_retryable_and_runtime_tampering_is_rejected(tmp_path, monkeypatch):
    root = tmp_path / "run"
    previous(root, monkeypatch)
    monkeypatch.setattr(fuzzer, "reproduce", lambda **kw: ("[timeout]", 124))
    result = collect_crashes.collect(root, budget=1)
    assert result["attempted"] == result["pending"] == 1 and result["replayed"] == 0
    events = [json.loads(line) for line in (root/'events.jsonl').read_text().splitlines()]
    progress = [row for row in events if row['event'] == 'crash_collection_progress'][-1]
    assert progress['attempted'] == progress['remaining'] == 1 and progress['replayed'] == 0
    (root / "results/raw-crashes/parser-v1/runtime/fuzz").write_bytes(b"changed")
    with pytest.raises(ConfigError, match="runtime changed"):
        collect_crashes.collect(root, budget=1)


def test_failed_retry_is_not_counted_as_the_previous_success(tmp_path, monkeypatch):
    root = tmp_path / "run"
    previous(root, monkeypatch)
    assert collect_crashes.collect(root, budget=1)["replayed"] == 1
    monkeypatch.setattr(fuzzer, "reproduce", lambda **kw:("[timeout]", 124))
    result = collect_crashes.collect(root, budget=1, retry_all=True)
    assert result["attempted"] == result["deferred"] == 1
    assert result["replayed"] == result["pending"] == 0
    store = Store(root)
    try:
        last = json.loads(store._rows("SELECT value FROM run_metadata WHERE key='last_operation'")[0]['value'])
    finally:
        store.close()
    assert last['status'] == 'incomplete'
    provenance = json.loads((root/last['provenance']).read_text())
    assert provenance['tool']['code_sha256'] and provenance['operation']['status'] == 'incomplete'


@pytest.mark.parametrize('phase', ['package', 'write_markdown', 'write_result'])
def test_report_failure_keeps_collection_failed_and_recoverable(tmp_path, monkeypatch, phase):
    root = tmp_path / 'run'
    previous(root, monkeypatch)
    def fail(*args, **kwargs):
        raise OSError('report disk full')
    with monkeypatch.context() as failure:
        failure.setattr(report, phase, fail)
        with pytest.raises(OSError, match='report disk full'):
            collect_crashes.collect(root, budget=1)
    store = Store(root)
    try:
        last = json.loads(store._rows("SELECT value FROM run_metadata WHERE key='last_operation'")[0]['value'])
        assert last['status'] == 'failed'
        assert not store._rows("SELECT value FROM run_metadata WHERE key='active_operation'")
        assert len(store.crashes()) == 1
    finally:
        store.close()
    assert json.loads((root/last['provenance']).read_text())['operation']['status'] == 'failed'
    assert report.pending_refresh(root)
    resumed = collect_crashes.collect(root, budget=1)
    assert resumed['attempted'] == resumed['pending'] == 0
    assert report.load(root)['operation'] == {'kind':'collect-crashes','status':'completed','running':False}
    assert not report.pending_refresh(root)


def test_raw_input_hash_is_checked_before_reuse(tmp_path):
    artifact = tmp_path / "original"
    artifact.write_bytes(b"original")
    saved, _ = crash_inputs.preserve(tmp_path / "saved", artifact, source="test", harness="p", binary="fuzz")
    saved.write_bytes(b"changed")
    with pytest.raises(ValueError, match="content hash"):
        crash_inputs.preserve(saved.parent, artifact, source="test", harness="p", binary="fuzz")


def test_collect_rejects_changed_pending_input(tmp_path, monkeypatch):
    root = tmp_path / "run"
    previous(root, monkeypatch)
    monkeypatch.setattr(fuzzer, "reproduce", lambda **kw: ("[timeout]", 124))
    collect_crashes.collect(root, budget=1)
    saved = next((root / "results/raw-crashes/parser-v1").glob("*.bin"))
    saved.write_bytes(b"corrupted")
    # Remove the original fuzzer copy so this check exercises the saved input.
    (root / "harnesses/parser/fuzz/global/crashes/crash-first").unlink()
    with pytest.raises(ConfigError, match="raw crash input changed"):
        collect_crashes.collect(root, budget=1)


def test_collect_command_has_a_budget_and_needs_no_backend():
    args = cli.build_parser().parse_args(["collect-crashes", "run", "--budget", "2", "--workers", "3", "--json"])
    assert args.budget == 2 and args.workers == 3 and args.func is collect_crashes.command


@pytest.mark.parametrize("workers", [0, 9, True, 1.5, "2"])
def test_collection_rejects_invalid_worker_counts(tmp_path, workers):
    with pytest.raises(ConfigError, match="workers must"):
        collect_crashes.collect(tmp_path, workers=workers)


def test_parallel_replay_is_bounded_and_publishes_on_the_owner_thread(tmp_path, monkeypatch):
    import hashlib
    import threading
    from fbv3.sandbox import docker
    root = tmp_path / "run"
    group, _ = previous(root, monkeypatch, profile="small")
    for number in range(7):
        (group / f"fuzz/global/crashes/crash-{number}").write_bytes(bytes([number]))
    first_wave = threading.Barrier(3)
    lock = threading.Lock()
    active = maximum = started = 0
    owner = threading.get_ident()
    published = []
    def replay(**kw):
        nonlocal active, maximum, started
        assert docker.effective_limits(4096, 2) == (1024, 1)
        with lock:
            active += 1
            maximum = max(maximum, active)
            started += 1
            number = started
        if number <= 3:
            first_wave.wait(timeout=5)
        time.sleep(.005)
        with lock:
            active -= 1
        return ASAN, 1
    original = fuzzer.CrashMonitor.handle
    def handle(self, source, artifact, **kw):
        assert threading.get_ident() == owner
        published.append(artifact.stem)
        return original(self, source, artifact, **kw)
    monkeypatch.setattr(fuzzer, "reproduce", replay)
    monkeypatch.setattr(fuzzer.CrashMonitor, "handle", handle)
    result = collect_crashes.collect(root, budget=1, workers=3)
    expected = sorted(hashlib.sha256(value).hexdigest() for value in [b"trigger", *[bytes([n]) for n in range(7)]])
    assert maximum == 3 and active == 0 and published == expected
    assert result["workers"] == 3 and result["attempted"] == result["replayed"] == 8
    assert result["pending"] == 0 and result["new_findings"] == 1
    store = Store(root)
    try:
        last = json.loads(store._rows("SELECT value FROM run_metadata WHERE key='last_operation'")[0]["value"])
    finally:
        store.close()
    assert last["options"] == {"workers":3, "retry_all":False}
    assert last["progress"]["workers"] == 3
    assert json.loads((root / last["provenance"]).read_text())["operation"]["options"] == last["options"]


def test_parallel_cancellation_drains_started_replays_without_starting_more(tmp_path, monkeypatch):
    import hashlib
    import threading
    root = tmp_path / "run"
    group, _ = previous(root, monkeypatch)
    for number in range(4):
        (group / f"fuzz/global/crashes/crash-{number}").write_bytes(bytes([number]))
    expected = sorted(hashlib.sha256(value).hexdigest() for value in [b"trigger", *[bytes([n]) for n in range(4)]])
    barrier = threading.Barrier(2)
    started = []
    def replay(**kw):
        started.append(kw["artifact"].stem)
        barrier.wait(timeout=5)
        if kw["artifact"].stem == expected[0]:
            kw["stopped"].set()
            return ASAN, 1
        for _ in range(100):
            if kw["stopped"].is_set():
                return "[stopped]", 124
            time.sleep(.001)
        pytest.fail("parallel worker was not cancelled")
    monkeypatch.setattr(fuzzer, "reproduce", replay)
    result = collect_crashes.collect(root, budget=1, workers=2)
    assert sorted(started) == expected[:2]
    assert result["cancelled"] and not result["budget_exhausted"]
    assert result["attempted"] == 2 and result["replayed"] == result["deferred"] == 1
    assert result["pending"] == 4
    monkeypatch.setattr(fuzzer, "reproduce", lambda **kw:(ASAN, 1))
    resumed = collect_crashes.collect(root, budget=1, workers=2)
    assert resumed["attempted"] == resumed["replayed"] == 4 and resumed["pending"] == 0


@pytest.mark.parametrize("workers", [1, 3])
def test_collection_checks_input_again_before_publishing_replay(tmp_path, monkeypatch, workers):
    root = tmp_path / "run"
    previous(root, monkeypatch)
    def corrupt(**kw):
        kw["artifact"].write_bytes(b"changed during replay")
        return ASAN, 1
    monkeypatch.setattr(fuzzer, "reproduce", corrupt)
    with pytest.raises(ConfigError, match="raw crash input changed"):
        collect_crashes.collect(root, budget=1, workers=workers)
    store = Store(root)
    try:
        assert not store.crashes()
    finally:
        store.close()
    assert all(crash_inputs.read(p)["state"] == "pending"
               for p in (root / "results/raw-crashes/parser-v1").glob("*.json") if p.name != "runtime.json")


def test_expired_parallel_queue_does_not_launch_queued_inputs(tmp_path, monkeypatch):
    import hashlib
    import threading
    from types import SimpleNamespace
    pending = []
    for number in range(5):
        data = bytes([number])
        sha = hashlib.sha256(data).hexdigest()
        artifact = tmp_path / (sha + ".bin")
        artifact.write_bytes(data)
        pending.append((artifact, {"sha256":sha}))
    deadline = time.monotonic() + .5
    barrier = threading.Barrier(2)
    started = []
    def replay(**kw):
        started.append(kw["artifact"])
        barrier.wait(timeout=5)
        time.sleep(max(0, deadline - time.monotonic()) + .01)
        return "[timeout]", 124
    monkeypatch.setattr(fuzzer, "reproduce", replay)
    monitor = SimpleNamespace(image="builder", build_out=tmp_path, binary="fuzz", afl=False, run_id="")
    result = list(collect_crashes._replays(pending, monitor=monitor, workers=2,
                                          deadline=deadline, stopped=threading.Event()))
    assert len(started) == len(result) == 2
    assert [row[0] for row in result] == [row[0] for row in pending[:2]]


def test_cancelled_collection_retains_pending_input_and_original_run_status(tmp_path, monkeypatch):
    root = tmp_path / "run"
    previous(root, monkeypatch)
    def interrupted(**kwargs):
        current = Store(root)
        try:
            from fbv3.operations import current as operation
            assert operation(current)["kind"] == "collect-crashes"
        finally:
            current.close()
        kwargs["stopped"].set()
        return "[stopped]", 124
    monkeypatch.setattr(fuzzer, "reproduce", interrupted)
    result = collect_crashes.collect(root, budget=1)
    assert result["cancelled"] and not result["budget_exhausted"] and result["pending"] == 1
    assert result["attempted"] == 1 and result["replayed"] == 0
    assert report.load(root)["status"] == "incomplete" and not report.pending_refresh(root)
    current = Store(root)
    try:
        assert not current._rows("SELECT value FROM run_metadata WHERE key='active_operation'")
        assert json.loads(current._rows("SELECT value FROM run_metadata WHERE key='last_operation'")[0]["value"])["status"] == "cancelled"
    finally:
        current.close()
    monkeypatch.setattr(fuzzer, "reproduce", lambda **kw: (ASAN, 1))
    assert collect_crashes.collect(root, budget=1)["pending"] == 0
