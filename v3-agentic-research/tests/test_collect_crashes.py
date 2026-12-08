import json
import time

import pytest

from fbv3 import cli, collect_crashes, crash_inputs, report, triage
from fbv3.config import ConfigError, Task
from fbv3.fuzz import fuzzer
from fbv3.store import Store

ASAN = """==7==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1234
    #0 0x4f1a2b in parse /src/parse.c:42:9
SUMMARY: AddressSanitizer: heap-buffer-overflow /src/parse.c:42:9
"""


def previous(root, monkeypatch, profile="standard"):
    task = Task.from_dict({"name": "parse", "project": "p", "source_dir": str(root / "shared/src"),
        "stages": ["integrate", "directed"], "runner_image": "builder", "resource_profile": profile,
        "integrate": {"base_image": "builder"}})
    store = Store(root)
    store.start_run(task.name, task.to_dict())
    source = root / "shared/src"
    source.mkdir(parents=True)
    (source / "parse.c").write_text("/* source */\n")
    group = root / "lg/parser"
    runtime = group / "out/address"
    runtime.mkdir(parents=True)
    (runtime / "fuzz").write_bytes(b"runtime")
    (group / "harness").mkdir()
    (group / "harness/fuzz.c").write_text("/* harness */\n")
    crashes = group / "fuzz/global/crashes"
    crashes.mkdir(parents=True)
    (crashes / "crash-first").write_bytes(b"trigger")
    store.set_harness("parser", "accepted", binary="fuzz", builds={"address": str(runtime)})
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
    raw = root / "results/raw-crashes/parser"
    monitor = fuzzer.CrashMonitor(lg="parser", store=store, image="builder", build_out=runtime,
        binary="fuzz", harness_names=["fuzz"], save_dir=group / "crashes", raw_dir=raw,
        deadline=time.monotonic() - 1)
    monitor.watch("global", group / "fuzz/global/crashes")
    monitor.scan()
    monitor.stop(drain=False)
    assert store.crashes() == []
    inputs = list(raw.glob("*.bin"))
    assert len(inputs) == 1 and inputs[0].read_bytes() == b"trigger"
    assert crash_inputs.read(inputs[0].with_suffix(".json"))["state"] == "pending"
    assert (raw / "runtime/fuzz").is_file()
    store.close()


def test_interrupted_replay_is_retryable_and_runtime_tampering_is_rejected(tmp_path, monkeypatch):
    root = tmp_path / "run"
    previous(root, monkeypatch)
    monkeypatch.setattr(fuzzer, "reproduce", lambda **kw: ("[timeout]", 124))
    assert collect_crashes.collect(root, budget=1)["pending"] == 1
    (root / "results/raw-crashes/parser/runtime/fuzz").write_bytes(b"changed")
    with pytest.raises(ConfigError, match="runtime changed"):
        collect_crashes.collect(root, budget=1)


def test_raw_input_hash_is_checked_before_reuse(tmp_path):
    artifact = tmp_path / "original"
    artifact.write_bytes(b"original")
    saved, _ = crash_inputs.preserve(tmp_path / "saved", artifact, source="test", lg="p", binary="fuzz")
    saved.write_bytes(b"changed")
    with pytest.raises(ValueError, match="content hash"):
        crash_inputs.preserve(saved.parent, artifact, source="test", lg="p", binary="fuzz")


def test_collect_rejects_changed_pending_input(tmp_path, monkeypatch):
    root = tmp_path / "run"
    previous(root, monkeypatch)
    monkeypatch.setattr(fuzzer, "reproduce", lambda **kw: ("[timeout]", 124))
    collect_crashes.collect(root, budget=1)
    saved = next((root / "results/raw-crashes/parser").glob("*.bin"))
    saved.write_bytes(b"corrupted")
    # Remove the original fuzzer copy so this check exercises the saved input.
    (root / "lg/parser/fuzz/global/crashes/crash-first").unlink()
    with pytest.raises(ConfigError, match="raw crash input changed"):
        collect_crashes.collect(root, budget=1)


def test_collect_command_has_a_budget_and_needs_no_backend():
    args = cli.build_parser().parse_args(["collect-crashes", "run", "--budget", "2", "--json"])
    assert args.budget == 2 and args.func is collect_crashes.command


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
    assert report.load(root)["status"] == "incomplete" and not report.pending_refresh(root)
    current = Store(root)
    try:
        assert not current._rows("SELECT value FROM run_metadata WHERE key='active_operation'")
        assert json.loads(current._rows("SELECT value FROM run_metadata WHERE key='last_operation'")[0]["value"])["status"] == "cancelled"
    finally:
        current.close()
    monkeypatch.setattr(fuzzer, "reproduce", lambda **kw: (ASAN, 1))
    assert collect_crashes.collect(root, budget=1)["pending"] == 0
