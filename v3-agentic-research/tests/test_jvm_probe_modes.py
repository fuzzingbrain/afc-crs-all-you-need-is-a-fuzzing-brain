import hashlib
import json
import os
import subprocess
import time
from pathlib import Path

import pytest

from fbv3.jvm.evidence import bundle_manifest, digest, fault, fault_format, save, unclassified_exception
from fbv3.jvm.poc_evidence import checked_probe
from fbv3.jvm.probe import execute


def test_fault_only_probe_is_fresh_and_retains_usable_execution_evidence(tmp_path, monkeypatch):
    from fbv3.sandbox import docker
    workspace, build = tmp_path / "shared", tmp_path / "runtime"
    campaign = workspace / "fuzz/jvm/1"
    for part in (campaign / "crashes", campaign / "corpus", build):
        part.mkdir(parents=True)
    (build / "fbv3-jvm").write_bytes(b"pinned launcher")
    input_path = tmp_path / "input"
    input_path.write_bytes(b"candidate")
    output = b"== Java Exception: java.lang.NumberFormatException: observed\n\tat library.Parser.parse(Parser.java:20)\n"
    observed = fault(output.decode(), "fuzz.Target")
    cfg = {"recipe": {"target_class": "fuzz.Target"}, "image": "sha256:image", "runtime_sha256": "a" * 64,
           "runtime_files": bundle_manifest(build), "build_out": str(build), "campaign": str(campaign),
           "memory_mb": 1024, "cpus": 1}
    ctx = {"ws_root": str(workspace), "jvm": cfg, "role": "poc", "session_id": "b" * 32,
           "vh_id": "c" * 12, "jvm_poc_signature": observed["signature_short"]}
    calls = []
    def run(argv, **kwargs):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 77, output, b"")
    monkeypatch.setattr(docker, "run_container", run)
    first = execute(ctx, input_path, 30, measure_coverage=False)
    second = execute(ctx, input_path, 30, measure_coverage=False)
    assert len(calls) == 2 and first["witness"] != second["witness"]
    assert all(not any(arg.startswith("--coverage_dump=") for arg in call) for call in calls)
    assert first["coverage_status"] == "not_requested" and "coverage" not in first
    assert first["fault"] == observed == second["fault"]
    witness = workspace / first["witness"].removeprefix("/ws/")
    timings = first["timings_seconds"]
    assert set(timings) == {"execution", "coverage", "total"} and min(timings.values()) >= 0
    assert timings["execution"] + timings["coverage"] <= timings["total"] + 0.000002
    assert json.loads(witness.read_text())["timings_seconds"] == timings
    assert checked_probe(witness, cfg, vh_id=ctx["vh_id"], session_id=ctx["session_id"])
    assert digest(campaign / "crashes" / ("crash-" + first["input_sha256"])) == first["input_sha256"]
    execute(ctx, input_path, 30)
    assert "--coverage_dump=/probe/coverage.exec" in calls[-1]


def test_stackless_probe_retains_the_input_without_promoting_a_fault(tmp_path, monkeypatch):
    from fbv3.sandbox import docker
    workspace, build = tmp_path / "shared", tmp_path / "runtime"
    campaign = workspace / "fuzz/jvm/1"
    campaign.mkdir(parents=True); build.mkdir()
    (build / "fbv3-jvm").write_bytes(b"pinned launcher")
    input_path = tmp_path / "input"
    input_path.write_bytes(b"stackless candidate")
    output = b"== Java Exception: library.StacklessException\n\tat library.Parser.parse(Unknown Source)\n"
    cfg = {"recipe": {"target_class": "fuzz.Target"}, "image": "sha256:image", "runtime_sha256": "a" * 64,
        "runtime_files": bundle_manifest(build), "build_out": str(build), "campaign": str(campaign),
        "memory_mb": 1024, "cpus": 1}
    monkeypatch.setattr(docker, "run_container", lambda args, **kwargs: subprocess.CompletedProcess(args, 77, output, b""))
    value = execute({"ws_root": str(workspace), "jvm": cfg}, input_path, 30, measure_coverage=False)
    assert value["fault"] is None and value["unclassified_exception"] == unclassified_exception(output.decode(), 77)
    assert digest(campaign / "crashes" / ("crash-" + value["input_sha256"])) == value["input_sha256"]
    assert value["execution_complete"] and value["coverage_status"] == "not_requested"


@pytest.mark.docker
def test_real_netty_stackless_probe_preserves_the_actual_input(tmp_path):
    selected = os.environ.get("FBV3_TEST_JVM_STACKLESS_RUN")
    if not selected:
        pytest.skip("set a retained Netty run with stackless Java exceptions")
    from fbv3.jvm.recovery import accepted_campaign
    from fbv3.jvm.replay import artifacts, records
    previous = Path(selected).resolve()
    old, runtime, identity = accepted_campaign(previous)
    item = next(row for row in records(old) if row["status"] == "not_reproduced" and all(
        unclassified_exception((old / replay["path"]).read_text(errors="replace"), replay["exit_code"])
        for replay in row["replays"]))
    workspace = tmp_path / "shared"
    campaign = workspace / "fuzz/jvm/1"
    campaign.mkdir(parents=True)
    cfg = {"recipe": runtime["recipe"], "image": runtime["image"], "runtime_sha256": identity,
        "runtime_files": runtime["files"], "build_out": str(previous / "lg/jvm/out/address"),
        "campaign": str(campaign), "source": str(previous / "source"), "memory_mb": 2048, "cpus": 1}
    value = execute({"ws_root": str(workspace), "jvm": cfg}, artifacts(old)[item["input_sha256"]],
                    120, measure_coverage=False)
    assert value["fault"] is None and value["input_sha256"] == item["input_sha256"]
    assert value["unclassified_exception"]["class"] == "io.netty.channel.StacklessClosedChannelException"
    assert digest(campaign / "crashes" / ("crash-" + value["input_sha256"])) == value["input_sha256"]
    save(tmp_path / "control.json", {"source": json.loads((previous / "results/source.json").read_text()),
        "runtime_sha256": identity, "probe": value})


@pytest.mark.docker
def test_real_netty_fault_only_probe_preserves_the_independent_fault(tmp_path):
    selected = os.environ.get("FBV3_TEST_JVM_FAST_PROBE_RUN")
    if not selected:
        pytest.skip("set a retained completed Netty run with stable replay")
    from fbv3.jvm.recovery import accepted_campaign
    from fbv3.jvm.replay import artifacts, complete, records
    previous = Path(selected).resolve()
    old, runtime, identity = accepted_campaign(previous)
    task = json.loads((previous / "task.json").read_text())
    item = next(row for row in records(old) if row.get("stable_replay")
        and complete(row, old, task["triage"]["replay_attempts"], runtime["recipe"]["target_class"],
                     fault_format(runtime["recipe"])))
    input_path = artifacts(old)[item["input_sha256"]]
    workspace = tmp_path / "shared"
    campaign = workspace / "fuzz/jvm/1"
    for part in ("crashes", "corpus"):
        (campaign / part).mkdir(parents=True)
    cfg = {"recipe": runtime["recipe"], "image": runtime["image"], "runtime_sha256": identity,
        "runtime_files": runtime["files"], "build_out": str(previous / "lg/jvm/out/address"),
        "campaign": str(campaign), "source": str(previous / "source"), "memory_mb": 2048, "cpus": 1}
    observations = {}
    for label, requested in (("complete", True), ("fault_only", False)):
        started = time.monotonic()
        value = execute({"ws_root": str(workspace), "jvm": cfg}, input_path, 120,
                        measure_coverage=requested)
        observations[label] = {"seconds": time.monotonic() - started, "witness": value["witness"],
            "input_sha256": value["input_sha256"], "log_sha256": value["log_sha256"],
            "fault": value["fault"], "exit_code": value["exit_code"],
            "has_coverage": bool(value.get("coverage")), "coverage_status": value.get("coverage_status", "")}
        assert value["input_sha256"] == item["input_sha256"] and value["fault"] == item["fault"]
    assert observations["complete"]["has_coverage"]
    assert not observations["fault_only"]["has_coverage"]
    assert observations["fault_only"]["coverage_status"] == "not_requested"
    save(tmp_path / "control.json", {"source": json.loads((previous / "results/source.json").read_text()),
         "runtime_sha256": identity, "observations": observations})
