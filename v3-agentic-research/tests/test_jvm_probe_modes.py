import json
import subprocess

from fbv3.core.jvm.evidence import bundle_manifest, digest, fault, unclassified_exception
from fbv3.core.jvm.poc_evidence import checked_probe
from fbv3.core.jvm.probe import execute


def test_fault_only_probe_is_fresh_and_retains_usable_execution_evidence(tmp_path, monkeypatch):
    from fbv3.common.sandbox import docker
    workspace, build = tmp_path / "shared", tmp_path / "runtime"
    campaign = workspace / "fuzz/1"
    for part in (campaign / "crashes", campaign / "corpus", build):
        part.mkdir(parents=True)
    (build / "fuzz_parse").write_bytes(b"pinned launcher")
    input_path = tmp_path / "input"
    input_path.write_bytes(b"candidate")
    output = b"== Java Exception: java.lang.NumberFormatException: observed\n\tat library.Parser.parse(Parser.java:20)\n"
    observed = fault(output.decode(), "fuzz.Target")
    cfg = {"recipe": {"target_class": "fuzz.Target"}, "binary": "fuzz_parse", "image": "sha256:image", "runtime_sha256": "a" * 64,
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
    from fbv3.common.sandbox import docker
    workspace, build = tmp_path / "shared", tmp_path / "runtime"
    campaign = workspace / "fuzz/1"
    campaign.mkdir(parents=True)
    build.mkdir()
    (build / "fuzz_parse").write_bytes(b"pinned launcher")
    input_path = tmp_path / "input"
    input_path.write_bytes(b"stackless candidate")
    output = b"== Java Exception: library.StacklessException\n\tat library.Parser.parse(Unknown Source)\n"
    cfg = {"recipe": {"target_class": "fuzz.Target"}, "binary": "fuzz_parse", "image": "sha256:image", "runtime_sha256": "a" * 64,
        "runtime_files": bundle_manifest(build), "build_out": str(build), "campaign": str(campaign),
        "memory_mb": 1024, "cpus": 1}
    monkeypatch.setattr(docker, "run_container", lambda args, **kwargs: subprocess.CompletedProcess(args, 77, output, b""))
    value = execute({"ws_root": str(workspace), "jvm": cfg}, input_path, 30, measure_coverage=False)
    assert value["fault"] is None and value["unclassified_exception"] == unclassified_exception(output.decode(), 77)
    assert digest(campaign / "crashes" / ("crash-" + value["input_sha256"])) == value["input_sha256"]
    assert value["execution_complete"] and value["coverage_status"] == "not_requested"
