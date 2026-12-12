import json
import hashlib
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from fbv3.jvm import build_attempts
from fbv3.jvm.evidence import bundle_manifest, digest, save


def test_rejected_build_exports_diagnostics_without_build_outputs(tmp_path, monkeypatch):
    build = tmp_path / "builds/1"
    (build / "harness/fuzz").mkdir(parents=True)
    (build / "out").mkdir()
    (build / "harness/fuzz/Target.java").write_text("class Target {}\n")
    (build / "build.log").write_text("real compiler diagnostic\n")
    (build / "out/library.jar").write_bytes(b"not part of diagnostic export")
    from fbv3.jvm.properties import implementation_sha256
    from fbv3.jvm.review_citations import retain_property_api
    retain_property_api(build, {}, implementation_sha256())
    save(tmp_path / "recipes/1.json", {"target_class": "fuzz.Target"})
    (tmp_path / "events.jsonl").write_text(json.dumps({"event": "jvm_build_rejected", "round": 1, "reason": "missing dependency"}) + "\n")
    result = build_attempts.publish(tmp_path)
    assert result[0]["status"] == "rejected" and result[0]["reason"] == "missing dependency"
    exported = tmp_path / "results/jvm-build-attempts/1"
    assert (exported / "build.log").read_bytes() == (build / "build.log").read_bytes()
    assert (exported / "review-property-api/identity.json").read_bytes() == (build / "review-property-api/identity.json").read_bytes()
    assert (exported / "review-property-api/PropertyChecks.java").read_bytes() == (build / "review-property-api/PropertyChecks.java").read_bytes()
    assert all(digest(exported / row["path"]) == row["sha256"] for row in result[0]["files"])
    assert not result[0]["runtime_included"] and not (exported / "out").exists()
    monkeypatch.setattr(build_attempts, "MAX_FILE", 10)
    assert any(row["path"] == "build.log" for row in build_attempts.publish(tmp_path)[0]["omitted"])


def test_readable_jvm_analysis_includes_source_selected_receiver(tmp_path):
    value = {"status": "completed", "analysis": {"overview": "Library", "components": [],
        "input_surfaces": [], "build_notes": "Maven", "existing_fuzzers": [], "candidates": [{
            "rank": 1, "function": "app.Parser.parse", "description": "Parse", "input": "bytes",
            "call_path": "public API", "prerequisites": "default factory", "selection_reason": "external input",
            "citations": ["Parser.java:2"], "jvm_entry_setup": {"description": "default parser",
                "receiver_call": "app.Parser.<init>()V", "citations": ["Parser.java:1"]}}]}}
    directory = tmp_path / "results/program"
    save(directory / "analysis.json", value)
    build_attempts.restore_analysis(tmp_path)
    text = (directory / "program.md").read_text()
    assert "app.Parser.<init>()V" in text and "Parser.java:1" in text
    assert json.loads((directory / "analysis.json").read_text()) == value


def test_interrupted_build_exports_a_whole_checked_java_observation(tmp_path, monkeypatch):
    from fbv3.jvm import observation
    from fbv3.sandbox import docker
    build, workspace = tmp_path / "builds/1", tmp_path / "shared"
    (build / "out/project/p").mkdir(parents=True)
    (build / "out/project/p/Real.class").write_bytes(b"retained target")
    runtime = {"recipe": {"class_path": ["project"], "project_classes": ["project"]},
               "files": bundle_manifest(build / "out"), "image": "sha256:retained"}
    source_sha = "a" * 64
    identity = hashlib.sha256(json.dumps({**runtime, "source_sha256": source_sha}, sort_keys=True).encode()).hexdigest()
    save(build / "runtime.json", runtime)
    save(tmp_path / "results/source.json", {"source_content_sha256": source_sha})
    cfg = {"recipe": runtime["recipe"], "runtime_files": runtime["files"], "image": runtime["image"],
        "runtime_sha256": identity, "build_out": str(build / "out"),
        "campaign": str(workspace / "fuzz/jvm/1"), "memory_mb": 512, "cpus": 1}
    inp = tmp_path / "input"; inp.write_bytes(b"ordinary input")
    monkeypatch.setattr(docker, "run_container", lambda args, **kwargs:
                        subprocess.CompletedProcess(args, 1, b"", b"compiler diagnostic"))
    observed = observation.execute({"ws_root": str(workspace), "jvm": cfg}, "invalid source", inp, 30)
    name = Path(observed["witness"]).parent.name
    prefix = "execution/api-observations/" + name
    row, = build_attempts.publish(tmp_path)
    exported = tmp_path / "results/jvm-build-attempts/1"
    assert observation.checked(exported / prefix, identity, runtime["image"])["compile_exit_code"] == 1
    base_bytes = sum(item["size"] for item in row["files"] if not item["path"].startswith(prefix + "/"))
    observation_bytes = sum(item["size"] for item in row["files"] if item["path"].startswith(prefix + "/"))
    monkeypatch.setattr(build_attempts, "MAX_ATTEMPT", base_bytes + observation_bytes - 1)
    bounded, = build_attempts.publish(tmp_path)
    assert not any(item["path"].startswith(prefix + "/") for item in bounded["files"])
    assert any(item["path"].startswith(prefix + "/") for item in bounded["omitted"])
    assert not (exported / prefix / "witness.json").exists()


@pytest.mark.docker
def test_real_netty_observation_survives_interrupted_build_diagnostic_export(tmp_path):
    from fbv3.jvm import observation
    selected = os.environ.get("FBV3_TEST_JVM_OBSERVATION_RUN")
    observed = os.environ.get("FBV3_TEST_JVM_OBSERVATION_CONTROL")
    if not selected or not observed:
        pytest.skip("set the completed unchanged Netty run and its genuine ordinary API observation control")
    original, control = Path(selected).resolve(), Path(observed).resolve()
    source = json.loads((original / "results/source.json").read_text())
    assert source["source_commit"] == "6416031822ea659beb0a684b16f15680b9282c78" and not source["source_dirty"]
    runtime = json.loads((original / "lg/jvm/jvm-runtime.json").read_text())
    identity = hashlib.sha256(json.dumps(runtime, sort_keys=True).encode()).hexdigest()
    evidence = json.loads((control / "control.json").read_text())
    assert identity == evidence["runtime_sha256"]
    source_observation = control / "shared" / evidence["observation"]["witness"].removeprefix("/ws/")
    name = source_observation.parent.name
    root = tmp_path / "run"
    save(root / "results/source.json", source)
    save(root / "builds/1/runtime.json", {key:runtime[key] for key in ("image","recipe","files")})
    save(root / "recipes/1.json", runtime["recipe"])
    shutil.copytree(source_observation.parent, root / "shared/fuzz/jvm/1/api-observations" / name)
    result, = build_attempts.publish(root)
    exported = root / "results/jvm-build-attempts/1/execution/api-observations" / name
    checked = observation.checked(exported, identity, runtime["image"])
    assert checked["exit_code"] == 0 and (exported / "output/stdout.log").read_text() == "GET /fbv3-observation\n"
    assert not result["runtime_included"] and not result["omitted"]
    save(tmp_path / "control.json", {"source": source, "runtime_sha256": identity,
        "witness_sha256": digest(exported / "witness.json"), "diagnostic_bytes": sum(row["size"] for row in result["files"]),
        "runtime_included": False, "stdout_sha256": digest(exported / "output/stdout.log")})


@pytest.mark.docker
def test_actual_rejected_netty_measurements_survive_bounded_report_export(tmp_path):
    from fbv3.bundles import export_bundle, verify_bundle
    from fbv3.config import Target
    from fbv3.jvm.processing_chain import prove, requirements, resolve
    from fbv3.unpack import unpack
    location = os.environ.get("FBV3_TEST_JVM_CHAIN_ANALYSIS_RUN")
    if not location:
        pytest.skip("set the original rejected Netty processing-chain run")
    original, root = Path(location).resolve(), tmp_path / "run"
    result = json.loads((original / "result.json").read_text())
    assert result["status"] == "incomplete" and result["source"]["source_dirty"] is False
    assert result["source"]["source_commit"] == "6416031822ea659beb0a684b16f15680b9282c78"
    def copy(path):
        destination = root / path.relative_to(original)
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, destination)
    for name in ("result.json", "report.md", "events.jsonl"):
        copy(original / name)
    shutil.copytree(original / "results", root / "results")
    shutil.copytree(original / "recipes", root / "recipes")
    for directory in (original / "builds").iterdir():
        for name in build_attempts.FILES:
            if (directory / name).is_file():
                copy(directory / name)
        if (directory / "harness").is_dir():
            shutil.copytree(directory / "harness", root / "builds" / directory.name / "harness")
    campaign = original / "shared/fuzz/jvm/4"
    for path in campaign.glob("coverage-before*"):
        if path.is_file():
            copy(path)
    for path in (campaign / "probes").glob("*/*"):
        if path.is_file() and path.name in (*build_attempts.PROBE_FILES, "coverage.json", "coverage.log", "coverage-classfiles.tsv"):
            copy(path)
    rows = build_attempts.publish(root)
    row = next(value for value in rows if value["round"] == 4)
    assert row["status"] == "rejected" and not row["runtime_included"]
    assert sum(value["size"] for value in row["files"]) <= build_attempts.MAX_ATTEMPT
    assert any(value["path"].endswith("coverage.json") for value in row["omitted"])
    archive = export_bundle(root, tmp_path / "report.tar.gz")
    verified = verify_bundle(archive)
    unpack(archive, tmp_path / "restored")
    restored = tmp_path / "restored/results/jvm-build-attempts/4"
    initial = json.loads((restored / "processing-chain-initial.json").read_text())
    runtime = json.loads((restored / "runtime.json").read_text())
    analysis = json.loads((original / "results/program/analysis.json").read_text())["analysis"]
    targets = [Target(function="io.netty.handler.codec.http.HttpServerCodec.<init>()V")]
    measured = json.loads((campaign / "coverage-before.json").read_text())
    required, resolutions = resolve(requirements(analysis, targets), measured, targets, "netty")
    receipt = prove({"image": runtime["image"], "campaign": str(restored / "execution"),
        "runtime_sha256": initial["runtime_sha256"], "required_processing_chain": required,
        "processing_chain_initial": {"path": str(restored / "execution/coverage-before.xml"), **initial}})
    assert receipt["complete"]
    save(tmp_path / "control.json", {"source_commit": result["source"]["source_commit"],
        "archive_sha256": digest(archive), "verified": verified, "diagnostic_bytes": sum(v["size"] for v in row["files"]),
        "omitted": row["omitted"], "runtime_included": False, "resolutions": resolutions, "receipt": receipt})
