import hashlib
import json
import os
from pathlib import Path

import pytest

from fbv3.config import AgentsConfig, Target
from fbv3.jvm.evidence import digest, save
from fbv3.jvm.processing_chain import prove, requirements, resolve, validate

METHOD = "p.Api.consume([B)V"


def test_processing_steps_require_exact_source_backed_descriptors(tmp_path):
    (tmp_path / "Api.java").write_text("package p; public class Api { public void consume(byte[] input) {} }\n")
    item = {"method": METHOD, "description": "Consume the untrusted bytes", "citations": ["Api.java:1"]}
    assert validate([item], tmp_path) == [item]
    for invalid in (None, [{**item, "method": "p.Api.consume"}], [item, item],
                    [{**item, "method": "p.Api.invented([B)V"}]):
        with pytest.raises(ValueError):
            validate(invalid, tmp_path)
    selected = requirements({"candidates": [{"function": "p.Api.consume", "jvm_processing_chain": [item]},
        {"function": "p.Other.read", "jvm_processing_chain": [{**item, "method": "p.Other.read()V"}]}]},
        [Target(function=METHOD)])
    assert selected == [item]


def test_new_source_analysis_requires_an_explicit_processing_chain(tmp_path):
    from fbv3.program_analysis import validate as validate_analysis
    (tmp_path / "Api.java").write_text("package p; public class Api { public static void consume(byte[] input) {} }\n")
    citation = ["Api.java:1"]
    candidate = {"function": METHOD, "description": "Consume bytes", "input": "bytes", "call_path": "consume",
        "prerequisites": "none", "selection_reason": "public API", "citations": citation,
        "public_contract": {"description": "Public static method", "citations": citation},
        "jvm_entry_setup": {"kind": "static", "description": "static API", "citations": citation}}
    analysis = {"overview": "Byte parser", "build_notes": "javac", "existing_fuzzers": [],
        "components": [{"name": "API", "responsibility": "parse", "citations": citation}],
        "input_surfaces": [{"name": "consume", "input": "bytes", "trust_boundary": "caller", "citations": citation}],
        "candidates": [candidate]}
    with pytest.raises(ValueError, match="jvm_processing_chain"):
        validate_analysis(analysis, tmp_path, 1, language="jvm", require_jvm_processing_chain=True)
    candidate["jvm_processing_chain"] = []
    assert validate_analysis(analysis, tmp_path, 1, language="jvm", require_jvm_processing_chain=True)[
        "candidates"][0]["jvm_processing_chain"] == []


def test_only_unique_source_cited_compiled_descriptors_can_be_corrected():
    wrong = "p.Api.consume(Ljava/lang/Object;[B)V"
    item = {"method": wrong, "description": "Consume bytes", "citations": ["project/Api.java:4"]}
    measured = {"methods": [{"name": METHOD, "file": "Api.java", "line": 5, "covered": True}]}
    canonical, rows = resolve([item], measured, [], "project")
    assert canonical[0]["method"] == METHOD and canonical[0]["analysis_method"] == wrong
    assert rows[0]["status"] == "unique_compiled_declaration"
    for data, targets, chain in ((measured, [Target(function=METHOD)], [item]),
            ({"methods": [*measured["methods"], {"name": "p.Api.consume(I)V", "file": "Api.java"}]}, [], [item]),
            ({"methods": [{"name": METHOD, "file": "Other.java"}]}, [], [item]),
            (measured, [], [item, {**item, "method": METHOD}])):
        actual, resolutions = resolve(chain, data, targets, "project")
        assert actual[0]["method"] == wrong and resolutions[0]["status"] == "unresolved"


def _xml(covered):
    return ('<report><package name="p"><class name="p/Api"><method name="consume" desc="([B)V">'
            '<counter type="METHOD" missed="' + str(1 - covered) + '" covered="' + str(covered) + '"/>'
            '</method></class></package></report>')


def test_chain_proof_rejects_wrong_runtime_truncated_and_altered_probe(tmp_path):
    initial = tmp_path / "coverage-before.xml"
    initial.write_text(_xml(0))
    cfg = {"image": "sha256:engine", "runtime_sha256": "a" * 64, "campaign": str(tmp_path),
        "required_processing_chain": [{"method": METHOD, "description": "Consume input", "citations": ["Api.java:1"]}],
        "processing_chain_initial": {"path": str(initial), "xml_sha256": digest(initial), "runtime_sha256": "a" * 64}}
    assert not prove(cfg)["complete"]
    probe = tmp_path / "probes/input-1"
    probe.mkdir(parents=True)
    (probe / "input").write_bytes(b"actual input")
    (probe / "execution.log").write_bytes(b"actual execution")
    (probe / "coverage.xml").write_text(_xml(1))
    value = {"image": cfg["image"], "runtime_sha256": cfg["runtime_sha256"], "execution_complete": True,
        "input_sha256": digest(probe / "input"), "log_sha256": digest(probe / "execution.log"),
        "coverage": {"xml_sha256": digest(probe / "coverage.xml")}}
    for field, changed in (("runtime_sha256", "b" * 64), ("image", "another"), ("execution_complete", False),
                           ("input_sha256", "c" * 64), ("log_sha256", "d" * 64)):
        save(probe / "witness.json", {**value, field: changed})
        assert not prove(cfg)["complete"]
    save(probe / "witness.json", value)
    assert prove(cfg)["checks"][0]["evidence"]["kind"] == "input_probe"
    (probe / "coverage.xml").write_text(_xml(0))
    assert not prove(cfg)["complete"]
    initial.write_text(_xml(1))
    assert not prove(cfg)["complete"]
    cfg["processing_chain_initial"]["xml_sha256"] = digest(initial)
    assert prove(cfg)["checks"][0]["evidence"]["kind"] == "initial_coverage"
    cfg["processing_chain_initial"]["runtime_sha256"] = "b" * 64
    assert not prove(cfg)["complete"]


def test_review_cannot_approve_an_unexecuted_processing_step(tmp_path, monkeypatch):
    from fbv3.tools import server
    (tmp_path / "src").mkdir()
    (tmp_path / "out").mkdir()
    (tmp_path / "src/Api.java").write_text("package p; public class Api {}\n")
    initial = tmp_path / "coverage-before.xml"
    initial.write_text(_xml(0))
    cfg = {"image": "sha256:engine", "runtime_sha256": "a" * 64, "campaign": str(tmp_path),
        "required_processing_chain": [{"method": METHOD, "description": "Consume input", "citations": ["Api.java:1"]}],
        "processing_chain_initial": {"path": str(initial), "xml_sha256": digest(initial), "runtime_sha256": "a" * 64}}
    monkeypatch.setattr(server, "CTX", {"require_jvm_processing_chain_review": True, "jvm": cfg})
    monkeypatch.setattr(server, "_ws_root", lambda: tmp_path)
    monkeypatch.setattr(server, "_out", lambda: tmp_path / "out")
    submit = server.submit_jvm_review.__wrapped__
    assert not submit(True, "Source inspected", ["Api.java:1"], True, True)["ok"]
    assert not (tmp_path / "out/jvm-review.json").exists()
    initial.write_text(_xml(1))
    cfg["processing_chain_initial"]["xml_sha256"] = digest(initial)
    assert not submit(True, "Source inspected", ["Api.java:1"], True, False)["ok"]
    assert submit(True, "Actual input path executed", ["Api.java:1"], True, True)["ok"]


def test_interrupted_reviewer_retains_new_bound_processing_evidence(tmp_path):
    from types import SimpleNamespace
    from fbv3.jvm.evidence import bundle_manifest
    from fbv3.jvm.runner import Campaign
    from fbv3.provenance import source_fingerprint
    source, build, campaign, workspace = (tmp_path / name for name in ("source", "build", "campaign", "workspace"))
    for path in (source, build / "out", build / "harness", campaign, workspace):
        path.mkdir(parents=True)
    (source / "Api.java").write_text("package p; public class Api { public void consume(byte[] input) {} }\n")
    (build / "out/classes").write_bytes(b"immutable runtime identity")
    initial = campaign / "coverage-before.xml"
    initial.write_text(_xml(0))
    item = {"method": METHOD, "description": "Consume input", "citations": ["Api.java:1"]}
    runner = Campaign.__new__(Campaign)
    runner.source, runner.image, runner.deadline = source, "sha256:engine", None
    runner.task = SimpleNamespace(project="project", targets=[Target(function=METHOD)], agents=AgentsConfig(),
                                  directed=SimpleNamespace(fuzzer_memory_mb=512, fuzzer_cpus=1))
    runner.analysis = {"candidates": [{"function": METHOD, "jvm_processing_chain": [item]}]}
    runner.ws = SimpleNamespace(path=lambda name: workspace / name)
    recipe = {"harness_path": "ApiFuzzer.java"}
    runtime = {"image": runner.image, "recipe": recipe, "source_sha256": source_fingerprint(source),
               "files": bundle_manifest(build / "out")}
    runtime_sha = hashlib.sha256(json.dumps(runtime, sort_keys=True).encode()).hexdigest()
    measured = {"xml_sha256": digest(initial), "processing_chain_runtime_sha256": runtime_sha,
                "methods": [{"name": METHOD, "file": "Api.java", "line": 1, "covered": False}]}
    def interrupted(*args, **kwargs):
        visible = json.loads((workspace / "jvm-review.json").read_text())
        assert visible["processing_chain"]["complete"] is False
        index = json.loads((workspace / "jvm-review-index.json").read_text())
        assert index["processing_chain"]["not_observed"] == [METHOD]
        assert json.loads((workspace / visible["coverage"]["coverage_json"].removeprefix("/ws/")).read_text()) == measured
        cfg = kwargs["ctx"]["jvm"]
        probe = campaign / "probes/real-measurement"
        probe.mkdir(parents=True)
        (probe / "input").write_bytes(b"input")
        (probe / "execution.log").write_bytes(b"completed execution")
        (probe / "coverage.xml").write_text(_xml(1))
        save(probe / "witness.json", {"image": cfg["image"], "runtime_sha256": cfg["runtime_sha256"],
            "execution_complete": True, "input_sha256": digest(probe / "input"),
            "log_sha256": digest(probe / "execution.log"), "coverage": {"xml_sha256": digest(probe / "coverage.xml")}})
        raise RuntimeError("reviewer interrupted")
    runner.session = interrupted
    with pytest.raises(RuntimeError, match="reviewer interrupted"):
        runner.review(recipe, build, campaign, measured)
    receipt = json.loads((build / "processing-chain.json").read_text())
    assert receipt["complete"] and receipt["runtime_sha256"] == runtime_sha
    assert receipt["checks"][0]["evidence"]["kind"] == "input_probe"
    assert not (build / "review.json").exists()


@pytest.mark.docker
def test_actual_netty_blind_miss_and_complete_pipeline_have_different_execution_evidence(tmp_path):
    paths = [os.environ.get(key) for key in ("FBV3_TEST_JVM_CHAIN_BLIND_RUN", "FBV3_TEST_JVM_CHAIN_COMPLETE_RUN")]
    if not all(paths):
        pytest.skip("set the actual blind and complete Netty 4.2.21 runs")
    methods = ["io.netty.handler.codec.http.HttpObjectAggregator.<init>(I)V",
        "io.netty.handler.codec.http.HttpObjectAggregator.aggregate(Lio/netty/handler/codec/http/FullHttpMessage;Lio/netty/handler/codec/http/HttpContent;)V"]
    controls = []
    for location, expected in zip(paths, (False, True)):
        root = Path(location).resolve()
        result = json.loads((root / "result.json").read_text())
        assert result["source"]["source_commit"] == "6416031822ea659beb0a684b16f15680b9282c78"
        assert result["source"]["source_dirty"] is False
        runtime = json.loads((root / "lg/jvm/jvm-runtime.json").read_text())
        campaign = root / "shared/fuzz/jvm/1"
        measured = json.loads((campaign / "coverage-before.json").read_text())
        required = validate([{"method": method, "description": "Actual HTTP aggregation", "citations": [
            "codec-http/src/main/java/io/netty/handler/codec/http/HttpObjectAggregator.java:" + str(line)]}
            for method, line in zip(methods, (114, 219))], root / "source")
        runtime_sha = hashlib.sha256(json.dumps(runtime, sort_keys=True).encode()).hexdigest()
        cfg = {"image": runtime["image"], "campaign": str(campaign), "runtime_sha256": runtime_sha,
            "required_processing_chain": required,
            "processing_chain_initial": {"path": str(campaign / "coverage-before.xml"),
                                         "xml_sha256": measured["xml_sha256"], "runtime_sha256": runtime_sha}}
        receipt = prove(cfg)
        assert receipt["complete"] is expected
        controls.append({"run": str(root), "receipt": receipt})
    save(tmp_path / "control.json", controls)


@pytest.mark.docker
def test_actual_netty_varargs_analysis_is_resolved_from_unchanged_bytecode(tmp_path):
    location = os.environ.get("FBV3_TEST_JVM_CHAIN_BLIND_RUN")
    analysis_run = os.environ.get("FBV3_TEST_JVM_CHAIN_ANALYSIS_RUN")
    if not location or not analysis_run:
        pytest.skip("set the actual Netty runtime and source-analysis run")
    root = Path(location).resolve()
    source = json.loads((root / "results/source.json").read_text())
    assert source["source_commit"] == "6416031822ea659beb0a684b16f15680b9282c78" and not source["source_dirty"]
    recorded = json.loads((Path(analysis_run) / "results/program/analysis.json").read_text())
    assert recorded["source_version"]["source_commit"] == source["source_commit"]
    analysis = recorded["analysis"]
    targets = [Target(function="io.netty.handler.codec.http.HttpServerCodec.<init>()V")]
    original = [r for r in requirements(analysis, targets) if "EmbeddedChannel.writeInbound(" in r["method"]]
    assert len(original) == 1 and original[0]["method"].endswith("(Ljava/lang/Object;[Ljava/lang/Object;)Z")
    campaign = root / "shared/fuzz/jvm/1"
    measured = json.loads((campaign / "coverage-before.json").read_text())
    canonical, resolutions = resolve(original, measured, targets, "netty")
    assert canonical[0]["method"] == "io.netty.channel.embedded.EmbeddedChannel.writeInbound([Ljava/lang/Object;)Z"
    runtime = json.loads((root / "lg/jvm/jvm-runtime.json").read_text())
    runtime_sha = hashlib.sha256(json.dumps(runtime, sort_keys=True).encode()).hexdigest()
    cfg = {"image": runtime["image"], "campaign": str(campaign), "runtime_sha256": runtime_sha,
        "processing_chain_initial": {"path": str(campaign / "coverage-before.xml"),
                                     "xml_sha256": measured["xml_sha256"], "runtime_sha256": runtime_sha}}
    assert not prove({**cfg, "required_processing_chain": original})["complete"]
    receipt = prove({**cfg, "required_processing_chain": canonical})
    assert receipt["complete"]
    save(tmp_path / "control.json", {"resolutions": resolutions, "receipt": receipt})


@pytest.mark.docker
def test_actual_model_generated_netty_pipeline_has_complete_bound_probe_evidence(tmp_path):
    from fbv3.jvm.evidence import bundle_manifest
    from fbv3.jvm.runner import Campaign
    from fbv3.provenance import source_fingerprint
    location = os.environ.get("FBV3_TEST_JVM_CHAIN_ANALYSIS_RUN")
    if not location:
        pytest.skip("set the actual Netty processing-chain model run")
    root = Path(location).resolve()
    source = json.loads((root / "results/source.json").read_text())
    assert source["source_commit"] == "6416031822ea659beb0a684b16f15680b9282c78" and not source["source_dirty"]
    analysis = json.loads((root / "results/program/analysis.json").read_text())["analysis"]
    build, campaign = root / "builds/4", root / "shared/fuzz/jvm/4"
    runtime = json.loads((build / "runtime.json").read_text())
    assert runtime["files"] == bundle_manifest(build / "out")
    runtime["source_sha256"] = source_fingerprint(root / "source")
    runtime_sha = hashlib.sha256(json.dumps(runtime, sort_keys=True).encode()).hexdigest()
    initial = json.loads((build / "processing-chain-initial.json").read_text())
    assert initial["runtime_sha256"] == runtime_sha
    assert initial["execution_sha256"] == digest(campaign / "coverage-before.exec")
    measured = json.loads((campaign / "coverage-before.json").read_text())
    targets = [Target(function="io.netty.handler.codec.http.HttpServerCodec.<init>()V")]
    original = requirements(analysis, targets)
    assert len(original) == 10
    canonical, resolutions = resolve(original, measured, targets, "netty")
    cfg = {"image": runtime["image"], "campaign": str(campaign), "runtime_sha256": runtime_sha,
        "processing_chain_initial": {"path": str(campaign / "coverage-before.xml"), **initial}}
    rejected = prove({**cfg, "required_processing_chain": original})
    assert [c["requirement"]["method"] for c in rejected["checks"] if c["status"] != "covered"] == [
        "io.netty.channel.embedded.EmbeddedChannel.writeInbound(Ljava/lang/Object;[Ljava/lang/Object;)Z"]
    accepted = prove({**cfg, "required_processing_chain": canonical})
    assert accepted["complete"] and any(c["evidence"]["kind"] == "input_probe" for c in accepted["checks"])
    recorder = Campaign.__new__(Campaign)
    recorder.image = runtime["image"]
    recorded = recorder.record_processing_chain(tmp_path / "recorded", campaign,
        {"required_processing_chain": canonical, "processing_chain_resolution": resolutions,
         "processing_chain_initial": cfg["processing_chain_initial"]}, runtime_sha)
    assert recorded == accepted
    assert json.loads((tmp_path / "recorded/processing-chain.json").read_text()) == accepted
    save(tmp_path / "control.json", {"source_commit": source["source_commit"], "resolutions": resolutions,
                                    "original": rejected, "resolved": accepted})
