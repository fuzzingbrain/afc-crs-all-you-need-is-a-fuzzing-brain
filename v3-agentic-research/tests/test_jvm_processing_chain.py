import hashlib
import json
import os
from pathlib import Path

import pytest

from fbv3.config import AgentsConfig, Target
from fbv3.jvm.evidence import digest, save
from fbv3.jvm.processing_chain import prove, requirements, resolve

METHOD = "p.Api.consume([B)V"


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
    runner.targets = [Target(function=METHOD)]
    runner.task = SimpleNamespace(project="project", agents=AgentsConfig(),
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
