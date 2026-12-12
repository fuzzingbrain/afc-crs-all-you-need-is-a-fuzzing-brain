import hashlib
import json
import os
from pathlib import Path

import pytest

from fbv3.config import Target
from fbv3.jvm.evidence import digest, save
from fbv3.jvm.processing_chain import prove, requirements, validate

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
