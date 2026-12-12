import json
import hashlib
import os
import time
from pathlib import Path

import pytest

from fbv3.jvm.priorities import analysis_queue, processing_metrics, rank_methods, source_context


def test_compiled_paths_prioritize_exact_api_and_reached_callees():
    selected = "p.Api.read([B)V"
    ordinary = "p.Api.read(I)V"
    direct = "p.Parser.decode([B)V"
    possible = "p.Other.decode([B)V"
    initializer = "p.A.<clinit>()V"
    rows = [{"name": name, "file": name.partition("(")[0].rsplit(".", 1)[0] + ".java", "line": 1,
             "covered": name != possible} for name in (initializer, ordinary, possible, direct, selected)]
    graph = {"methods": {row["name"]: {} for row in rows}, "edges": [
        {"caller": selected, "callee": direct, "source": "bytecode"},
        {"caller": selected, "callee": possible, "source": "virtual_dispatch_candidate"},
        {"caller": direct, "callee": selected, "source": "bytecode"}]}
    queue = analysis_queue(rows, [selected], graph)
    assert [row["method"]["name"] for row in queue[:3]] == [selected, direct, possible]
    assert queue[1]["priority"]["compiled_path"] == {"cost": 1, "hops": 1,
        "predecessor": selected, "edge_kind": "bytecode"}
    assert queue[2]["priority"]["category"] == "candidate_callee"
    assert queue[2]["priority"]["compiled_path"]["cost"] == 2
    assert {row["method"]["name"] for row in queue} == {row["name"] for row in rows}
    assert rank_methods(rows, ["unknown"], graph) == rank_methods(rows, ["unknown"])


def test_verified_processing_callbacks_precede_constructor_scaffolding():
    selected, setup, callback, child = "p.Api.<init>()V", "p.Config.set(I)V", "p.Decoder.decode([B)V", "p.Decoder.read()V"
    rows = [{"name": name, "file": "Api.java", "line": index, "covered": name in (selected, setup)}
            for index, name in enumerate((selected, setup, callback, child), 1)]
    graph = {"methods": {row["name"]: {} for row in rows}, "edges": [
        {"caller": selected, "callee": setup, "source": "bytecode"},
        {"caller": callback, "callee": child, "source": "bytecode"}]}
    step = {"requirement": {"method": callback, "description": "Decode input", "citations": ["Api.java:3"]},
            "status": "covered", "evidence": {"kind": "input_probe", "input_sha256": "a" * 64}}
    queue = analysis_queue(rows, [selected], graph, processing_chain=[step])
    assert [row["method"]["name"] for row in queue[:2]] == [selected, callback]
    assert queue[1]["priority"]["category"] == "required_processing_step"
    assert queue[1]["priority"]["measured_covered"] is False
    assert queue[1]["priority"]["processing_chain"]["observed_covered"] is True
    assert next(row for row in queue if row["method"]["name"] == child)["priority"]["compiled_path"]["predecessor"] == callback
    assert rank_methods(rows, [selected], processing_chain=[step])[1]["name"] == callback
    assert analysis_queue(rows, [selected], graph, processing_chain=[{**step, "status": "not_observed"}]) == analysis_queue(rows, [selected], graph)


def test_source_context_uses_matching_compiled_ranges_and_keeps_trace_claims_separate():
    method = {"name": "p.Parser.decode([B)V", "file": "Parser.java", "line": 12, "covered": True}
    indexed = {"file": "project/Parser.java", "line": 12, "end_line": 97}
    def step(name, status="covered"):
        return {"requirement": {"method": name, "description": name, "citations": ["project/Parser.java:12"]},
                "status": status, "evidence": {"kind": "input_probe", "input_sha256": "a" * 64}}
    chain = [step("p.Api.read([B)V"), step("p.Unobserved.run()V", "not_observed"),
             step(method["name"]), step("p.Dispatch.accept()V"), step("p.End.finish()V")]
    value = source_context(method, "project", indexed, chain)
    assert (value["start_line"], value["end_line"]) == (12, 97)
    assert value["source_range_evidence"] == "compiled_line_table"
    assert [row["method"] for row in value["processing_context"]["steps"]] == [
        "p.Api.read([B)V", method["name"], "p.Dispatch.accept()V"]
    assert value["processing_context"]["ordering"] == "source_selected_requirements_not_an_execution_trace"
    for invalid in ({**indexed, "file": "other/Parser.java"}, {**indexed, "end_line": 2},
                    {**indexed, "line": True}):
        assert source_context(method, "project", invalid) == {"start_line": 12, "end_line": 12}


def test_processing_complexity_comes_from_bound_xml_and_keeps_selected_entry_first(tmp_path):
    entry, wrapper, parser = "p.Api.<init>()V", "p.Api.accept()V", "p.Api.decode()V"
    rows = [{"name": name, "file": "Api.java", "line": line, "covered": True}
            for line, name in enumerate((entry, wrapper, parser), 1)]
    chain = [{"requirement": {"method": row["name"], "description": "Process input", "citations": ["Api.java:1"]},
              "status": "covered", "evidence": {"kind": "initial_coverage"}} for row in rows]
    xml = tmp_path / "coverage.xml"
    xml.write_text('<report><package name="p"><class name="p/Api">'
        '<method name="&lt;init&gt;" desc="()V" line="1"/>'
        '<method name="accept" desc="()V" line="2"><counter type="BRANCH" covered="3" missed="1"/></method>'
        '<method name="decode" desc="()V" line="3"><counter type="BRANCH" covered="47" missed="21"/></method>'
        '</class></package></report>')
    measured = {"xml_sha256": hashlib.sha256(xml.read_bytes()).hexdigest(), "methods": rows}
    metrics = processing_metrics(xml, measured, chain)
    assert metrics[parser]["branches_total"] == 68
    ordered = analysis_queue(rows, [entry], processing_chain=chain, metrics=metrics)
    assert [item["method"]["name"] for item in ordered] == [entry, parser, wrapper]
    assert ordered[1]["priority"]["processing_chain"]["position"] == 3
    assert ordered[1]["priority"]["measured_branches"]["xml_sha256"] == measured["xml_sha256"]
    assert analysis_queue(rows, [entry], processing_chain=chain, metrics={parser: metrics[parser]}) == \
           analysis_queue(rows, [entry], processing_chain=chain)
    assert not processing_metrics(xml, {**measured, "xml_sha256": "0" * 64}, chain)
    assert not processing_metrics(xml, {**measured, "methods": [{**row, "line": 9} for row in rows]}, chain)
    xml.write_text(xml.read_text().replace('</class>', '<method name="decode" desc="()V" line="3"/></class>'))
    assert not processing_metrics(xml, {**measured, "xml_sha256": hashlib.sha256(xml.read_bytes()).hexdigest()}, chain)


def test_real_netty_processing_queue_uses_measured_branch_gaps(tmp_path):
    location = os.environ.get("FBV3_TEST_JVM_COMPLEXITY_RUN")
    if not location:
        pytest.skip("set the completed real Netty numeric-property hunt")
    root = Path(location).resolve()
    source = json.loads((root / "results/source.json").read_text())
    assert source["source_commit"] == "6416031822ea659beb0a684b16f15680b9282c78" and not source["source_dirty"]
    runtime = json.loads((root / "lg/jvm/jvm-runtime.json").read_text())
    runtime_sha = hashlib.sha256(json.dumps(runtime, sort_keys=True).encode()).hexdigest()
    chain = json.loads((root / "lg/jvm/processing-chain.json").read_text())
    graph = json.loads((root / "results/jvm-call-graph.json").read_text())
    assert chain["complete"] and chain["runtime_sha256"] == graph["runtime_sha256"] == runtime_sha
    build = json.loads((root / "lg/jvm/campaign.json").read_text())["build"]
    campaign = root / "shared/fuzz/jvm" / str(build)
    measured = json.loads((campaign / "coverage-before.json").read_text())
    entries = ["io.netty.handler.codec.http.HttpServerCodec.<init>()V"]
    metrics = processing_metrics(campaign / "coverage-before.xml", measured, chain["checks"])
    previous = analysis_queue(measured["methods"], entries, graph, processing_chain=chain["checks"])
    updated = analysis_queue(measured["methods"], entries, graph, processing_chain=chain["checks"], metrics=metrics)
    old, new = ([item["method"]["name"] for item in queue] for queue in (previous, updated))
    decoder = "io.netty.handler.codec.http.HttpObjectDecoder.decode(Lio/netty/channel/ChannelHandlerContext;Lio/netty/buffer/ByteBuf;Ljava/util/List;)V"
    assert len(old) == len(new) == len(set(new)) == len(measured["methods"])
    assert new[:2] == [entries[0], decoder]
    assert metrics[decoder]["branches_missed"] == 21
    assert {row["requirement"]["method"] for row in chain["checks"]} == set(new[:len(chain["checks"])])
    (tmp_path / "control.json").write_text(json.dumps({"source": source, "runtime_sha256": runtime_sha,
        "methods": len(new), "coverage_xml_sha256": measured["xml_sha256"],
        "ranks": {name: {"before": old.index(name) + 1, "after": new.index(name) + 1, **value}
                  for name, value in metrics.items()}, "first": updated[:len(chain["checks"])]}, indent=2) + "\n")


def test_actual_netty_finder_context_contains_decoder_range_and_adjacent_components(tmp_path):
    location = os.environ.get("FBV3_TEST_JVM_PROCESSING_PRIORITY_RUN")
    if not location:
        pytest.skip("set an actual accepted Netty processing-chain run")
    root = Path(location).resolve()
    graph = json.loads((root / "results/jvm-call-graph.json").read_text())
    chain = json.loads((root / "lg/jvm/processing-chain.json").read_text())
    runtime = json.loads((root / "lg/jvm/jvm-runtime.json").read_text())
    assert graph["runtime_sha256"] == chain["runtime_sha256"] == hashlib.sha256(
        json.dumps(runtime, sort_keys=True).encode()).hexdigest()
    build = json.loads((root / "lg/jvm/campaign.json").read_text())["build"]
    measured = json.loads((root / "shared/fuzz/jvm" / str(build) / "coverage-before.json").read_text())
    name = "io.netty.handler.codec.http.HttpObjectDecoder.decode(Lio/netty/channel/ChannelHandlerContext;Lio/netty/buffer/ByteBuf;Ljava/util/List;)V"
    method = next(row for row in measured["methods"] if row["name"] == name)
    context = source_context(method, "netty", graph["methods"][name], chain["checks"])
    assert context["end_line"] > context["start_line"] + 100
    lines = (root / "source" / method["file"]).read_text().splitlines()
    assert "ByteBuf" in "\n".join(lines[context["start_line"] - 3:context["start_line"]])
    neighbors = context["processing_context"]["steps"]
    assert "HttpServerRequestDecoder.decode" in neighbors[0]["method"]
    assert neighbors[1]["method"] == name and "MessageAggregator.decode" in neighbors[2]["method"]
    (tmp_path / "control.json").write_text(json.dumps({"runtime_sha256": graph["runtime_sha256"],
        "source": json.loads((root / "results/source.json").read_text()), "method": name,
        "previous_range": [method["line"], method["line"]], "context": context}, indent=2) + "\n")


@pytest.mark.docker
def test_actual_netty_queue_prioritizes_verified_input_processing_over_configuration(tmp_path):
    from fbv3.jvm.runner import rank_frontier
    location = os.environ.get("FBV3_TEST_JVM_PROCESSING_PRIORITY_RUN")
    if not location:
        pytest.skip("set the actual accepted Netty processing-chain run")
    root = Path(location).resolve()
    source = json.loads((root / "results/source.json").read_text())
    assert source["source_commit"] == "6416031822ea659beb0a684b16f15680b9282c78" and not source["source_dirty"]
    runtime = json.loads((root / "lg/jvm/jvm-runtime.json").read_text())
    runtime_sha = hashlib.sha256(json.dumps(runtime, sort_keys=True).encode()).hexdigest()
    chain = json.loads((root / "lg/jvm/processing-chain.json").read_text())
    graph = json.loads((root / "results/jvm-call-graph.json").read_text())
    assert chain["complete"] and chain["runtime_sha256"] == graph["runtime_sha256"] == runtime_sha
    build = json.loads((root / "lg/jvm/campaign.json").read_text())["build"]
    measured = json.loads((root / "shared/fuzz/jvm" / str(build) / "coverage-before.json").read_text())
    entries = ["io.netty.handler.codec.http.HttpServerCodec.<init>()V"]
    previous = analysis_queue(measured["methods"], entries, graph)
    started = time.monotonic()
    updated = analysis_queue(measured["methods"], entries, graph, processing_chain=chain["checks"])
    elapsed = time.monotonic() - started
    old, new = ([item["method"]["name"] for item in queue] for queue in (previous, updated))
    assert len(old) == len(new) == len(set(new)) == len(measured["methods"])
    required = [check["requirement"]["method"] for check in chain["checks"]]
    assert new[:len(required)] == required
    decoder = "io.netty.handler.codec.http.HttpObjectDecoder.decode(Lio/netty/channel/ChannelHandlerContext;Lio/netty/buffer/ByteBuf;Ljava/util/List;)V"
    aggregator = "io.netty.handler.codec.http.HttpObjectAggregator.aggregate(Lio/netty/handler/codec/http/FullHttpMessage;Lio/netty/handler/codec/http/HttpContent;)V"
    setup = "io.netty.handler.codec.http.HttpDecoderConfig.<init>()V"
    assert new.index(decoder) < new.index(aggregator) < new.index(setup)
    assert all(new.index(name) < old.index(name) for name in (decoder, aggregator))
    before_frontier = rank_frontier(measured, "netty", entries, graph)
    after_frontier = rank_frontier(measured, "netty", [*entries, *required], graph)
    assert {(row["file"], row["line"]) for row in before_frontier} == {(row["file"], row["line"]) for row in after_frontier}
    frontier_ranks = {}
    for file in ("HttpObjectDecoder.java", "HttpObjectAggregator.java", "ByteToMessageDecoder.java"):
        ranks = {label: next(index for index, row in enumerate(frontier, 1) if row["file"].endswith("/" + file))
                 for label, frontier in (("before", before_frontier), ("after", after_frontier))}
        assert ranks["before"] > 100 and ranks["after"] <= 100
        frontier_ranks[file] = ranks
    (tmp_path / "control.json").write_text(json.dumps({"source": source, "runtime_sha256": runtime_sha,
        "methods": len(new), "elapsed_seconds": elapsed, "first": updated[:12], "frontier_ranks": frontier_ranks,
        "ranks": {name: {"before": old.index(name) + 1, "after": new.index(name) + 1}
                  for name in (decoder, aggregator, setup)}}, indent=2) + "\n")


def test_retained_snakeyaml_queue_reaches_parser_before_unrelated_initializers(tmp_path):
    location = os.environ.get("FBV3_TEST_JVM_PRIORITY_RUN")
    if not location:
        pytest.skip("set a retained unchanged blind SnakeYAML run")
    root = Path(location).resolve()
    result = json.loads((root / "result.json").read_text())
    assert result["source"]["source_commit"] == "7f5106920d7754ecab734725ba577083e55c7204"
    assert result["source"]["source_dirty"] is False
    graph = json.loads((root / "results/jvm-call-graph.json").read_text())
    measured = json.loads((root / "results/jvm.json").read_text())["before"]
    selected = "org.yaml.snakeyaml.Yaml.load(Ljava/lang/String;)Ljava/lang/Object;"
    decoder = "org.yaml.snakeyaml.Yaml.loadFromReader(Lorg/yaml/snakeyaml/reader/StreamReader;Ljava/lang/Class;)Ljava/lang/Object;"
    initializer = "org.yaml.snakeyaml.DumperOptions.<init>()V"
    queue = analysis_queue(measured["methods"], [selected], graph)
    names = [row["method"]["name"] for row in queue]
    assert len(names) == len(set(names)) == len(measured["methods"])
    assert names[0] == selected and names.index(decoder) < names.index(initializer)
    assert next(row for row in queue if row["method"]["name"] == decoder)["priority"]["compiled_path"]["predecessor"] == selected
    assert sum("compiled_path" in row["priority"] for row in queue) > 100
    (tmp_path / "result.json").write_text(json.dumps({"source": result["source"],
        "runtime_sha256": graph["runtime_sha256"], "methods": len(queue), "first": queue[:20],
        "decoder_rank": names.index(decoder) + 1, "initializer_rank": names.index(initializer) + 1}, indent=2) + "\n")
