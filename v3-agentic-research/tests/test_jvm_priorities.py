import json
import os
from pathlib import Path

import pytest

from fbv3.jvm.priorities import analysis_queue, rank_methods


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
