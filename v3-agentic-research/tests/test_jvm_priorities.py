from fbv3.core.jvm.priorities import analysis_queue, source_context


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
    assert analysis_queue(rows, ["unknown"], graph) == analysis_queue(rows, ["unknown"])


def test_source_context_uses_only_a_matching_compiled_range():
    method = {"name": "p.Parser.decode([B)V", "file": "Parser.java", "line": 12, "covered": True}
    indexed = {"file": "Parser.java", "line": 12, "end_line": 97}
    assert source_context(method, indexed) == {"start_line": 12, "end_line": 97,
                                               "source_range_evidence": "compiled_line_table"}
    for invalid in (None, {**indexed, "file": "other/Parser.java"}, {**indexed, "end_line": 2}, {**indexed, "line": True}):
        assert source_context(method, invalid) == {"start_line": 12, "end_line": 12}
