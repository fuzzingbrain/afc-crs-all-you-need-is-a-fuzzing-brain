import base64

from fbv3.jvm.call_graph import build_graph, query


def record(kind, *values):
    return "\t".join([kind, *(base64.b64encode(str(value).encode()).decode() for value in values)])


def test_compiled_graph_resolves_interface_candidates_and_keeps_descriptors():
    names = ["p.Caller.run(Lp/Api;)V", "p.Impl.read([B)I", "p.Impl.read(I)I", "p.Caller.lambda$run$0()V"]
    rows = [record("C", "p/Caller", "java/lang/Object", ""), record("C", "p/Api", "java/lang/Object", ""),
        record("C", "p/Impl", "java/lang/Object", "p/Api")]
    rows += [record("M", name.replace("p.", "p/", 1), 10, 20, 1) for name in names]
    rows += [record("E", "p/Caller.run(Lp/Api;)V", "p/Api.read([B)I", 12, 185),
        record("L", "p/Caller.run(Lp/Api;)V", "p/Caller.lambda$run$0()V", 13, 6), record("Z", 3, 200, 8)]
    measured = {"methods": [{"name": name, "file": name.split(".")[1].split("(")[0] + ".java", "line": 10, "covered": True} for name in names]}
    graph = build_graph("\n".join(rows), measured, "a" * 64, "project")
    result = query(graph, names[0])
    assert result["ok"] and result["runtime_sha256"] == "a" * 64
    assert {(row["callee"], row["source"]) for row in result["edges"]} == {
        (names[1], "virtual_dispatch_candidate"), (names[3], "lambda_handle")}
    assert query(graph, "p.Impl.read")["ok"] is False
    assert query(graph, names[1], direction="callers")["edges"] == [result["edges"][0]]
