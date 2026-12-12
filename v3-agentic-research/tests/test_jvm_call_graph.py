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


def test_kotlin_inline_calls_use_debug_caller_lines_and_keep_bytecode_coordinates(tmp_path):
    (tmp_path / "A.kt").write_text("// source\n" * 100)
    (tmp_path / "B.kt").write_text("// source\n" * 3)
    smap = ("SMAP\nA.kt\nKotlin\n*S Kotlin\n*F\n+ 1 A.kt\np/A\n+ 2 B.kt\np/B\n"
            "*L\n1#1,100:1\n1#2,3:101\n*S KotlinDebug\n*F\n+ 1 A.kt\np/A\n"
            "*L\n10#1:101,3\n*E\n")
    names = ["p.A.run()V", "p.B.sink()V"]
    rows = [record("C", "p/A", "java/lang/Object", ""), record("C", "p/B", "java/lang/Object", ""),
        record("S", "p/A", "A.kt", smap), record("M", "p/A.run()V", 10, 104, 1, "10,101,102,103,104"),
        record("M", "p/B.sink()V", 1, 3, 1, "1,3"),
        record("E", "p/A.run()V", "p/B.sink()V", 102, 184),
        record("E", "p/A.run()V", "p/B.sink()V", 104, 184),
        record("D", "p/A.run()V", "p/Bootstrap.run()V", 103), record("Z", 2, 200, 9)]
    measured = {"methods": [{"name": names[0], "file": "A.kt", "line": 10, "covered": True},
                             {"name": names[1], "file": "B.kt", "line": 1, "covered": True}]}
    graph = build_graph("\n".join(rows), measured, "a" * 64, "project", source_root=tmp_path)
    assert graph["methods"][names[0]]["line"] == graph["methods"][names[0]]["end_line"] == 10
    assert graph["methods"][names[0]]["bytecode_line_range"] == [10, 104]
    assert graph["edges"] == [{"caller": names[0], "callee": names[1],
        "callsite": "project/A.kt:10", "source": "bytecode", "bytecode_line": 102}]
    assert graph["dynamic_calls"][0]["line"] == 10 and graph["dynamic_calls"][0]["bytecode_line"] == 103
    assert graph["source_mapping"]["remapped_lines"] == 3
    assert graph["source_mapping"]["omitted_callsites"] == 1


def test_java_debug_lines_outside_the_source_are_not_indexed(tmp_path):
    (tmp_path / "C.java").write_text("class C {}\n")
    name = "p.C.run()V"
    text = "\n".join([record("M", "p/C.run()V", 9, 10, 1, "9,10"), record("Z", 1, 10, 1)])
    measured = {"methods": [{"name": name, "file": "C.java", "line": 9, "covered": True}]}
    assert name in build_graph(text, measured, "a" * 64, "project")["methods"]
    checked = build_graph(text, measured, "a" * 64, "project", source_root=tmp_path)
    assert not checked["methods"] and checked["source_mapping"]["omitted_methods"] == 1
