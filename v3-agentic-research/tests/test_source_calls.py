from fbv3.core.fuzz.coverage import FunctionRow
from fbv3.core.fuzz.source_calls import SourceCalls, identity


def test_reverse_candidates_preserve_callsite_lines_and_ignore_non_code():
    text = '''int sink() { return 0; }
int parse() {
  // sink();
  /* sink(); */
  const char *s = "sink()";
  const char *raw = R"tag(sink(); "quote")tag";
  return sink();
}
int entry() { return parse(); }
'''.encode()
    rows = [FunctionRow("sink", "/src/a.cc", 1, 1, 0),
            FunctionRow("parse", "/src/a.cc", 2, 8, 1),
            FunctionRow("entry", "/src/a.cc", 9, 9, 1)]
    reads = []
    def source(name, limit):
        reads.append(name)
        return text[:limit]
    graph = SourceCalls(rows, source)
    graph.scan_all()
    sink, parse, entry = map(identity, rows)
    assert graph.reverse[sink] == [(parse, sink, 7)]
    assert graph.reverse[parse] == [(entry, parse, 9)]
    assert list(graph.neighbors(sink, "callers")) == [((parse, sink, 7), parse)]
    assert reads == ["/src/a.cc"] and not graph.truncated


def test_overloads_keep_their_identity_without_treating_definitions_as_calls():
    text = b"int parse(int n) { return n; }\nint parse(char *s) { return parse(1); }\n"
    rows = [FunctionRow("parse(int)", "/src/a.cc", 1, 1, 0),
            FunctionRow("parse(char*)", "/src/a.cc", 2, 2, 1)]
    graph = SourceCalls(rows, lambda name, limit: text[:limit])
    graph.scan_all()
    first, second = map(identity, rows)
    assert graph.forward[first] == []
    # Source-only resolution cannot exclude the current overload as a candidate.
    assert graph.forward[second] == [(second, first, 2), (second, second, 2)]


def test_direct_recursion_keeps_its_actual_callsite_without_a_definition_edge():
    text = b"int descend(int n) {\n  return n ? descend(n - 1) : 0;\n}\n"
    row = FunctionRow("descend", "/src/a.c", 1, 3, 1)
    graph = SourceCalls([row], lambda name, limit: text[:limit])
    key = identity(row)
    graph.scan_all()
    assert graph.forward[key] == graph.reverse[key] == [(key, key, 2)]
    assert list(graph.neighbors(key, "callers")) == [((key, key, 2), key)]


def test_source_and_function_limits_are_reported(monkeypatch):
    from fbv3.core.fuzz import source_calls
    monkeypatch.setattr(source_calls, "MAX_SOURCE_BYTES", 40)
    monkeypatch.setattr(source_calls, "MAX_FILE_BYTES", 20)
    monkeypatch.setattr(source_calls, "MAX_FUNCTIONS", 2)
    rows = [FunctionRow("f" + str(i), "/src/" + str(i) + ".c", 1, 1, 0) for i in range(4)]
    graph = SourceCalls(rows, lambda name, limit: b"x" * limit)
    graph.scan_all()
    assert graph.truncated and len(graph.scanned) == 2 and graph.bytes_read == 40


def test_missing_source_is_an_explicit_incomplete_result():
    row = FunctionRow("parse", "/src/missing.c", 1, 2, 0)
    def absent(name, limit):
        raise FileNotFoundError(name)
    graph = SourceCalls([row], absent)
    graph.scan(identity(row))
    assert graph.truncated and graph.unavailable_files == {row.file}
