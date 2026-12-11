from fbv3.fuzz.coverage import FunctionRow, exploration_evidence, write_index
from fbv3.fuzz.coverage_source import SourceExpressions


def test_exact_short_circuit_expressions_and_macro_files_keep_measured_facts(tmp_path):
    (tmp_path / "parse.c").write_text("if (token->start != -1 && token->end == -1) {}\n")
    (tmp_path / "guard.h").write_text("#define CHECK(x) ((x) > 0)\n")
    row = FunctionRow("parse", "/src/parse.c", 1, 1, 10, branches_total=4, branches_covered=3,
        uncovered_branches=((1, 5, 1, 23, 1),), expansions_measured=True,
        expanded_branches_total=2, expanded_branches_covered=1,
        uncovered_expanded_branches=(("/src/guard.h",1,19,1,26,0,"parse",1,0),))
    original = exploration_evidence(row)
    result = SourceExpressions(tmp_path).annotate(original, row.file)
    assert result["uncovered_branches"] == [{"start":[1,5], "end":[1,23], "side":"false",
        "source_expression":"token->start != -1", "source_expression_complete":True}]
    macro, = result["expanded_coverage"]["uncovered_branches"]
    assert macro["source_expression"] == "(x) > 0" and macro["file_id"] == 1
    assert "source_expression" not in original["uncovered_branches"][0]
    assert result["branches_covered"] == 3 and result["expanded_coverage"]["branches_covered"] == 1


def test_llvm_byte_columns_preserve_utf8_crlf_and_multiline_conditions(tmp_path):
    (tmp_path / "a.c").write_bytes('/* 界 */ if (first &&\r\n    second) {}\r\n'.encode())
    reader = SourceExpressions(tmp_path)
    assert reader.expression('/ws/src/a.c', [1,15], [2,11]) == {
        "source_expression":"first &&\r\n    second", "source_expression_complete":True}
    assert not reader.expression('a.c', [1,5], [1,6])  # Inside one UTF-8 character.
    assert not reader.expression('a.c', [1,999], [2,11])
    assert not reader.expression('a.c', [2,11], [1,15])


def test_source_expressions_do_not_read_outside_the_source_tree(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    secret = tmp_path / "outside.c"
    secret.write_text("outside text\n")
    (source / "linked.c").symlink_to(secret)
    reader = SourceExpressions(source)
    for path in ('../outside.c', str(secret), '/src/../outside.c', '/src/linked.c', '/etc/passwd'):
        assert reader.expression(path, [1,1], [1,5]) == {}


def test_long_expressions_are_marked_incomplete_and_file_reads_are_bounded(tmp_path, monkeypatch):
    from fbv3.fuzz import coverage_source
    (tmp_path / "a.c").write_text("x" * 500 + "\n")
    reader = SourceExpressions(tmp_path)
    assert reader.expression('a.c',[1,1],[1,501]) == {
        "source_expression":"x" * 400, "source_expression_complete":False}
    monkeypatch.setattr(coverage_source, 'MAX_SOURCE_BYTES', 128)
    assert SourceExpressions(tmp_path).expression('a.c',[1,1],[1,5]) == {}


def test_saved_frontier_exposes_the_measured_expression_without_reexport(tmp_path, monkeypatch):
    from fbv3.tools import server
    from fbv3.fuzz import coverage
    source = tmp_path / "src"
    source.mkdir()
    (source / "a.c").write_text("int parse(int x) { return x > 0; }\n")
    row = FunctionRow('parse','/src/a.c',1,1,10,branches_total=2,branches_covered=1,
                      uncovered_branches=((1,27,1,32,0),))
    index = tmp_path / "index.json"
    write_index([row],index)
    monkeypatch.setattr(server,'CTX',{'ws_root':str(tmp_path),'coverage_bin':'bin','union_corpus':'corpus',
        'function_index':str(index),'function_index_source':'coverage'})
    monkeypatch.setattr(coverage,'collect_functions',lambda *a,**k: (_ for _ in ()).throw(AssertionError('re-exported')))
    partial, = server.coverage_frontier.__wrapped__()['partial_functions']
    branch, = partial['uncovered_branches']
    assert branch['source_expression'] == 'x > 0' and branch['side'] == 'true'
