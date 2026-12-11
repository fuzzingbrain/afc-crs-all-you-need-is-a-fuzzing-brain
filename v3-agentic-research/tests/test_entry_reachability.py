from fbv3.fuzz.coverage import FunctionRow
from fbv3.harness.reachability import check_entry, feedback


def test_exact_and_qualified_symbols_need_execution():
    rows = [FunctionRow("codec::Decoder::parse(char const*)", "/src/decode.cc", 8, 20, 3)]
    assert check_entry(rows, "codec::Decoder::parse")["passed"]
    assert check_entry(rows, "parse")["passed"]
    assert not check_entry(rows, "decode")["passed"]
    rows[0].execution_count = 0
    assert "never executed" in feedback(check_entry(rows, "parse"))
    assert "coverage mapping" in feedback(check_entry(rows, "decode"))
    assert not check_entry(rows, "parse", error="export failed")["passed"]


def test_ambiguous_short_name_does_not_match_an_unrelated_entry():
    rows = [FunctionRow("one::parse(int)", "/src/one.cc", 1, 4, 0),
            FunctionRow("two::parse(int)", "/src/two.cc", 1, 4, 8)]
    assert not check_entry(rows, "parse")["passed"]
    assert "ambiguous" in check_entry(rows, "parse")["error"]
    assert not check_entry(rows, "one::parse")["passed"]
    assert check_entry(rows, "two::parse")["passed"]


def test_a_generated_driver_namesake_does_not_prove_the_library_entry():
    rows = [FunctionRow("parse", "/src/library/parser.c", 1, 4, 0),
            FunctionRow("parse", "/src/fuzz/driver.c", 8, 12, 200),
            FunctionRow("LLVMFuzzerTestOneInput", "/src/fuzz/driver.c", 14, 20, 200)]
    result = check_entry(rows, "parse", harness_files=["fuzz/driver.c"])
    assert not result["passed"] and len(result["matches"]) == 1
    assert result["matches"][0]["file"] == "/src/library/parser.c"
    assert not check_entry(rows, "LLVMFuzzerTestOneInput")["passed"]


def test_same_named_driver_and_library_files_preserve_the_actual_entry_gate():
    rows = [FunctionRow("parse", "/src/library/driver.c", 1, 4, 0),
            FunctionRow("parse", "/src/fuzz/driver.c", 8, 12, 200),
            FunctionRow("LLVMFuzzerTestOneInput", "/src/fuzz/driver.c", 14, 20, 200)]
    result = check_entry(rows, "parse", harness_files=["driver.c"])
    assert not result["passed"] and [r["file"] for r in result["matches"]] == ["/src/library/driver.c"]
    rows[0].execution_count = 1
    assert check_entry(rows, "parse", harness_files=["driver.c"])["passed"]
    ambiguous = check_entry(rows[:2], "parse", harness_files=["driver.c"])
    assert not ambiguous["passed"] and "ambiguous harness source" in ambiguous["error"]


def test_qualified_cpp_overload_family_can_be_reached_by_one_overload():
    rows = [FunctionRow("pugi::xml_document::load(std::istream&, unsigned int)", "/src/pugixml.cpp", 1, 4, 3),
            FunctionRow("pugi::xml_document::load(std::wistream&, unsigned int)", "/src/pugixml.cpp", 8, 12, 0)]
    result = check_entry(rows, "pugi::xml_document::load")
    assert result["passed"] and len(result["matches"]) == 2
    assert not check_entry(rows, "load")["passed"]
    assert not check_entry(rows, rows[1].name)["passed"]
    rows.append(FunctionRow("other::xml_document::load(int)", "/src/other.cpp", 1, 2, 1))
    assert not check_entry(rows, "load")["passed"]
    assert check_entry(rows, "pugi::xml_document::load")["passed"]


def test_one_off_preserves_existing_corpus(tmp_path):
    from fbv3.harness.integrate import _OneOff
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    (corpus / "seed").write_bytes(b"valid input")
    probe = _OneOff("image", tmp_path, corpus_dir=corpus)
    probe.cleanup()
    assert (corpus / "seed").read_bytes() == b"valid input"
    assert not probe.prof.exists()
