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


def test_one_off_preserves_existing_corpus(tmp_path):
    from fbv3.harness.integrate import _OneOff
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    (corpus / "seed").write_bytes(b"valid input")
    probe = _OneOff("image", tmp_path, corpus_dir=corpus)
    probe.cleanup()
    assert (corpus / "seed").read_bytes() == b"valid input"
    assert not probe.prof.exists()
