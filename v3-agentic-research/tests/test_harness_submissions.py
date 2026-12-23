"""Every harness submission is checked at once, inside the session that made it."""

import json

import pytest

from fbv3.harness.adversarial_probing import checks
from fbv3.agent.tools import server

GOOD = ("#include <stdint.h>\n#include <stddef.h>\n#include \"api.h\"\n"
        "int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) { api_parse(data, size); return 0; }\n")


@pytest.fixture()
def out(tmp_path, monkeypatch):
    session = tmp_path / "sessions/s1"
    session.mkdir(parents=True)
    (tmp_path / "src").mkdir()
    (tmp_path / "src/api.c").write_text("line\n" * 20)
    monkeypatch.setattr(server, "CTX", {
        "ws_root": str(tmp_path), "session_dir": str(session), "session_id": "s1", "role": "harness", "language": "c",
        "sanitizers": ["address"], "harness": "parse", "harness_path": "fbv3_parse.c", "draft": "/ws/drafts/parse/fbv3_parse.c",
        "entry_functions": ["api_parse"], "submission_gaps": [], "version": 1,
        "version_sources": ["/ws/builds/parse/v1/fbv3_parse.c"]})
    for name in ("builds/parse/v1", "drafts/parse"):
        (tmp_path / name).mkdir(parents=True)
        (tmp_path / name / "fbv3_parse.c").write_text(GOOD)
    monkeypatch.setattr(server, "_sdir", lambda: session)
    return session / "out"


def submit_code(source, notes=""):
    draft = server._to_host(server.CTX["draft"])
    draft.write_text(source)
    return server.submit_harness_code(notes)


def test_an_api_report_is_fixed_in_the_same_session(out):
    report = {"api_parse": {c.id: {"claim": "none: no state", "evidence": ["api.c:3"]} for c in checks.P2["native"]}}
    missing = {"api_parse": {k: v for k, v in report["api_parse"].items() if k != "P2.7"}}
    rejected = server.submit_api_report(missing)
    assert not rejected["ok"] and rejected["missing"] == {"api_parse": ["P2.7"]}
    assert not (out / "api_report.json").exists()
    assert server.submit_api_report({"api_parse": {"P2.7": report["api_parse"]["P2.7"]}})["ok"], "accepted items are kept"
    assert json.loads((out / "api_report.json").read_text()) == report


def test_harness_code_is_checked_on_submission(out):
    rejected = submit_code(GOOD + "int main(void) { return 0; }\n")
    assert not rejected["ok"] and "main()" in rejected["findings"][0]["message"]
    assert "empty" in submit_code(" ")["error"] and not (out / "harness_code.json").exists()
    assert submit_code(GOOD, "links nothing extra")["ok"]
    saved = json.loads((out / "harness_code.json").read_text())
    assert saved["code"] == GOOD and saved["path"] == "fbv3_parse.c" and saved["harness"] == "parse"


def test_the_draft_must_be_a_file_of_the_workspace(out, tmp_path):
    draft = server._to_host(server.CTX["draft"])
    draft.unlink()
    assert "cannot read" in server.submit_harness_code()["error"], "nothing was written yet"
    outside = tmp_path.parent / "outside.c"
    outside.write_text(GOOD)
    draft.symlink_to(outside)
    assert "cannot read" in server.submit_harness_code()["error"]
    assert not (out / "harness_code.json").exists()


def test_further_files_are_submitted_and_checked_with_the_draft(out):
    draft = server._to_host(server.CTX["draft"])
    part = draft.with_name("fbv3_parse_part_reader.h")
    part.write_text("static int x;\n")
    draft.with_name("notes.txt").write_text("mine")
    draft.with_name("other_part_x.h").write_text("not of this harness")
    assert submit_code(GOOD)["submitted"] == ["fbv3_parse.c", part.name]
    assert json.loads((out / "harness_code.json").read_text())["parts"] == {part.name: "static int x;\n"}
    part.write_text("int main(void) { return 0; }\n")
    assert not submit_code(GOOD)["ok"]


def test_point_tests_need_seeds_unless_the_harness_is_at_fault(out):
    passed = {"item": "P1.6", "result": "passed", "observation": "a 1 byte input returns before the call"}
    assert "create_seed" in server.submit_point_tests([passed])["problems"][0]
    assert server.submit_point_tests([{**passed, "result": "harness_fault"}])["harness_fault"]
    (out / "seeds.jsonl").write_text("{}\n")
    assert not server.submit_point_tests([passed])["harness_fault"]
    for bad in ([], [{**passed, "item": "P1.10"}], [{**passed, "result": "fine"}], [{**passed, "observation": ""}],
                [{**passed, "result": "library_crash"}], [{**passed, "input": "/ws/none.bin"}]):
        assert not server.submit_point_tests(bad)["ok"]


def test_submitting_needs_the_threshold(out):
    coverage = {"lines_covered": 4, "branches_covered": 0, "entries": {"a": True}}
    gaps = checks.submission_gaps(coverage, ("a", "b"))
    assert gaps == ["branch coverage is 0", "entry function b was never executed"]
    assert checks.submission_gaps({**coverage, "branches_covered": 1}, ("a",)) == []
    server.CTX["submission_gaps"] = gaps
    assert server.submit_adversarial_probing_decision("submit", "good")["problems"] == gaps
    assert not server.submit_adversarial_probing_decision("change", " ")["ok"]
    assert server.submit_adversarial_probing_decision("change", "b is never reached")["ok"]
    server.CTX["submission_gaps"] = []
    assert server.submit_adversarial_probing_decision("submit", "all entries run")["ok"]
    assert json.loads((out / "adversarial_probing_decision.json").read_text())["decision"] == "submit"


JAVA = ("public class Fuzz_parse {\n    public static void fuzzerTestOneInput(byte[] data) {\n"
        "        lib.Parser.parse(data);\n    }\n}\n")


@pytest.mark.parametrize("source,item", [
    (JAVA.replace("fuzzerTestOneInput", "fuzz"), "P1"),
    (JAVA.replace("lib.Parser.parse(data);", "try { lib.Parser.parse(data); } catch (Throwable t) { }"), "P2")])
def test_java_code_is_checked_on_submission_too(out, source, item):
    server.CTX.update(language="jvm", harness_path="Fuzz_parse.java")
    rejected = submit_code(source)
    assert not rejected["ok"] and [f["principle"] for f in rejected["findings"] if f["severity"] == "error"] == [item]
    assert submit_code(JAVA)["ok"]


def test_a_recipe_bash_cannot_parse_never_reaches_a_build(out):
    server.CTX["batch_harnesses"] = ["parse"]
    rejected = server.submit_recipe("", "cd /src && : header only (nothing to do)", {"parse": "$CC -c x.c"})
    assert not rejected["ok"] and rejected["errors"][0].startswith("common: ") and "syntax error" in rejected["errors"][0]
    assert not server.submit_recipe("", "true", {"parse": "if true; then"})["ok"]
    assert server.submit_recipe("if true; then", "true", {"parse": "true"})["errors"][0].startswith("install: ")
    assert not server.submit_recipe("", "true", {"other": "true"})["ok"] and not (out / "recipe.json").exists()
    assert server.submit_recipe("", "# header only (nothing to do)", {"parse": "$CC -c x.c"})["ok"]


@pytest.mark.parametrize("change", ["edit", "add", "delete"])
def test_a_changed_draft_cannot_pass_for_the_built_version(out, change):
    out.mkdir(exist_ok=True)
    (out / "seeds.jsonl").write_text("{}\n")
    draft = server._to_host(server.CTX["draft"])
    if change == "edit":
        draft.write_text(GOOD + "/* fixed */\n")
    elif change == "add":
        draft.with_name("fbv3_parse_part_x.h").write_text("")
    else:
        draft.unlink()
    passed = {"item": "P1.9", "result": "passed", "observation": "fixed in this version"}
    assert "harness_fault" in server.submit_point_tests([passed])["problems"][0]
    assert not (out / "point_tests.json").exists()
    for decision in ("submit", "continue"):
        assert "choose change" in server.submit_adversarial_probing_decision(decision, "good")["error"]
    assert server.submit_point_tests([{**passed, "result": "harness_fault"}])["ok"]
    assert server.submit_adversarial_probing_decision("change", "the pause hangs")["ok"]
