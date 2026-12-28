"""The report package has the fixed form of the user's reports, and its commands really reproduce the fault."""

import json

import pytest

from fbv3.agent.tools import server
from fbv3.triage import package, triage

COMMIT = "bc9a5d4ef602b8c98563fc1581c9ee049cea0526"
SECTIONS = {"summary": "The parser accepts a wrong length.", "root_cause": "`parse.c:3` copies without a check.",
            "stack_trace": "READ of size 100\n  #0 parse  parse.c:3", "build": "clang -fsanitize=address, Linux x86_64.",
            "reproduction": "`repro.sh` builds and runs `app.c`.", "impact": "- Out-of-bounds read (CWE-125).",
            "suggested_fix": "1. Check the length."}
SIGNED = "Reported by A Person (A Team).\n\nBest,\nA"


def context(tmp_path, **fields):
    for name in ("harness", "reproducer"):
        (tmp_path / name).mkdir()
    (tmp_path / "harness/fuzz.c").write_text("/* harness */\n")
    (tmp_path / "input").write_bytes(b"\x40")
    return {"project": "lib", "commit": COMMIT, "repository": "https://github.com/o/lib", "input": str(tmp_path / "input"),
            "harness": str(tmp_path / "harness"), "reproducer": str(tmp_path / "reproducer"),
            "replay_output": "==1==ERROR: AddressSanitizer: heap-buffer-overflow", "signature": SIGNED, **fields}


def write(tmp_path, commands="cc app.c", files=None, **fields):
    package.write_package(tmp_path / "package", title="lib: a wrong length", sections=SECTIONS, commands=commands,
                          files={"app.c": "int main(void) { return 0; }\n"} if files is None else files, context=context(tmp_path, **fields))
    return tmp_path / "package"


def test_the_issue_has_the_fixed_form_and_the_exact_signature(tmp_path):
    text = (write(tmp_path) / "issue.md").read_text()
    assert text.startswith("# lib: a wrong length\n\n## Summary\n\nThe parser")
    assert [line for line in text.splitlines() if line.startswith("## ")] == ["## Summary", "## Root cause",
        "## Stack trace (AddressSanitizer, commit bc9a5d4ef6)", "## Reproduction", "## Impact", "## Suggested fix"]
    assert f"```\nREAD of size 100\n  #0 parse  parse.c:3\n```\n\nVersion: lib, commit `{COMMIT}`.\nBuild: clang" in text
    assert text.endswith("1. Check the length.\n\n" + SIGNED + "\n")


def test_without_a_signature_file_a_report_is_not_signed(tmp_path, monkeypatch):
    monkeypatch.setattr(package, "data_dir", lambda: tmp_path)
    assert package.signature() == ""
    (tmp_path / "report-signature.txt").write_text(SIGNED + "\n")
    assert package.signature() == SIGNED
    assert (write(tmp_path, signature="") / "issue.md").read_text().endswith("1. Check the length.\n")


def test_the_package_holds_everything_a_maintainer_needs(tmp_path):
    jar = tmp_path / "saved/dependencies/a.jar"
    jar.parent.mkdir(parents=True)
    jar.write_bytes(b"jar")
    made = write(tmp_path, reproducer=str(tmp_path / "saved"))
    assert {p.relative_to(made).as_posix() for p in made.rglob("*") if p.is_file()} == {
        "issue.md", "repro.sh", "crash_input.bin", "app.c", "harness/fuzz.c", "dependencies/a.jar"}
    script = (made / "repro.sh").read_text()
    assert "git clone https://github.com/o/lib" in script and f"checkout -q {COMMIT}" in script and script.endswith("\ncc app.c\n")
    assert "FBV3" not in script and (made / "repro.sh").stat().st_mode & 0o111


def test_unknown_upstream_asks_for_the_source(tmp_path):
    script = (write(tmp_path, repository="") / "repro.sh").read_text()
    assert "git clone" not in script and "SRC:?set SRC to the source of lib" in script


@pytest.mark.parametrize("name", ["issue.md", "repro.sh", "crash_input.bin", "harness/x.c", "../x.c", "/x.c"])
def test_attached_files_cannot_replace_the_rest_of_the_package(tmp_path, name):
    with pytest.raises(ValueError, match="invalid extra source path"):
        write(tmp_path, files={name: "x"})


@pytest.fixture
def reporter(tmp_path, monkeypatch):
    ws, session = tmp_path / "ws", tmp_path / "ws/sessions/reporter-1"
    (session / "out").mkdir(parents=True)
    server.CTX.clear()
    server.CTX.update(ws_root=str(ws), session_dir=str(session), session_id="reporter-1", package=context(tmp_path),
                      repro_image="image", repro_source=str(tmp_path), repro_expected={}, repro_timeout_s=60,
                      repro_deadline=None, repro_memory_mb=1024, repro_cpus=1)
    yield session
    server.CTX.clear()


def submit(**fields):
    return server.submit_package(**{**SECTIONS, "title": "lib: a wrong length", "commands": "cc app.c",
                                    "files": {"app.c": "int main(void) { return 0; }\n"}, **fields})


def test_only_a_package_that_reproduces_the_fault_is_accepted(reporter, monkeypatch):
    results = [{"matched": False, "exit_code": 0, "incomplete_reason": "", "output_tail": "no fault"}, {"matched": True}]
    monkeypatch.setattr(package, "run_reproducer", lambda **kw: results.pop(0))
    assert not submit(impact=" ")["ok"] and len(results) == 2
    refused = submit()
    assert not refused["ok"] and refused["output_tail"] == "no fault" and not (reporter / "out/package.json").exists()
    assert submit()["ok"]
    saved = json.loads((reporter / "out/package.json").read_text())
    made = reporter / "out/packages" / saved["id"] / "package"
    assert saved["matched"] and saved["package_sha256"] == triage.bundle_fingerprint(made)


@pytest.mark.docker
def test_the_commands_reproduce_a_real_fault_in_a_fresh_container(tmp_path):
    from flow_helpers import LANGUAGES
    source = tmp_path / "source"
    source.mkdir()
    (source / "parse.c").write_text("#include <stdlib.h>\n#include <string.h>\nint parse(const unsigned char *p, size_t n) {\n"
        "  char *copy = malloc(4);\n  memset(copy, 1, p[0]);\n  int sum = copy[0];\n  free(copy);\n  return sum + (int)n;\n}\n")
    app = ("#include <stdio.h>\n#include <stddef.h>\nint parse(const unsigned char *, size_t);\nint main(int argc, char **argv) {\n"
           "  unsigned char data[16];\n  FILE *file = fopen(argv[1], \"rb\");\n  size_t n = fread(data, 1, sizeof data, file);\n"
           "  fclose(file);\n  return parse(data, n) == argc;\n}\n")
    expected = {"crash_class": "heap-buffer-overflow", "top_frames": [["parse", "parse.c", 5]]}
    run = dict(context=context(tmp_path), image=LANGUAGES["c"].image, source=source, expected=expected, timeout_s=120, memory_mb=1024, cpus=1)
    for number, (flags, matched) in enumerate((("-fsanitize=address", True), ("", False))):
        made = tmp_path / f"package{number}"
        package.write_package(made, title="t", sections=SECTIONS, files={"app.c": app}, context=run["context"],
            commands=f'clang -g {flags} -o "$WORK/app" "$HERE/app.c" "$SRC/parse.c"\n"$WORK/app" "$INPUT"')
        result = package.check_package(made, tmp_path / f"attempt{number}", **run)
        assert result["matched"] is matched, result["output_tail"]
        assert result["package_sha256"] == triage.bundle_fingerprint(made)
