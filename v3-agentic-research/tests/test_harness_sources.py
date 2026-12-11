import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from fbv3.directed.loop import LogicGroup
from fbv3.harness.sources import copy_sources, saved_sources, source_layout


def test_multifile_harness_remains_buildable_after_two_copies(tmp_path):
    source = tmp_path / "original"
    contents = {"one/helper.c": '#include "value.h"\nint first(void){return VALUE;}\n',
                "one/value.h": '#define VALUE 19\n',
                "two/helper.c": '#include "value.h"\nint second(void){return VALUE;}\n',
                "two/value.h": '#define VALUE 23\n',
                "driver.c": 'int first(void); int second(void); int main(void){return first()+second()!=42;}\n'}
    for relative, text in contents.items():
        path = source / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    first, second = tmp_path / "run/harness", tmp_path / "continued/harness"
    copy_sources(saved_sources(source), first)
    copy_sources(saved_sources(first), second, first)
    assert {p.relative_to(second).as_posix():p.read_text() for p in saved_sources(second)} == contents
    compiler = shutil.which("cc")
    if not compiler:
        pytest.skip("a C compiler is required for the source-layout control")
    executable = tmp_path / "control"
    subprocess.run([compiler, str(second/'driver.c'), str(second/'one/helper.c'),
                    str(second/'two/helper.c'), '-o', str(executable)], check=True, capture_output=True)
    subprocess.run([str(executable)], check=True)


def test_explicit_harness_root_preserves_single_nested_file_and_rejects_escape(tmp_path):
    source = tmp_path / "source"
    path = source / "nested/driver.c"
    path.parent.mkdir(parents=True)
    path.write_text("source")
    assert list(source_layout([path], source)) == ["nested/driver.c"]
    with pytest.raises(ValueError, match="outside harness_root"):
        source_layout([tmp_path / "elsewhere.c"], source)


def test_crash_package_keeps_distinct_same_named_harness_sources(tmp_path):
    from fbv3.triage import _save_crash_evidence
    source = tmp_path / "sources"
    for relative, text in (("a/helper.c", "first"), ("b/helper.c", "second")):
        path = source / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    runtime = tmp_path / "runtime"
    runtime.mkdir()
    (runtime/'fuzz').write_bytes(b"retained runtime")
    artifact = tmp_path / "input"
    artifact.write_bytes(b"input")
    group = LogicGroup("sample", "fuzz", runtime, harness_sources=saved_sources(source), harness_root=source)
    dest = tmp_path / "finding"
    record = {}
    _save_crash_evidence(SimpleNamespace(engine="libfuzzer",language="c"),
        SimpleNamespace(harnesses=lambda:[]), tmp_path, group,
        [{"artifact":str(artifact), "signature_short":"signature"}], record, dest,
        {"toolchain":{}, "runner":{}}, "retained-image")
    assert (dest/'harness/a/helper.c').read_text() == "first"
    assert (dest/'harness/b/helper.c').read_text() == "second"
    assert record['evidence_packaging']['complete']
