import base64
import hashlib
import json
import os
import shutil
import sqlite3
from pathlib import Path

import pytest

from fbv3.jvm import guidance
from fbv3.jvm.evidence import INPUT_COVERAGE_FORMAT
from fbv3.provenance import source_fingerprint


def ledger_and_xml(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    (source / "Parser.java").write_text("class Parser { int read(int n) { return n; } }")
    runtime = {"source_sha256": source_fingerprint(source), "recipe": {}}
    identity = hashlib.sha256(json.dumps(runtime, sort_keys=True).encode()).hexdigest()
    ledger = guidance.Ledger({"ws_root": str(tmp_path / "shared"),
        "jvm": {"runtime_sha256": identity, "source": str(source)}})
    ledger.initialize(runtime)
    xml = tmp_path / "coverage.xml"
    xml.write_text('<report><package name=""><class name="Parser" sourcefilename="Parser.java">'
        '<method name="read" desc="(I)I" line="1"><counter type="METHOD" covered="1" missed="0"/></method>'
        '<counter type="METHOD" covered="1" missed="0"/></class>'
        '<sourcefile name="Parser.java"><line nr="1" ci="2" mi="0" cb="0" mb="0"/></sourcefile>'
        '</package></report>')
    return ledger, xml


def test_repeated_reads_still_hash_the_xml_and_cannot_mutate_the_cached_result(tmp_path, monkeypatch):
    ledger, xml = ledger_and_xml(tmp_path)
    original = guidance.coverage_xml
    calls = []
    def measured(*args, **kwargs):
        calls.append(args[0])
        return original(*args, **kwargs)
    monkeypatch.setattr(guidance, "coverage_xml", measured)
    first = ledger.measured_coverage(xml, INPUT_COVERAGE_FORMAT)
    first["counters"]["METHOD"]["covered"] = 99
    first["lines"]["Parser.java"][0]["instructions_covered"] = 99
    second = ledger.measured_coverage(xml, INPUT_COVERAGE_FORMAT)
    assert second["counters"]["METHOD"]["covered"] == 1
    assert second["lines"]["Parser.java"][0]["instructions_covered"] == 2
    assert calls == [xml]
    stamp = xml.stat()
    xml.write_text(xml.read_text().replace('covered="1" missed="0"', 'covered="0" missed="1"'))
    os.utime(xml, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
    third = ledger.measured_coverage(xml, INPUT_COVERAGE_FORMAT)
    assert not third["covered_methods"] and third["xml_sha256"] != second["xml_sha256"]
    assert calls == [xml, xml]


def test_xml_cache_does_not_cache_classfile_receipts_or_keep_oversized_values(tmp_path, monkeypatch):
    ledger, xml = ledger_and_xml(tmp_path)
    first = ledger.measured_coverage(xml)
    location = base64.b64encode(b"/out/Parser.class").decode()
    receipt = xml.parent / "coverage-classfiles.tsv"
    receipt.write_text("V\t21\t21\nC\t" + location + "\t" + "a" * 64 + "\nZ\t1\t100\n")
    assert "classfile_selection" not in first
    assert ledger.measured_coverage(xml)["classfile_selection"]["classes"] == 1
    receipt.write_text(receipt.read_text().replace("Z\t1\t", "Z\t2\t"))
    with pytest.raises(ValueError, match="count differs"):
        ledger.measured_coverage(xml)
    receipt.unlink()
    monkeypatch.setattr(guidance, "MAX_CACHED_COVERAGE_BYTES", 1)
    ledger._coverage_cache = None
    assert ledger.measured_coverage(xml) == first
    assert ledger._coverage_cache is None


@pytest.mark.docker
def test_real_jackson_repeated_reads_keep_complete_results_and_recheck_bytecode(tmp_path):
    selected = os.environ.get("FBV3_TEST_JVM_COVERAGE_CACHE_RUN")
    if not selected:
        pytest.skip("set the retained Jackson run with raw branch evidence")
    run = Path(selected).resolve()
    database = next((run / "shared/state/jvm-context").glob("*/evidence.sqlite3"))
    manifest = json.loads((database.parent / "manifest.json").read_text())
    ledger = guidance.Ledger({"ws_root": str(run / "shared"), "jvm": {
        "runtime_sha256": database.parent.name, "source": str(run / "source"), "recipe": manifest["recipe"]}}).require()
    with sqlite3.connect(database.as_uri() + "?mode=ro", uri=True) as db:
        sha = db.execute("SELECT hash FROM seeds ORDER BY rowid LIMIT 1").fetchone()[0]
    first = ledger.get("seeds", sha)
    assert "bytecode_branches" in first["coverage"]
    assert ledger.get("seeds", sha) == first
    evidence = database.parent / "evidence" / sha
    copied = tmp_path / "evidence"
    shutil.copytree(evidence, copied)
    before = ledger.measured_coverage(copied / "coverage.xml", first["coverage"].get("format", ""))
    assert before == first["coverage"]
    execution = copied / "coverage.exec"
    execution.write_bytes(execution.read_bytes() + b"changed retained execution")
    after = ledger.measured_coverage(copied / "coverage.xml", first["coverage"].get("format", ""))
    assert after["bytecode_branches"]["exec_sha256"] != before["bytecode_branches"]["exec_sha256"]
    assert after["xml_sha256"] == before["xml_sha256"]
