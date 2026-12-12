import base64
import gzip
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


def test_compact_branch_cache_rechecks_every_evidence_byte_and_source(tmp_path, monkeypatch):
    from fbv3.jvm import branch_details, branch_tool
    ledger, xml = ledger_and_xml(tmp_path)
    encode = lambda value: base64.b64encode(value.encode()).decode()
    receipt = ("V\t1\t21\t21\nC\t" + encode("Parser") + "\t" + "a" * 64 + "\t" + encode("Parser.java")
        + "\t" + encode("/out/Parser.class") + "\nB\t" + encode("Parser") + "\t" + encode("read(I)I")
        + "\t3\t1\t153\t0\t4\t1\tfallthrough\t\nZ\t1\t1\t100\n")
    raw = xml.parent / "branches.tsv.gz"
    raw.write_bytes(gzip.compress(receipt.encode(), mtime=0))
    execution = xml.parent / "coverage.exec"
    execution.write_bytes(b"retained execution")
    decoder = xml.parent / "branch-tool.java"
    decoder.write_text(branch_details.SOURCE)
    metadata = xml.parent / "branch-analysis.json"
    tool = {"engine_files": branch_tool.VALIDATED_FILES,
        "source_sha256": hashlib.sha256(branch_details.SOURCE.encode()).hexdigest(), "classes_sha256": "b" * 64}
    metadata.write_text(json.dumps(tool))
    original, calls = branch_details.retained, []
    def checked(*args, **kwargs):
        calls.append(args[0])
        return original(*args, **kwargs)
    monkeypatch.setattr(branch_details, "retained", checked)
    first = ledger.measured_coverage(xml)
    first["bytecode_branches"]["covered_ids"].clear()
    second = ledger.measured_coverage(xml)
    assert len(second["bytecode_branches"]["covered_ids"]) == 1 and len(calls) == 1
    # Requests that actually publish a new inventory still receive its records.
    assert len(ledger._measurement(xml)[1]) == 1 and len(calls) == 2
    source = tmp_path / "source/Parser.java"
    stamp = source.stat()
    source.write_text(source.read_text() + "\n")
    os.utime(source, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
    assert ledger.measured_coverage(xml) == second and len(calls) == 3
    stamp = raw.stat()
    raw.write_bytes(gzip.compress(receipt.replace("\t4\t1\tfallthrough", "\t4\t0\tfallthrough").encode(), mtime=0))
    os.utime(raw, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
    assert not ledger.measured_coverage(xml)["bytecode_branches"]["covered_ids"] and len(calls) == 3
    before = ledger.measured_coverage(xml)["bytecode_branches"]["exec_sha256"]
    execution.write_bytes(execution.read_bytes() + b"changed")
    assert ledger.measured_coverage(xml)["bytecode_branches"]["exec_sha256"] != before and len(calls) == 3
    metadata.write_text(json.dumps({**tool, "engine_files": {}}))
    with pytest.raises(ValueError, match="tool changed"):
        ledger.measured_coverage(xml)
    metadata.write_text(json.dumps(tool))
    decoder.write_text(branch_details.SOURCE + "\n")
    with pytest.raises(ValueError, match="tool changed"):
        ledger.measured_coverage(xml)
    decoder.write_text(branch_details.SOURCE)
    monkeypatch.setattr(guidance, "MAX_CACHED_BRANCH_BYTES", 1)
    ledger._branch_cache = None
    assert ledger.measured_coverage(xml)["bytecode_branches"]["exec_sha256"] != before
    assert ledger._branch_cache is None
    def changed_during_decode(*args, **kwargs):
        value = original(*args, **kwargs)
        execution.write_bytes(execution.read_bytes() + b"raced")
        return value
    monkeypatch.setattr(branch_details, "retained", changed_during_decode)
    ledger._branch_receipt_cache = None
    with pytest.raises(ValueError, match="changed during measurement"):
        ledger.measured_coverage(xml)


def test_static_receipt_cache_preserves_each_inputs_coverage_and_requires_exact_static_bytes(tmp_path, monkeypatch):
    from fbv3.jvm import branch_details, branch_tool, branch_receipt_cache
    ledger, xml = ledger_and_xml(tmp_path)
    encode = lambda value: base64.b64encode(value.encode()).decode()
    receipt = ("V\t1\t21\t21\nC\t" + encode("Parser") + "\t" + "a" * 64 + "\t" + encode("Parser.java")
        + "\t" + encode("/out/Parser.class") + "\nB\t" + encode("Parser") + "\t" + encode("read(I)I")
        + "\t3\t1\t153\t0\t4\t1\tfallthrough\t\nZ\t1\t1\t100\n")
    (xml.parent / "branches.tsv.gz").write_bytes(gzip.compress(receipt.encode(), mtime=0))
    (xml.parent / "coverage.exec").write_bytes(b"first execution")
    (xml.parent / "branch-tool.java").write_text(branch_details.SOURCE)
    (xml.parent / "branch-analysis.json").write_text(json.dumps({"engine_files": branch_tool.VALIDATED_FILES,
        "source_sha256": hashlib.sha256(branch_details.SOURCE.encode()).hexdigest(), "classes_sha256": "b" * 64}))
    second = tmp_path / "second"
    second.mkdir()
    for name in ("coverage.xml", "branches.tsv.gz", "coverage.exec", "branch-tool.java", "branch-analysis.json"):
        shutil.copy2(xml.parent / name, second / name)
    raw2 = receipt.replace("\t4\t1\tfallthrough", "\t4\t0\tfallthrough")
    (second / "branches.tsv.gz").write_bytes(gzip.compress(raw2.encode(), mtime=0))
    (second / "coverage.exec").write_bytes(b"second execution")
    original, calls = branch_details.retained, []
    def checked(*args, **kwargs):
        calls.append(args[0])
        return original(*args, **kwargs)
    monkeypatch.setattr(branch_details, "retained", checked)
    first = ledger.measured_coverage(xml)["bytecode_branches"]
    other = ledger.measured_coverage(second / "coverage.xml")["bytecode_branches"]
    expected = original(second, [{"name": "Parser.read(I)I", "file": "Parser.java"}], source_root=tmp_path / "source")[0]
    assert other == expected and len(calls) == 1
    assert first["covered_ids"] and not other["covered_ids"]
    assert first["raw_sha256"] != other["raw_sha256"] and first["exec_sha256"] != other["exec_sha256"]
    assert first["inventory_sha256"] == other["inventory_sha256"]
    other["tool"]["engine_files"].clear()
    assert ledger.measured_coverage(second / "coverage.xml")["bytecode_branches"] == expected
    (second / "branches.tsv.gz").write_bytes(gzip.compress(raw2.replace("\t4\t0\tfallthrough", "\t5\t0\tfallthrough").encode(), mtime=0))
    changed = ledger.measured_coverage(second / "coverage.xml")["bytecode_branches"]
    assert changed["inventory_sha256"] != first["inventory_sha256"] and len(calls) == 2
    (second / "branches.tsv.gz").write_bytes(gzip.compress(raw2.replace("\t4\t0\tfallthrough", "\t4\t2\tfallthrough").encode(), mtime=0))
    with pytest.raises(ValueError, match="edge counters"):
        ledger.measured_coverage(second / "coverage.xml")
    monkeypatch.setattr(branch_receipt_cache, "MAX_CACHE_ENTRIES", 1)
    source = tmp_path / "source/Parser.java"
    source.write_text(source.read_text() + "\n")
    ledger.measured_coverage(xml)
    assert len(ledger._branch_receipt_cache.entries) == 1
    assert ledger._branch_receipt_cache.bytes <= branch_receipt_cache.MAX_CACHE_BYTES
    monkeypatch.setattr(branch_receipt_cache, "MAX_CACHE_BYTES", 1)
    ledger._branch_receipt_cache = None
    ledger._branch_cache = None
    ledger.measured_coverage(xml)
    assert not ledger._branch_receipt_cache.entries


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


@pytest.mark.docker
def test_real_netty_inputs_share_only_the_verified_static_branch_receipt(tmp_path, monkeypatch):
    selected = os.environ.get("FBV3_TEST_JVM_STATIC_RECEIPT_RUN")
    if not selected:
        pytest.skip("set the retained Netty run with different per-input coverage of one runtime")
    from fbv3.jvm import branch_details, branch_receipt_cache
    from fbv3.jvm.evidence import digest, save
    run = Path(selected).resolve()
    database = next((run / "shared/state/jvm-context").glob("*/evidence.sqlite3"))
    before = digest(database)
    manifest = json.loads((database.parent / "manifest.json").read_text())
    ledger = guidance.Ledger({"ws_root": str(run / "shared"), "jvm": {
        "runtime_sha256": database.parent.name, "source": str(run / "source"), "recipe": manifest["recipe"]}}).require()
    with sqlite3.connect(database.as_uri() + "?mode=ro", uri=True) as db:
        originals = [json.loads(row[0]) for row in db.execute("SELECT body FROM seeds ORDER BY rowid LIMIT 2")]
    assert len(originals) == 2 and originals[0]["coverage"]["xml_sha256"] != originals[1]["coverage"]["xml_sha256"]
    original, calls = branch_details.retained, []
    def checked(*args, **kwargs):
        calls.append(str(args[0]))
        return original(*args, **kwargs)
    monkeypatch.setattr(branch_details, "retained", checked)
    assert [ledger.get("seeds", row["sha256"]) for row in originals] == originals
    assert len(calls) == 1
    assert len(ledger._branch_receipt_cache.entries) == 1
    assert ledger._branch_receipt_cache.bytes <= branch_receipt_cache.MAX_CACHE_BYTES
    assert digest(database) == before
    save(tmp_path / "control.json", {"source": json.loads((run / "results/source.json").read_text()),
        "runtime_sha256": database.parent.name, "database_sha256": before,
        "inputs": [row["sha256"] for row in originals],
        "coverage_xml": [row["coverage"]["xml_sha256"] for row in originals],
        "full_decodes": len(calls), "cache_entries": len(ledger._branch_receipt_cache.entries),
        "cache_bytes": ledger._branch_receipt_cache.bytes})
