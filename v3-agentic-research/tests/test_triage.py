"""Triage verifies evidence independently and preserves incomplete findings too."""

import json
import subprocess
import tarfile
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

from fbv3 import report, triage
from fbv3.config import Task
from fbv3.directed.loop import LogicGroup
from fbv3.fuzz.signature import compute_signature
from fbv3.store import Store

TRACE = """ERROR: AddressSanitizer: heap-buffer-overflow
    #0 0x123 in parse_record /src/project/parse.c:42:3
    #1 0x456 in LLVMFuzzerTestOneInput /src/fuzz.c:10:2
SUMMARY: AddressSanitizer: heap-buffer-overflow /src/project/parse.c:42:3
"""


def crash_fields():
    sig = compute_signature(TRACE)
    return {"signature": sig.key, "signature_short": sig.short,
            "crash_class": sig.crash_class, "top_frames": list(sig.frames)}


def test_production_reproduction_must_match_the_original_fault():
    expected = crash_fields()
    assert triage.same_fault(expected, TRACE.replace("/src/", "/source/"), 1)
    assert not triage.same_fault(expected, TRACE.replace("parse_record", "unrelated"), 1)
    assert not triage.same_fault(expected, TRACE.replace(":42:3", ":43:3"), 1)
    assert not triage.same_fault(expected, "compiler failed", 1)
    assert not triage.same_fault(expected, "ERROR: libFuzzer: timeout", 134)
    unlocated = {**expected, "top_frames": []}
    assert triage.same_fault(unlocated, TRACE, 1, allow_unlocated=True)
    assert not triage.same_fault(unlocated, TRACE, 1)


def test_dedup_ignores_outer_callers_but_keeps_distinct_fault_lines():
    assert triage.fault_locations(["overflow|parse@p.c:12|caller_a@p.c"]) == \
        triage.fault_locations(["overflow|parse@p.c:12|caller_b@p.c"])
    assert triage.fault_locations(["overflow|parse@p.c:13"]) != \
        triage.fault_locations(["overflow|parse@p.c:12"])
    assert triage.fault_locations(["segv", "segv|parse@p.c"]) == set()


def test_existing_confirmed_reports_are_reconciled_without_losing_inputs(tmp_path):
    store = Store(tmp_path)
    store.start_run("test", {})
    for name, signature in (("a", "overflow|parse@p.c:12|caller_a@p.c"),
                            ("b", "overflow|parse@p.c:12|caller_b@p.c")):
        dest = tmp_path / "results/findings" / name
        dest.mkdir(parents=True)
        (dest / "crash_input.bin").write_bytes(name.encode())
        cid, _ = store.add_crash(name, signature, name, crash_class="overflow", artifact=str(dest / "crash_input.bin"))
        rec = {"id": name, "lg": name, "project": "p", "status": "confirmed", "crash_ids": [cid],
               "signatures": [signature], "basic_verified": True, "production_verified": True,
               "report": f"results/findings/{name}/report.md"}
        store.set_triage(name, name, "confirmed", rec)
    triage.reconcile_duplicates(store, tmp_path)
    a, b = store.triages()
    assert a["status"] == "confirmed" and b["status"] == "duplicate" and b["duplicate_of"] == "a"
    assert (tmp_path / "results/findings/b/crash_input.bin").read_bytes() == b"b"
    assert "**duplicate**" in (tmp_path / "results/findings/b/report.md").read_text()
    store.close()


def test_reproducer_snapshot_rejects_external_symlinks(tmp_path):
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    (bundle / "reproduce.sh").write_text("exit 0\n")
    outside = tmp_path / "outside"
    outside.write_text("private")
    (bundle / "escape").symlink_to(outside)
    with pytest.raises(ValueError, match="leaves bundle"):
        triage.snapshot_bundle(bundle, tmp_path / "copy")
    assert not (tmp_path / "copy").exists()


def test_reproducer_keeps_full_logs_and_uses_a_clean_bounded_container(tmp_path, monkeypatch):
    source, bundle = tmp_path / "src", tmp_path / "bundle"
    source.mkdir()
    bundle.mkdir()
    artifact = tmp_path / "input.bin"
    artifact.write_bytes(b"input")
    calls = []
    output = "x" * 25000 + TRACE

    def run(argv, **kwargs):
        calls.append((argv, kwargs))
        return subprocess.CompletedProcess(argv, 1, b"", output.encode())

    monkeypatch.setattr(triage.docker, "run_container", run)
    result = triage.run_reproducer(image="toolchain", source=source, artifact=artifact,
        bundle=bundle, out=tmp_path / "attempt", expected=crash_fields(), timeout_s=17)
    assert result["matched"]
    assert (tmp_path / "attempt/output.log").read_text() == output
    argv, kw = calls[0]
    assert kw["timeout"] == 17
    assert "none" == argv[argv.index("--network") + 1]
    assert any(a.startswith("--memory=") for a in argv)
    assert str(source) + ":/source:ro" in argv
    assert not any(":/out" in a for a in argv)


@pytest.mark.parametrize("verdict,production,expected", [
    ("library_bug", True, "confirmed"), ("library_bug", False, "needs_review"),
    ("harness_issue", True, "harness_issue"), ("needs_review", False, "needs_review"),
    ("library_bug", True, "duplicate"),
])
def test_report_status_depends_on_independent_verification(tmp_path, monkeypatch, verdict, production, expected):
    src = tmp_path / "source"
    src.mkdir()
    (src / "parse.c").write_text("/* source snapshot */\n")
    run_dir = tmp_path / "run"
    store = Store(run_dir)
    store.start_run("test", {})
    out = tmp_path / "out"
    out.mkdir()
    (out / "fuzz").write_bytes(b"existing binary")
    harness = tmp_path / "fuzz.c"
    harness.write_text("/* existing harness */\n")
    art = tmp_path / "crash.bin"
    art.write_bytes(b"input")
    fields = crash_fields()
    store.add_crash("fuzz", fields["signature"], fields["signature_short"],
                    artifact=str(art), source="global", crash_class=fields["crash_class"],
                    top_frames=fields["top_frames"], output_tail=TRACE)
    if expected == "duplicate":
        store.set_triage("prior", "another-harness", "confirmed", {"id": "prior", "status": "confirmed",
            "signatures": [fields["signature"]], "report": "results/findings/prior/report.md"})
    task = Task.from_dict({"name": "test", "project": "p", "stages": ["directed"],
                          "prebuilt": [{"name": "fuzz", "binary": "fuzz", "asan_out": str(out)}]})
    monkeypatch.setattr(triage, "_image_ref", lambda x: {"reference": x})
    monkeypatch.setattr(triage, "reproduce", lambda **kw: (TRACE, 1))
    monkeypatch.setattr(triage.Workspace, "start", lambda self, *a, **k: setattr(self, "container", "test"))
    monkeypatch.setattr(triage.Workspace, "stop", lambda self: None)
    replay_calls = []

    def replay(**kw):
        replay_calls.append(kw)
        assert (kw["bundle"] / "reproduce.sh").read_text() == "exit 0\n"
        return {"matched": production, "exit_code": 1}

    monkeypatch.setattr(triage, "run_reproducer", replay)

    class Pool:
        n = 0
        stopped = threading.Event()

        def run(self, *args, **kw):
            self.n += 1
            root = kw["session_root"] / f"triager-test-{self.n}" / "out"
            bundle = root / "reproductions" / ("a" * 32) / "bundle"
            bundle.mkdir(parents=True)
            (bundle / "reproduce.sh").write_text("exit 0\n")
            triage._json(bundle.parent / "result.json", {"matched": production})
            triage._json(root / "triage.json", {"verdict": verdict, "title": "Finding",
                "summary": "Summary", "root_cause": "parse.c:42", "harness_review": "public API",
                "production_notes": "attempted", "reproduction_id": "a" * 32})
            return SimpleNamespace(session_id="test", out_dir=root, status="completed", final_text="")

    lg = LogicGroup("fuzz", "fuzz", out, harness_sources=[harness])
    records = triage.TriageStage(task, store, Pool(), run_id=store.run_id,
                                run_dir=run_dir, source=src).run(lg)
    assert records[0]["status"] == expected
    if expected == "duplicate":
        assert records[0]["duplicate_of"] == "prior"
    assert len(replay_calls) == 1
    dest = run_dir / "results/findings" / records[0]["id"]
    assert (dest / "crash_input.bin").read_bytes() == art.read_bytes()
    assert (dest / "runtime/fuzz").is_file() and (dest / "fuzzer.c").is_file()
    assert (dest / "replay.sh").is_file() and (dest / "reproduce.sh").is_file()
    assert (dest / "VERIFY.md").read_text().splitlines()[-1] == (
        "binary_reproduction=TP" if expected in ("confirmed", "duplicate") else "binary_reproduction=FP")
    assert all(section in (dest / "report.md").read_text() for section in
               ("## Summary", "Root Cause", "## PoC", "## Impact", "## Suggested Fix"))
    assert "status: \"recorded\"" in (dest / "vuln.yaml").read_text()
    with tarfile.open(run_dir / "results/environment/source.tar.gz") as archive:
        assert "src/parse.c" in archive.getnames()
    summary = report.summarize(store)
    assert summary["confirmed_bugs"] == (1 if expected in ("confirmed", "duplicate") else 0)
    assert records[0]["report"] in report.markdown(store, summary, run_dir)
    store.close()
