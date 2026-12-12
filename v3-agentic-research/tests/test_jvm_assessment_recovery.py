import hashlib
import json
import os
import shutil
import sqlite3
from pathlib import Path

import pytest

from fbv3.jvm.evidence import save
from fbv3.jvm.recovery import recover_assessments
from fbv3.runtime.session import SessionResult
from fbv3.store import Store


@pytest.fixture
def saved_run(tmp_path):
    save(tmp_path / "task.json", {"project": "p"})
    source = tmp_path / "source/Parser.java"
    source.parent.mkdir()
    source.write_text("class Parser {\n void first() {}\n void second() {}\n}\n")
    store = Store(tmp_path)
    store.start_run("interrupted", {"project": "p", "language": "jvm"})
    runtime = {"recipe": {"source_encoding": "UTF-8"}}
    identity = hashlib.sha256(json.dumps(runtime, sort_keys=True).encode()).hexdigest()
    state = {"status": "running", "runtime_sha256": identity, "queued": 2,
             "assessments": [], "hypotheses": ["already-retained"]}
    def session(name="first", status="completed"):
        sid = name + "-session"
        function = {"name": "p.Parser." + name + "()V", "file": "p/Parser.java", "line": 2}
        directory = tmp_path / "shared/sessions" / ("finder-" + name)
        save(directory / "ctx.json", {"run_id": store.run_id, "session_id": sid, "role": "finder",
             "language": "jvm", "jvm": {"runtime_sha256": identity}, "function": function})
        save(directory / "out/finder_assessment.json", {"status": "complete", "evidence": "Read the public API.",
             "citations": ["p/Parser.java:2"], "remaining": ""})
        store.record_session(SessionResult(sid, "finder", "local", status, session_dir=str(directory)), "jvm", function["name"])
        return directory
    try:
        yield store, runtime, identity, state, session
    finally:
        store.close()


@pytest.mark.parametrize("status", ["completed", "max_turns", "interrupted"])
def test_recovery_restores_source_checked_assessment_once(tmp_path, saved_run, status):
    store, runtime, identity, original, session = saved_run
    directory = session(status=status)
    recovered = recover_assessments(tmp_path, store, runtime, identity, original)
    assert original["assessments"] == []
    assert recovered["status"] == "incomplete" and recovered["hypotheses"] == ["already-retained"]
    assert [row["function"]["name"] for row in recovered["assessments"]] == ["p.Parser.first()V"]
    assert recovered["recovered_assessments"][0]["assessment_sha256"] == hashlib.sha256(
        (directory / "out/finder_assessment.json").read_bytes()).hexdigest()
    published = (tmp_path / "results/jvm-analysis.json").read_bytes()
    assert recover_assessments(tmp_path, store, runtime, identity, recovered) == recovered
    assert (tmp_path / "results/jvm-analysis.json").read_bytes() == published
    session("second")
    later = recover_assessments(tmp_path, store, runtime, identity, recovered)
    assert len(recovered["assessments"]) == 1 and len(later["assessments"]) == 2
    assert json.loads((tmp_path / "results/jvm-analysis.json").read_text()) == later


def test_missing_or_already_recorded_partial_assessment_is_not_duplicated(tmp_path, saved_run):
    store, runtime, identity, state, session = saved_run
    directory = session()
    path = directory / "out/finder_assessment.json"
    path.unlink()
    missing = recover_assessments(tmp_path, store, runtime, identity, state)
    assert not missing["assessments"] and not missing.get("assessment_recovery_errors")
    context = json.loads((directory / "ctx.json").read_text())
    saved = {"status": "incomplete", "evidence": "Read the declaration.",
             "citations": ["p/Parser.java:2"], "remaining": "Inspect callers."}
    save(path, saved)
    partial = {**missing, "assessments": [{"function": context["function"], **saved}]}
    recovered = recover_assessments(tmp_path, store, runtime, identity, partial)
    assert recovered["assessments"] == partial["assessments"]
    assert len(recovered["recovered_assessments"]) == 1


@pytest.mark.parametrize("change", ["run", "session", "runtime", "method", "citation", "remaining", "symlink"])
def test_recovery_does_not_credit_changed_or_unbound_assessment(tmp_path, saved_run, change):
    store, runtime, identity, state, session = saved_run
    directory = session()
    context = json.loads((directory / "ctx.json").read_text())
    assessment = json.loads((directory / "out/finder_assessment.json").read_text())
    if change == "run": context["run_id"] = "other"
    if change == "session": context["session_id"] = "other"
    if change == "runtime": context["jvm"]["runtime_sha256"] = "0" * 64
    if change == "method": context["function"]["name"] = "p.Parser.second()V"
    if change == "citation": assessment["citations"] = ["p/Parser.java:999"]
    if change == "remaining": assessment["remaining"] = "still need to inspect the code"
    save(directory / "ctx.json", context)
    save(directory / "out/finder_assessment.json", assessment)
    if change == "symlink":
        destination = directory / "out/finder_assessment.json"
        moved = tmp_path / "outside-assessment.json"
        destination.replace(moved)
        destination.symlink_to(moved)
    recovered = recover_assessments(tmp_path, store, runtime, identity, state)
    assert recovered["status"] == "incomplete" and not recovered["assessments"]
    assert len(recovered["assessment_recovery_errors"]) == 1


@pytest.mark.docker
def test_real_interrupted_netty_assessment_survives_recovery(tmp_path):
    root = os.environ.get("FBV3_TEST_JVM_INTERRUPTED_RUN")
    checkpoint = os.environ.get("FBV3_TEST_JVM_INTERRUPTED_ANALYSIS")
    if not root or not checkpoint:
        pytest.skip("set the original interrupted Netty run and its retained analysis checkpoint")
    root, checkpoint = Path(root), Path(checkpoint)
    before = json.loads(checkpoint.read_text())
    assert before["status"] == "running" and not before["assessments"]
    runtime = json.loads((root / "lg/jvm/jvm-runtime.json").read_text())
    identity = hashlib.sha256(json.dumps(runtime, sort_keys=True).encode()).hexdigest()
    assert before["runtime_sha256"] == identity
    shutil.copytree(root / "source", tmp_path / "source")
    shutil.copyfile(root / "task.json", tmp_path / "task.json")
    directory = root / "shared/sessions/finder-d371d1ee2025"
    shutil.copytree(directory, tmp_path / "shared/sessions" / directory.name)
    with sqlite3.connect((root / "fbv3.sqlite").resolve().as_uri() + "?mode=ro", uri=True) as original:
        with sqlite3.connect(tmp_path / "fbv3.sqlite") as copied:
            original.backup(copied)
    store = Store(tmp_path)
    store.run_id = json.loads((directory / "ctx.json").read_text())["run_id"]
    try:
        recovered = recover_assessments(tmp_path, store, runtime, identity, before)
        expected = json.loads((directory / "out/finder_assessment.json").read_text())
        assert len(recovered["assessments"]) == 1 and recovered["status"] == "incomplete"
        assert {k: recovered["assessments"][0][k] for k in expected} == expected
        assert recover_assessments(tmp_path, store, runtime, identity, recovered) == recovered
        save(tmp_path / "control.json", {"checkpoint_sha256": hashlib.sha256(checkpoint.read_bytes()).hexdigest(),
             "runtime_sha256": identity, "receipts": recovered["recovered_assessments"],
             "status": recovered["status"], "completed_assessments": len(recovered["assessments"]),
             "scope": "Recovery replay of the actual interrupted Netty run; no new model or vulnerability claim."})
    finally:
        store.close()
