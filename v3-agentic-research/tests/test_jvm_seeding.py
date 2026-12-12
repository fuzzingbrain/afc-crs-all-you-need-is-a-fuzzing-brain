import hashlib
import json
import os
import shutil
from pathlib import Path

import pytest

from fbv3.jvm.evidence import save
from fbv3.jvm import seeding
from fbv3.runtime.session import SessionResult
from fbv3.store import Store


@pytest.fixture
def saved_seed(tmp_path):
    root = tmp_path / "previous"
    store = Store(root)
    run_id = store.start_run("seed", {})
    identity, session_id = "a" * 64, "b" * 32
    directory = root / "shared/sessions/seed-bbbbbbbbbbbb"
    corpus = root / "shared/fuzz/jvm/1/corpus"
    corpus.mkdir(parents=True)
    data = b"original seed input"
    (corpus / "seed-original").write_bytes(data)
    save(directory / "ctx.json", {"run_id": run_id, "session_id": session_id, "role": "seed",
        "language": "jvm", "jvm": {"runtime_sha256": identity}})
    result = SessionResult(session_id, "seed", "local", "completed", session_dir=str(directory))
    save(directory / "result.json", result.to_dict())
    (directory / "out").mkdir()
    (directory / "out/report.md").write_text("Recorded source-based seed exploration. " * 8)
    (directory / "out/seeds.jsonl").write_text(json.dumps({"corpus": "seed-original",
        "sha1": hashlib.sha1(data).hexdigest(), "size": len(data)}) + "\n")
    store.record_session(result, "jvm", "seeds")
    store.end_run("incomplete")
    store.close()
    destination = tmp_path / "current/corpus"
    destination.mkdir(parents=True)
    (destination / hashlib.sha256(data).hexdigest()).write_bytes(data)
    return root, run_id, identity, directory, corpus, destination


def test_completed_seed_receipt_requires_the_original_session_and_exact_inputs(saved_seed):
    root, run_id, identity, directory, corpus, destination = saved_seed
    receipt = seeding.from_session(root, directory, corpus, identity, run_id)
    assert receipt["origin"]["session_id"] == "b" * 32
    assert seeding._present(receipt, destination, identity)
    assert not seeding.from_session(root, directory, corpus, "c" * 64, run_id)
    assert not seeding.from_session(root, directory, corpus, identity, "other-run")
    path = next(destination.iterdir())
    path.write_bytes(b"changed")
    assert not seeding._present(receipt, destination, identity)
    (corpus / "seed-original").write_bytes(b"changed")
    assert not seeding.from_session(root, directory, corpus, identity, run_id)


@pytest.mark.parametrize("change", ["result", "report", "missing_seed", "symlink", "traversal", "empty"])
def test_partial_or_changed_seed_work_is_never_reused(saved_seed, change):
    root, run_id, identity, directory, corpus, _ = saved_seed
    if change == "result":
        result = json.loads((directory / "result.json").read_text())
        save(directory / "result.json", {**result, "status": "max_turns"})
    elif change == "report":
        (directory / "out/report.md").write_text("unfinished")
    elif change == "missing_seed":
        (corpus / "seed-original").unlink()
    elif change == "symlink":
        original = corpus / "seed-original"
        original.rename(corpus / "real")
        original.symlink_to(corpus / "real")
    elif change == "traversal":
        path = directory / "out/seeds.jsonl"
        row = json.loads(path.read_text())
        path.write_text(json.dumps({**row, "corpus": "../outside"}) + "\n")
    else:
        (directory / "out/seeds.jsonl").write_text("")
    assert seeding.from_session(root, directory, corpus, identity, run_id) is None


def test_previous_receipt_survives_moving_the_parent_and_requires_its_exact_hash(saved_seed, monkeypatch):
    root, run_id, identity, directory, corpus, destination = saved_seed
    analysis = {"runtime_sha256": identity, "seed_session_completed": True}
    moved = root.with_name("moved")
    shutil.copytree(root, moved)
    from fbv3.jvm import recovery
    monkeypatch.setattr(recovery, "accepted_campaign", lambda path: (path / corpus.parent.relative_to(root), {}, identity))
    receipt = seeding.previous(moved, run_id, analysis, identity, destination)
    assert receipt and receipt["origin"]["session_id"] == "b" * 32
    assert seeding.previous(moved, "other-parent", analysis, identity, destination) is None
    assert seeding.previous(moved, run_id, {**analysis, "seed_session_completed": False}, identity, destination) is None
    analysis["seed_session_receipt_sha256"] = seeding.publish(moved, receipt)
    shutil.rmtree(moved / "shared/sessions")
    assert seeding.previous(moved, run_id, analysis, identity, destination) == receipt
    path = moved / "results" / seeding.RECEIPT
    save(path, {**receipt, "report": "modified"})
    assert seeding.previous(moved, run_id, analysis, identity, destination) is None


@pytest.mark.parametrize("reuse", [True, False])
def test_continuation_spends_the_saved_seed_time_on_the_next_method(saved_seed, monkeypatch, reuse):
    from threading import Event
    from types import SimpleNamespace
    from fbv3 import continuation
    from fbv3.config import Task
    from fbv3.jvm import recovery, runner

    parent, parent_id, _, directory, old_corpus, current_corpus = saved_seed
    runtime = {"files": {}}
    identity = hashlib.sha256(json.dumps(runtime, sort_keys=True).encode()).hexdigest()
    context = json.loads((directory / "ctx.json").read_text())
    context["jvm"]["runtime_sha256"] = identity
    save(directory / "ctx.json", context)
    save(parent / "results/jvm-analysis.json", {"runtime_sha256": identity,
        "seed_session_completed": True, "assessments": []})
    monkeypatch.setattr(continuation, "import_pending", lambda *args, **kwargs: 0)
    monkeypatch.setattr(recovery, "accepted_campaign", lambda path: (old_corpus.parent, runtime, identity))
    monkeypatch.setattr(runner.time, "monotonic", lambda: 1000.0)
    root = current_corpus.parent
    task = Task.from_dict({"name": "continue", "project": "p", "language": "jvm", "stages": [],
        "parent_run_dir": str(parent), "parent_run_id": parent_id,
        "jvm": {"initial_runtime": str(parent / "lg/jvm")},
        "directed": {"reuse_completed_analysis": reuse}})
    subject = runner.Campaign(task, root, "recorded-image", 3000)
    subject.source.mkdir()
    save(root / "lg/jvm/jvm-runtime.json", runtime)
    build = root / "build"
    (build / "harness").mkdir(parents=True)
    calls = []
    def run(role, **kwargs):
        calls.append(role)
        out = subject.ws.path("sessions") / role / "out"
        out.mkdir(parents=True)
        if role == "finder":
            save(out / "finder_assessment.json", {"status": "complete", "evidence": "reviewed",
                "citations": ["p/Parser.java:1"], "remaining": ""})
        return SessionResult(role, role, "local", "completed", session_dir=str(out.parent))
    subject.pool = SimpleNamespace(run=run, stopped=Event())
    try:
        subject.explore({"target_class": "fuzz.Parser", "harness_code": ""}, build, root,
            {"methods": [{"name": "p.Parser.read()V", "file": "Parser.java", "line": 1, "covered": True}]}, 2000)
        state = json.loads((root / "results/jvm-analysis.json").read_text())
        assert calls == (["finder"] if reuse else ["seed", "finder"])
        assert state["status"] == "completed" and state["seed_session_completed"]
        assert bool(state.get("reused_seed_session")) == reuse
    finally:
        subject.store.close()


@pytest.mark.docker
def test_real_interrupted_netty_seed_session_is_reusable_only_with_all_original_inputs(tmp_path):
    selected = os.environ.get("FBV3_TEST_JVM_SEED_REUSE_RUN")
    if not selected:
        pytest.skip("set the original power-interrupted Netty run")
    root = Path(selected).resolve()
    from fbv3.jvm.recovery import accepted_campaign
    campaign, _, identity = accepted_campaign(root)
    analysis = json.loads((root / "results/jvm-analysis.json").read_text())
    session = next((root / "shared/sessions").glob("seed-*/out/seeds.jsonl")).parent.parent
    context = json.loads((session / "ctx.json").read_text())
    receipt = seeding.from_session(root, session, campaign / "corpus", identity, context["run_id"])
    assert receipt and len(receipt["inputs"]) == 20
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    for line in (session / "out/seeds.jsonl").read_text().splitlines():
        original = campaign / "corpus" / json.loads(line)["corpus"]
        sha = hashlib.sha256(original.read_bytes()).hexdigest()
        if not (corpus / sha).exists():
            (corpus / sha).hardlink_to(original)
    assert seeding.previous(root, context["run_id"], analysis, identity, corpus) == receipt
    one = next(corpus.iterdir())
    one.unlink()
    assert seeding.previous(root, context["run_id"], analysis, identity, corpus) is None
    save(tmp_path / "control.json", {"runtime_sha256": identity, "origin": receipt["origin"],
        "inputs": receipt["inputs"], "all_original_inputs_required": True})
