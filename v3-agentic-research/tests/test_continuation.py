import json
import shutil
from pathlib import Path

import pytest

from fbv3 import cli, continuation
from fbv3.config import ConfigError, Task
from fbv3.fuzz.corpus import import_directories
from fbv3.store import Store


def previous_run(root):
    task = Task.from_dict({"name": "parse", "project": "p", "source_dir": str(root / "checkout"),
        "stages": ["integrate", "harness", "directed"], "runner_image": "builder",
        "integrate": {"base_image": "builder"}})
    store = Store(root)
    rid = store.start_run(task.name, task.to_dict())
    source = root / "shared/src"
    source.mkdir(parents=True)
    (source / "parse.c").write_text("/* source */\n")
    group = root / "lg/parser"
    for kind in ("address", "coverage"):
        path = group / "out" / kind / "fuzz"
        path.parent.mkdir(parents=True)
        path.write_bytes(kind.encode())
    (group / "harness").mkdir()
    (group / "harness/fuzz.c").write_text("/* harness */\n")
    corpus = group / "fuzz/global/corpus"
    corpus.mkdir(parents=True)
    (corpus / "one").write_bytes(b"corpus")
    store.set_harness("parser", "accepted", binary="fuzz", builds={"address": str(group / "out/address")})
    store.end_run("incomplete", "budget exhausted")
    store.close()
    return rid


def test_resume_uses_relocated_builds_and_corpus_without_rebuilding(tmp_path):
    old, moved = tmp_path / "old", tmp_path / "moved"
    rid = previous_run(old)
    shutil.copytree(old, moved)
    task = continuation.prepare(moved, duration=77, budget=3, mode="baseline", no_triage=True)
    assert task.parent_run_id == rid and task.stages == ("directed",)
    assert task.builder_image == task.runner_image == "builder"
    assert task.limits.wall_time_seconds == 180 and task.directed.duration_seconds == 77
    assert not task.triage.enabled and task.agents.max_sessions == 1
    saved = task.prebuilt[0]
    assert saved.asan_out == str(moved / "lg/parser/out/address")
    assert saved.coverage_out == str(moved / "lg/parser/out/coverage")
    assert saved.corpus_dirs == (str(moved / "lg/parser/fuzz/global/corpus"),)
    assert Path(task.output).parent == moved.parent


def test_resume_rejects_live_runs_unknown_targets_and_nested_output(tmp_path):
    root = tmp_path / "old"
    previous_run(root)
    with pytest.raises(ConfigError, match="unknown saved"):
        continuation.prepare(root, targets=["absent"])
    with pytest.raises(ConfigError, match="outside"):
        continuation.prepare(root, output=str(root / "new"))
    store = Store(root)
    store._x("UPDATE runs SET status='running'")
    store.close()
    with pytest.raises(ConfigError, match="finished"):
        continuation.prepare(root)


def test_resume_can_use_a_completed_harness_before_directed_started(tmp_path):
    root = tmp_path / "old"
    previous_run(root)
    shutil.move(root / "lg/parser/out/address", root / "saved-build")
    store = Store(root)
    store.set_harness("parser", "accepted", binary="fuzz", builds={"address": str(root / "saved-build")})
    store.close()
    assert continuation.prepare(root).prebuilt[0].asan_out == str(root / "saved-build")


def test_resume_restarts_interrupted_integration_from_its_latest_draft(tmp_path):
    root = tmp_path / "old"
    rid = previous_run(root)
    shutil.rmtree(root / "lg")
    store = Store(root)
    store._x("DELETE FROM harnesses")
    store.close()
    draft = root / "shared/sessions/integrator/out/build_attempt.json"
    draft.parent.mkdir(parents=True)
    payload = {"build_sh": "make", "harness_path": "fuzz/h.c", "harness_code": "void f() {}", "status": "building"}
    draft.write_text(json.dumps(payload))
    task = continuation.prepare(root, budget=3, no_triage=True)
    assert task.parent_run_id == rid and "integrate" in task.stages
    assert task.integrate.initial_build == str(draft)
    assert task.source_dir == str(root / "shared/src") and task.prebuilt == []
    assert not task.triage.enabled and task.limits.wall_time_seconds == 180
    assert json.loads(draft.read_text()) == payload


def test_explicit_restart_retains_the_original_source_stages(tmp_path):
    root = tmp_path / "old"
    previous_run(root)
    task = continuation.prepare(root, restart=True)
    assert task.stages == ("integrate", "harness", "directed") and not task.prebuilt
    with pytest.raises(ConfigError, match="cannot be combined"):
        continuation.prepare(root, restart=True, targets=["parser"])


def test_imported_corpora_deduplicate_and_remain_independent(tmp_path):
    a, b, out = tmp_path / "a", tmp_path / "b", tmp_path / "out"
    a.mkdir(); b.mkdir()
    (a / "one").write_bytes(b"one")
    (b / "duplicate").write_bytes(b"one")
    (b / "two").write_bytes(b"two")
    assert import_directories([a, b], out) == 2
    (a / "one").write_bytes(b"changed")
    assert {p.read_bytes() for p in out.iterdir()} == {b"one", b"two"}
    assert import_directories([b], out) == 0
    (b / "outside").symlink_to(a / "one")
    with pytest.raises(ConfigError, match="leaves"):
        import_directories([b], out)


def test_resume_dry_run_needs_no_docker(tmp_path, capsys):
    root = tmp_path / "old"
    rid = previous_run(root)
    assert cli.main(["resume", str(root), "--dry-run"]) == 0
    assert json.loads(capsys.readouterr().out)["parent_run_id"] == rid
