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
    (group / "build.sh").write_text("build the independently verified recipe\n")
    corpus = group / "fuzz/global/corpus"
    corpus.mkdir(parents=True)
    (corpus / "one").write_bytes(b"corpus")
    store.set_harness("parser", "accepted", binary="fuzz", builds={"address": str(group / "out/address")})
    store.end_run("incomplete", "budget exhausted")
    store.close()
    return rid


def test_resume_preserves_frozen_submodules_without_fetching_again(tmp_path):
    root = tmp_path / "old"
    previous_run(root)
    store = Store(root)
    data = json.loads(store._rows("SELECT task FROM runs")[0]["task"])
    data.update(source_dir="", repository_url="https://example.com/parent.git",
                repository_submodules={"deps/library": "https://example.com/library.git"})
    store._x("UPDATE runs SET task=?", (json.dumps(data),))
    store.close()
    resumed = continuation.prepare(root)
    assert resumed.source_dir == str(root / "shared/src")
    assert resumed.repository_submodules == {}


def test_resume_can_change_provider_without_inheriting_codex_access_mode(tmp_path):
    root = tmp_path / "old"
    previous_run(root)
    store = Store(root)
    data = json.loads(store._rows("SELECT task FROM runs")[0]["task"])
    data["agents"]["codex_daybreak"] = True
    store._x("UPDATE runs SET task=?", (json.dumps(data),))
    store.close()
    assert continuation.prepare(root).agents.codex_daybreak
    changed = continuation.prepare(root, backend="claude")
    assert not changed.agents.codex_daybreak
    assert {role.backend for role in changed.agents.roles.values()} == {"claude"}
    assert continuation.prepare(root, backend="claude",
        overrides=["agents.codex_daybreak=true"]).agents.codex_daybreak


def test_resume_uses_relocated_builds_and_corpus_without_rebuilding(tmp_path):
    old, moved = tmp_path / "old", tmp_path / "moved"
    rid = previous_run(old)
    shutil.copytree(old, moved)
    task = continuation.prepare(moved, duration=77, budget=3, mode="baseline", no_triage=True)
    assert task.parent_run_id == rid and task.stages == ("directed",)
    assert task.parent_run_dir == str(moved)
    assert task.builder_image == task.runner_image == "builder"
    assert task.limits.wall_time_seconds == 180 and task.directed.duration_seconds == 77
    assert not task.triage.enabled and task.agents.max_sessions == 1
    saved = task.prebuilt[0]
    assert saved.asan_out == str(moved / "lg/parser/out/address")
    assert saved.coverage_out == str(moved / "lg/parser/out/coverage")
    assert saved.build_recipe == str(moved / "lg/parser/build.sh")
    assert saved.corpus_dirs == (str(moved / "lg/parser/fuzz/global/corpus"),)
    assert Path(task.output).parent == moved.parent


def test_resume_retains_nested_same_named_harness_sources(tmp_path):
    root = tmp_path / "old"
    previous_run(root)
    harness = root / "lg/parser/harness"
    (harness / "fuzz.c").unlink()
    for name in ("one/driver.c", "two/driver.c"):
        path = harness / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(name)
    saved = continuation.prepare(root).prebuilt[0]
    from fbv3.harness.sources import source_layout
    assert saved.harness_root == str(harness)
    assert set(source_layout(saved.harness_sources, Path(saved.harness_root))) == {"one/driver.c", "two/driver.c"}


def test_resume_does_not_silently_trust_an_incomplete_recorded_image_identity(tmp_path, monkeypatch, capsys):
    from fbv3 import run
    root = tmp_path / "old"
    previous_run(root)
    evidence = root / "results/runtime-environment.json"
    evidence.parent.mkdir(parents=True, exist_ok=True)
    evidence.write_text(json.dumps({"format": "fbv3-runtime-environment-v1", "complete": False,
                                   "toolchain": {"requested": "builder"}, "runner": {"requested": "builder"}}))
    monkeypatch.setattr(run, "preflight", lambda *a, **k: pytest.fail("an unverified replacement reached preflight"))
    assert cli.main(["resume", str(root), "--mode", "baseline", "--no-triage"]) == 2
    assert "incomplete Docker image identities" in capsys.readouterr().err


@pytest.mark.parametrize("manifest", [False, True])
def test_jvm_resume_keeps_compiler_and_target_runtime_separate(tmp_path, monkeypatch, manifest):
    from fbv3 import report, triage
    from fbv3.jvm import runner
    task = Task.from_dict({"name": "kotlin", "project": "kotlin", "language": "jvm", "stages": [],
        "builder_image": "original-builder", "runner_image": "original-runtime",
        "jvm": {"build_image": "selected-compiler17", "image": "selected-runtime21"}})
    monkeypatch.setattr(continuation, "prepare", lambda *args, **kwargs: task)
    if manifest:
        path = tmp_path / "results/runtime-environment.json"
        path.parent.mkdir(parents=True)
        path.write_text(json.dumps({"format": "fbv3-runtime-environment-v1", "complete": True,
            "toolchain": {"id": "compiler17"}, "runner": {"id": "runtime21"}}))
    resolved = []
    def resolve(saved, fallback, **kwargs):
        resolved.append((saved["id"], fallback))
        return {"reference": "pinned-" + saved["id"]}
    monkeypatch.setattr(triage, "resolve_image", resolve)
    actual = []
    monkeypatch.setattr(runner, "run", lambda task, **kwargs:
        actual.append((task.jvm.build_image, task.jvm.image)) or {"status": "completed", "run_dir": "run"})
    monkeypatch.setattr(report, "render", lambda summary: "completed")
    assert cli.main(["resume", str(tmp_path), "--backend", "local"]) == 0
    assert actual == [("pinned-compiler17", "pinned-runtime21") if manifest else
                      ("selected-compiler17", "selected-runtime21")]
    assert resolved == ([("compiler17", "selected-compiler17"), ("runtime21", "selected-runtime21")] if manifest else [])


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


def test_resume_before_directed_loads_the_individual_harness_recipe(tmp_path):
    root = tmp_path / "old"
    previous_run(root)
    final = root / "shared/final/parser"
    final.mkdir(parents=True)
    recipe = final / "build.sh"
    recipe.write_text("compile only parser")
    (root / "lg/parser/build.sh").unlink()
    assert continuation.prepare(root).prebuilt[0].build_recipe == str(recipe)


def test_resume_preserves_saved_entry_context_before_directed_started(tmp_path):
    root = tmp_path / "old"
    previous_run(root)
    store = Store(root)
    store.set_harness("parser", "accepted", binary="fuzz", entries=["api::parse", "api::release"],
                      description="Decode externally supplied records through the public API.")
    store.close()
    saved = continuation.prepare(root).prebuilt[0]
    assert saved.entries == ("api::parse", "api::release")
    assert saved.description == "Decode externally supplied records through the public API."


@pytest.mark.parametrize("name", ["parser", "integrate"])
def test_resume_recovers_legacy_context_from_ranked_entry_selection(tmp_path, name):
    root = tmp_path / "old"
    previous_run(root)
    store = Store(root)
    store._x("UPDATE harnesses SET target=?,status=?", (name, "integrated" if name == "integrate" else "accepted"))
    store.close()
    directory = root / "results/program"
    directory.mkdir(parents=True)
    (directory / "analysis.json").write_text(json.dumps({"status": "completed", "analysis": {}}))
    (directory / "selection.json").write_text(json.dumps({"targets": [{"function": "api::parse", "name": "parser",
        "entries": ["api::release"], "description": "Caller bytes reach the record decoder."}]}))
    saved = continuation.prepare(root).prebuilt[0]
    assert saved.name == name and saved.entries == ("api::parse", "api::release")
    assert saved.description == "Caller bytes reach the record decoder."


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
    analysis = root / "results/program/analysis.json"
    analysis.parent.mkdir(parents=True, exist_ok=True)
    analysis.write_text('{"status":"completed"}')
    task = continuation.prepare(root, budget=3, no_triage=True)
    assert task.parent_run_id == rid and "integrate" in task.stages
    assert task.integrate.initial_build == str(draft)
    assert task.analysis.initial_analysis == str(analysis)
    assert task.source_dir == str(root / "shared/src") and task.prebuilt == []
    assert not task.triage.enabled and task.limits.wall_time_seconds == 180
    assert json.loads(draft.read_text()) == payload


def test_explicit_restart_retains_the_original_source_stages(tmp_path):
    root = tmp_path / "old"
    previous_run(root)
    task = continuation.prepare(root, restart=True)
    assert task.stages == ("integrate", "harness", "directed") and not task.prebuilt
    assert task.parent_run_dir == ""
    with pytest.raises(ConfigError, match="cannot be combined"):
        continuation.prepare(root, restart=True, targets=["parser"])


def test_restart_prefers_the_recipe_actually_used_by_the_repaired_harness(tmp_path):
    from fbv3.harness.integrate import read_initial_build
    root = tmp_path / "old"
    previous_run(root)
    session = root / "shared/sessions/harness-repair"
    (session / "out").mkdir(parents=True)
    (session / "ctx.json").write_text(json.dumps({"build_sh": "old recipe", "harness_path": "fuzz/h.c",
                                                "entry_function": "old_entry"}))
    saved = session / "out/harness.json"
    saved.write_text(json.dumps({"build_sh": "fixed recipe", "overlay": "fuzz/h.c",
                                 "code": "void repaired(void) {}", "binary": "fuzz",
                                 "entry_function": "public_parse"}))
    task = continuation.prepare(root, restart=True)
    assert task.integrate.initial_build == str(saved)
    assert read_initial_build(saved)["build_sh"] == "fixed recipe"
    assert read_initial_build(saved)["entry_function"] == "public_parse"


def test_restart_recovers_a_later_harness_repair_from_its_original_context(tmp_path):
    from fbv3.harness.integrate import read_initial_build
    root = tmp_path / "old"
    previous_run(root)
    session = root / "shared/sessions/harness-repair"
    (session / "out").mkdir(parents=True)
    original = {"build_sh": "make", "harness_path": "fuzz/h.c"}
    (session / "ctx.json").write_text(json.dumps(original))
    saved = session / "out/harness.json"
    saved.write_text(json.dumps({"overlay": "fuzz/h.c", "code": "void repaired(void) {}", "binary": "fuzz"}))
    task = continuation.prepare(root, restart=True)
    assert task.integrate.initial_build == str(saved)
    result = read_initial_build(saved)
    assert result["build_sh"] == "make" and result["harness_code"] == "void repaired(void) {}"
    assert json.loads((session / "ctx.json").read_text()) == original
    (session / "ctx.json").write_text(json.dumps({**original, "harness_path": "other.c"}))
    with pytest.raises(ConfigError, match="incomplete"):
        read_initial_build(saved)


def test_imported_corpora_deduplicate_and_remain_independent(tmp_path):
    a, b, out = tmp_path / "a", tmp_path / "b", tmp_path / "out"
    a.mkdir()
    b.mkdir()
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


def test_seed_import_repairs_an_interrupted_or_modified_saved_copy(tmp_path):
    import hashlib
    source, corpus = tmp_path / "source", tmp_path / "corpus"
    source.mkdir()
    corpus.mkdir()
    original = b"complete customer input\n" * 10000
    (source / "seed").write_bytes(original)
    target = corpus / ("import-" + hashlib.sha256(original).hexdigest())
    target.write_bytes(original[:100])
    assert import_directories([source], corpus) == 1
    assert target.read_bytes() == original
    assert import_directories([source], corpus) == 0
    assert {path.name for path in corpus.iterdir()} == {target.name}
    assert not list(tmp_path.glob(".fbv3-seed-*"))


def test_seed_import_publishes_only_complete_inputs_when_interrupted(tmp_path, monkeypatch):
    import os
    source, corpus = tmp_path / "source", tmp_path / "corpus"
    source.mkdir()
    (source / "seed").write_bytes(b"complete customer input")
    replace = os.replace
    def interrupted(before, after):
        assert Path(before).parent == corpus.parent and not list(corpus.iterdir())
        raise InterruptedError("customer stopped during import")
    monkeypatch.setattr(os, "replace", interrupted)
    with pytest.raises(InterruptedError):
        import_directories([source], corpus)
    assert not list(corpus.iterdir()) and not list(tmp_path.glob(".fbv3-seed-*"))
    monkeypatch.setattr(os, "replace", replace)
    assert import_directories([source], corpus) == 1
    assert next(corpus.iterdir()).read_bytes() == b"complete customer input"


def test_concurrent_seed_import_deduplicates_and_observes_in_source_order(tmp_path, monkeypatch):
    import tempfile
    import threading
    source, corpus = tmp_path / "source", tmp_path / "corpus"
    source.mkdir()
    content = bytes(range(256)) * 4096
    for index in range(8):
        (source / str(index)).write_bytes(content)
    barrier = threading.Barrier(4, timeout=10)
    create = tempfile.mkstemp
    lock, waiting = threading.Lock(), 0

    def together(*args, **kwargs):
        nonlocal waiting
        with lock:
            waiting += 1
            first_batch = waiting <= 4
        if first_batch:
            barrier.wait()
        return create(*args, **kwargs)

    monkeypatch.setattr(tempfile, "mkstemp", together)
    observations = []
    owner = threading.get_ident()

    def observe(path, target, stamp):
        assert threading.get_ident() == owner
        assert target.read_bytes() == content and stamp is not None
        observations.append(path.name)

    assert import_directories([source], corpus, observed=observe) == 1
    assert observations == [str(index) for index in range(8)]
    assert len(list(corpus.iterdir())) == 1
    assert not list(tmp_path.glob(".fbv3-seed-*"))


@pytest.mark.parametrize("reason", ["deadline", "cancel"])
def test_seed_import_respects_expired_operation_before_publishing(tmp_path, reason):
    import threading
    import time
    from fbv3.budget import BudgetExpired
    source, corpus = tmp_path / "source", tmp_path / "corpus"
    source.mkdir()
    (source / "seed").write_bytes(b"complete input")
    stopped = threading.Event()
    if reason == "cancel":
        stopped.set()
    with pytest.raises(BudgetExpired):
        import_directories([source], corpus, stopped=stopped,
                           deadline=time.monotonic() - 1 if reason == "deadline" else None)
    assert not list(corpus.iterdir())
    assert not list(tmp_path.glob(".fbv3-seed-*"))


def test_resume_dry_run_needs_no_docker(tmp_path, capsys):
    root = tmp_path / "old"
    rid = previous_run(root)
    assert cli.main(["resume", str(root), "--dry-run"]) == 0
    assert json.loads(capsys.readouterr().out)["parent_run_id"] == rid


def test_resume_accepts_the_same_session_limit_as_scan(tmp_path, capsys):
    root = tmp_path / "old"
    previous_run(root)
    assert cli.main(["resume", str(root), "--sessions", "2", "--dry-run"]) == 0
    assert json.loads(capsys.readouterr().out)["agents"]["max_sessions"] == 2
    assert cli.main(["resume", str(root), "--sessions", "2", "--profile", "small", "--dry-run"]) == 0
    assert json.loads(capsys.readouterr().out)["agents"]["max_sessions"] == 1
    assert cli.main(["resume", str(root), "--sessions", "0", "--dry-run"]) == 2


def test_unfinished_hypotheses_are_copied_as_unverified_with_provenance(tmp_path):
    root = tmp_path / "old"
    parent = previous_run(root)
    analysis = root / "results/program/analysis.json"
    analysis.parent.mkdir(parents=True)
    analysis.write_text(json.dumps({"analysis": {"overview": "saved architecture"}}))
    (root / "results/source.json").write_text(json.dumps({"source_content_sha256": "original"}))
    old = Store(root)
    identifiers = {}
    for status in ("pending_verify", "verifying", "pending_poc", "generating_poc", "poc_failed", "poc_generated", "rejected"):
        identifier = old.create_vh("parser", function_name="parse", description=status, finder_score=0.8,
                                   sink_code="read(input)", sink_line=12)
        old.move_vh(identifier, status)
        old.update_vh(identifier, score=1.0, evidence="old evidence", poc_status="claimed")
        identifiers[status] = identifier
    old.create_vh("other", function_name="unselected")
    old.close()
    task = continuation.prepare(root, output=str(tmp_path / "new"))
    fresh = Store(Path(task.output))
    fresh.start_run(task.name, task.to_dict())
    (Path(task.output) / "results").mkdir(exist_ok=True)
    (Path(task.output) / "results/source.json").write_text(json.dumps({"source_content_sha256": "original"}))
    assert continuation.import_pending(task, fresh, task.prebuilt) == 5
    assert continuation.import_pending(task, fresh, task.prebuilt) == 0
    rows = fresh.vhs()
    assert len(rows) == 5 and all(row["status"] == "pending_verify" for row in rows)
    assert all(row["score"] is None and not row["poc_status"] and not row["finder_session"] for row in rows)
    assert all(row["evidence"] == "old evidence" for row in rows)
    saved = json.loads((Path(task.output) / "results/continuation.json").read_text())
    assert saved["parent_run_id"] == parent
    assert {row["parent_vh_id"] for row in saved["hypotheses"]} == {
        identifier for status, identifier in identifiers.items() if status not in ("poc_generated", "rejected")}
    assert all(row["record"]["score"] == 1 for row in saved["hypotheses"])
    assert json.loads((Path(task.output) / "results/program/analysis.json").read_text())["analysis"]["overview"] == "saved architecture"
    fresh.close()
    old = Store(root)
    assert old.get_vh(identifiers["pending_poc"])["status"] == "pending_poc"
    old.close()


def test_continuation_rejects_replaced_parent_database(tmp_path):
    from types import SimpleNamespace
    root = tmp_path / "old"
    previous_run(root)
    task = continuation.prepare(root, output=str(tmp_path / "new"))
    task.parent_run_id = "wrong run"
    fresh = Store(Path(task.output))
    fresh.start_run(task.name, task.to_dict())
    with pytest.raises(ConfigError, match="selected finished run"):
        continuation.import_pending(task, fresh, [SimpleNamespace(name="parser")])
    assert fresh.vhs() == []
    fresh.close()


@pytest.mark.parametrize("legacy", [False, True])
def test_continued_entry_selection_contains_only_current_groups(tmp_path, legacy):
    root = tmp_path / "old"
    parent = previous_run(root)
    store = Store(root)
    store.set_harness("parser", "accepted", binary="fuzz", entries=["api::parse(int)"])
    store.close()
    directory = root / "results/program"
    directory.mkdir(parents=True)
    candidates = [{"function": "api::parse", "name": "parser", "description": "Decode records"},
                  {"function": "api::write", "name": "writer"}]
    (directory / "analysis.json").write_text(json.dumps({"analysis": {"candidates": candidates}}))
    if not legacy:
        (directory / "selection.json").write_text(json.dumps({"source": "ranked_analysis", "targets": candidates}))
    (root / "results/source.json").write_text(json.dumps({"source_content_sha256": "original"}))
    task = continuation.prepare(root, targets=["parser"], output=str(tmp_path / "new"))
    fresh = Store(Path(task.output))
    fresh.start_run(task.name, task.to_dict())
    metadata = Path(task.output) / "results/source.json"
    metadata.parent.mkdir(parents=True, exist_ok=True)
    metadata.write_text(json.dumps({"source_content_sha256": "original"}))
    continuation.import_pending(task, fresh, task.prebuilt)
    saved = json.loads((Path(task.output) / "results/program/selection.json").read_text())
    assert saved["source"] == "continued_targets" and saved["parent_run_id"] == parent
    assert saved["logic_groups"] == ["parser"] and saved["targets"] == candidates[:1]
    fresh.close()


@pytest.mark.parametrize("changed", ["", "binary", "runtime", "recorded_runtime", "recorded_change", "source", "disabled", "unknown_source"])
def test_completed_function_analysis_requires_identical_source_and_binary(tmp_path, changed):
    from fbv3.runtime.session import SessionResult
    root = tmp_path / "old"
    previous_run(root)
    old = Store(root)
    for identifier, subject in (("done", "parser/parsed"), ("local", "parser/decode@formats/text.c")):
        session = root / "lg/parser/sessions" / identifier
        (session / "out").mkdir(parents=True)
        (session / "out/finder_assessment.json").write_text(json.dumps({"version": 1, "status": "complete",
            "function": subject.split("/", 1)[1].split("@", 1)[0],
            "evidence": "Checked the complete indexed function.", "citations": ["parser.c:1"], "remaining": ""}))
        old.record_session(SessionResult(identifier, "finder", "codex", "completed", session_dir=str(session)), "directed", subject)
    old.record_session(SessionResult("partial", "finder", "codex", "completed"), "directed", "parser/partial")
    old.record_session(SessionResult("timeout", "finder", "codex", "timeout"), "directed", "parser/incomplete")
    old.close()
    (root / "results").mkdir(exist_ok=True)
    (root / "results/source.json").write_text(json.dumps({"source_content_sha256": "original"}))
    (root / "results/program").mkdir()
    (root / "results/program/analysis.json").write_text(json.dumps({"analysis": {"overview": "saved architecture"}}))
    task = continuation.prepare(root, output=str(tmp_path / "new"))
    if changed in ("runtime", "recorded_runtime", "recorded_change"):
        from fbv3.fuzz.runtime_identity import record
        original = root / "lg/parser/out/address"
        (original / "libparser.so").write_bytes(b"original runtime library")
        if changed.startswith("recorded_"):
            record(root / "lg/parser", "fuzz")
        if changed == "runtime":
            altered = tmp_path / "changed-runtime"
            shutil.copytree(original, altered)
            (altered / "libparser.so").write_bytes(b"changed runtime library")
            task.prebuilt[0].asan_out = str(altered)
        elif changed == "recorded_change":
            (original / "libparser.so").write_bytes(b"changed retained runtime library")
    fresh = Store(Path(task.output))
    fresh.start_run(task.name, task.to_dict())
    metadata = Path(task.output) / "results/source.json"
    metadata.parent.mkdir(parents=True, exist_ok=True)
    metadata.write_text(json.dumps({"source_content_sha256": "different" if changed == "source" else "original"}))
    if changed == "unknown_source":
        metadata.unlink()
    if changed == "binary":
        altered = tmp_path / "altered"
        altered.mkdir()
        (altered / "fuzz").write_bytes(b"new binary")
        task.prebuilt[0].asan_out = str(altered)
    if changed == "disabled":
        task.directed.reuse_completed_analysis = False
    continuation.import_pending(task, fresh, task.prebuilt)
    saved = json.loads((Path(task.output) / "results/continuation.json").read_text())
    assert saved["completed_functions"] == ({"parser": ["decode@formats/text.c", "parsed"]}
                                           if changed in ("", "recorded_runtime") else {})
    assert saved["source_unchanged"] == (changed not in ("source", "unknown_source"))
    assert (Path(task.output) / "results/program/analysis.json").exists() == saved["source_unchanged"]
    fresh.close()


@pytest.mark.parametrize("changed", ["", "binary", "runtime", "recorded_runtime", "recorded_change", "source", "unknown_source", "profile_link", "directory_link"])
def test_continuation_retains_only_compatible_owned_coverage(tmp_path, changed):
    import hashlib
    from fbv3.fuzz.coverage import measurement_key
    root = tmp_path / "old"
    previous_run(root)
    (root / "results").mkdir(exist_ok=True)
    (root / "results/source.json").write_text(json.dumps({"source_content_sha256": "original"}))
    binary_sha = hashlib.sha256(b"coverage").hexdigest()
    name = "profile-" + measurement_key("/ws/out/coverage/fuzz", "/ws/fuzz/global/corpus") + "-" + binary_sha + ".profdata"
    coverage = root / "lg/parser/coverage"
    coverage.mkdir()
    (coverage / name).write_bytes(b"saved indexed profile")
    if changed in ("profile_link", "directory_link"):
        outside = tmp_path / "outside"
        shutil.move(str(coverage), outside)
        if changed == "directory_link":
            coverage.symlink_to(outside, target_is_directory=True)
        else:
            coverage.mkdir()
            (coverage / name).symlink_to(outside / name)
    task = continuation.prepare(root, output=str(tmp_path / "new"))
    if changed in ("runtime", "recorded_runtime", "recorded_change"):
        from fbv3.fuzz.runtime_identity import record
        original = root / "lg/parser/out/coverage"
        (original / "libparser.so").write_bytes(b"original instrumented library")
        if changed.startswith("recorded_"):
            record(root / "lg/parser", "fuzz")
        if changed == "runtime":
            replacement = tmp_path / "changed-runtime"
            shutil.copytree(original, replacement)
            (replacement / "libparser.so").write_bytes(b"changed instrumented library")
            task.prebuilt[0].coverage_out = str(replacement)
        elif changed == "recorded_change":
            (original / "libparser.so").write_bytes(b"changed retained instrumented library")
    if changed == "binary":
        replacement = tmp_path / "rebuilt"
        replacement.mkdir()
        (replacement / "fuzz").write_bytes(b"new instrumented binary")
        task.prebuilt[0].coverage_out = str(replacement)
    fresh = Store(Path(task.output))
    fresh.start_run(task.name, task.to_dict())
    metadata = Path(task.output) / "results/source.json"
    metadata.parent.mkdir(parents=True, exist_ok=True)
    if changed != "unknown_source":
        metadata.write_text(json.dumps({"source_content_sha256": "different" if changed == "source" else "original"}))
    continuation.import_pending(task, fresh, task.prebuilt)
    saved = json.loads((Path(task.output) / "results/continuation.json").read_text())
    retained = saved["coverage_profiles"]
    assert bool(retained) == (changed in ("", "recorded_runtime"))
    if retained:
        item = retained["parser"]
        assert item["binary_sha256"] == binary_sha
        assert (Path(task.output) / item["profile"]).read_bytes() == b"saved indexed profile"
        assert item["profile_sha256"] == hashlib.sha256(b"saved indexed profile").hexdigest()
        from fbv3 import report
        assert "measured coverage retained for: parser" in report.render(report.summarize(fresh))
    fresh.close()


def test_cancelled_coverage_import_never_publishes_a_partial_profile(tmp_path, monkeypatch):
    import hashlib
    import threading
    from fbv3.budget import BudgetExpired
    from fbv3.fuzz import runtime_identity
    from fbv3.fuzz.coverage import measurement_key
    root, destination = tmp_path / "old", tmp_path / "new"
    previous_run(root)
    task = continuation.prepare(root, output=str(destination))
    name = ("profile-" + measurement_key("/ws/out/coverage/fuzz", "/ws/fuzz/global/corpus") + "-"
            + hashlib.sha256(b"coverage").hexdigest() + ".profdata")
    saved = root / "lg/parser/coverage" / name
    saved.parent.mkdir()
    saved.write_bytes(b"complete indexed profile")
    stopped = threading.Event()
    compatible = runtime_identity.compatible
    def interrupt(*args, **kwargs):
        result = compatible(*args, **kwargs)
        stopped.set()
        return result
    monkeypatch.setattr(runtime_identity, "compatible", interrupt)
    with pytest.raises(BudgetExpired):
        continuation._preserve_coverage(root, destination, task.prebuilt, stopped=stopped)
    assert saved.read_bytes() == b"complete indexed profile"
    assert not (destination / "lg/parser/coverage" / name).exists()
    assert not list(destination.rglob(".fbv3-profile-*"))
