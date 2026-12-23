import json
import shutil
from pathlib import Path

import pytest

from fbv3 import cli, continuation
from fbv3.common.config import ConfigError, Task
from fbv3.core.fuzz.corpus import import_directories
from fbv3.core.fuzz.runtime_identity import record as record_runtime
from fbv3.common.store import Store
from harness_helpers import finished


def previous_run(root):
    task = Task.from_dict({"name": "parse", "project": "p", "language": "c", "backend": "claude,codex", "source_dir": str(root / "checkout"),
        "stages": ["harness", "directed"],
        "lgs": [{"name": "parser", "entry_functions": ["parse"]}]})
    store = Store(root)
    rid = store.start_run(task.name, task.to_dict())
    source = root / "shared/src"
    source.mkdir(parents=True)
    (source / "parse.c").write_text("/* source */\n")
    group = root / "harnesses/parser"
    for kind in ("address", "coverage"):
        path = group / "out" / kind / "fuzz"
        path.parent.mkdir(parents=True)
        path.write_bytes(kind.encode())
    record_runtime(group, "fuzz")
    (group / "harness").mkdir()
    (group / "harness/fuzz.c").write_text("/* harness */\n")
    (group / "build.sh").write_text("build the independently verified recipe\n")
    corpus = group / "fuzz/global/corpus"
    corpus.mkdir(parents=True)
    (corpus / "one").write_bytes(b"corpus")
    store.save_harness(finished("parser", "fuzz", group / "out/address", coverage=group / "out/coverage",
                                sources=[group / "harness/fuzz.c"], root=group / "harness", recipe=group / "build.sh"))
    store.end_run("incomplete", "the time limit was reached")
    store.close()
    return rid


def harnesses(task):
    from fbv3.harness.build.prebuilt import adopt
    return [adopt(p, Path(task.output) / "shared/final" / p.name, image=p.image, build_image=p.build_image) for p in task.prebuilt]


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
    data["daybreak"] = True
    store._x("UPDATE runs SET task=?", (json.dumps(data),))
    store.close()
    from fbv3.cli import build_parser
    def models(*argv):
        return vars(build_parser().parse_args(["resume", str(root), *argv]))
    assert continuation.prepare(root).daybreak
    changed = continuation.prepare(root, models=models("--backend", "claude"))
    assert not changed.daybreak and changed.backends_used() == {"claude"}
    assert continuation.prepare(root, models=models("--local-model", "m")).backends_used() == {"local"}
    with pytest.raises(ConfigError, match="--daybreak is for Codex"):
        continuation.prepare(root, models=models("--backend", "claude", "--daybreak"))


def test_resume_uses_relocated_builds_and_corpus_without_rebuilding(tmp_path):
    old, moved = tmp_path / "old", tmp_path / "moved"
    rid = previous_run(old)
    shutil.copytree(old, moved)
    task = continuation.prepare(moved, time_limit_s=180, mode="baseline")
    assert task.parent_run_id == rid and task.stages == ("directed",)
    assert task.parent_run_dir == str(moved)
    assert not task.builder_image and not task.runner_image  # each target brings its own
    assert (task.prebuilt[0].image, task.prebuilt[0].build_image) == ("img", "")
    assert task.limits.time_limit_seconds == task.directed.duration_seconds == 180 and task.directed.mode == "baseline"
    saved = task.prebuilt[0]
    assert saved.asan_out == str(moved / "harnesses/parser/out/address")
    assert saved.coverage_out == str(moved / "harnesses/parser/out/coverage")
    assert saved.build_recipe == str(moved / "harnesses/parser/build.sh")
    assert saved.corpus_dirs == (str(moved / "harnesses/parser/fuzz/global/corpus"),)
    assert Path(task.output).parent == moved.parent


def test_resume_retains_nested_same_named_harness_sources(tmp_path):
    root = tmp_path / "old"
    previous_run(root)
    harness = root / "harnesses/parser/harness"
    (harness / "fuzz.c").unlink()
    for name in ("one/driver.c", "two/driver.c"):
        path = harness / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(name)
    store = Store(root)
    store.save_harness(finished("parser", "fuzz", root / "harnesses/parser/out/address", root=harness,
                                sources=[harness / "one/driver.c", harness / "two/driver.c"]))
    store.close()
    saved = continuation.prepare(root).prebuilt[0]
    from fbv3.harness.build.sources import source_layout
    assert saved.harness_root == str(harness)
    assert set(source_layout(saved.harness_sources, Path(saved.harness_root))) == {"one/driver.c", "two/driver.c"}


def test_resume_does_not_silently_trust_an_incomplete_recorded_image_identity(tmp_path, monkeypatch, capsys):
    from fbv3 import run
    root = tmp_path / "old"
    previous_run(root)
    evidence = root / "results/runtime-environment.json"
    evidence.parent.mkdir(parents=True, exist_ok=True)
    evidence.write_text(json.dumps({"format": "fbv3-runtime-environment-v2",
                                   "images": {"img": {"requested": "img"}}}))
    monkeypatch.setattr(run, "preflight", lambda *a, **k: pytest.fail("an unverified replacement reached preflight"))
    assert cli.main(["resume", str(root), "--mode", "baseline"]) == 2
    assert "saved image is unavailable" in capsys.readouterr().err


@pytest.mark.parametrize("language", ["c", "jvm"])
def test_resume_pins_the_saved_images_and_uses_the_shared_runner(tmp_path, monkeypatch, language):
    from types import SimpleNamespace
    from fbv3.report import report
    from fbv3 import run
    from fbv3.triage import triage
    task = Task.from_dict({"name": "saved", "project": "saved", "language": language, "backend": "claude,codex", "stages": ["directed"],
        "prebuilt": [{"name": "fuzz", "binary": "fuzz", "asan_out": str(tmp_path), "image": "runtime21", "build_image": "compiler17"}]})
    monkeypatch.setattr(continuation, "prepare", lambda *args, **kwargs: task)
    monkeypatch.setattr("fbv3.common.recovery.recover", lambda run_dir: {})
    path = tmp_path / "results/runtime-environment.json"
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps({"format": "fbv3-runtime-environment-v2",
        "images": {"compiler17": {"id": "compiler17"}, "runtime21": {"id": "runtime21"}}}))
    monkeypatch.setattr(triage, "resolve_image", lambda saved, fallback, **kwargs: {"reference": "pinned-" + saved["id"]})
    monkeypatch.setattr(run, "preflight", lambda task, **kwargs: SimpleNamespace(ok=True, text=lambda: "ready"))
    actual = []
    class Shared:
        def __init__(self, task, **kwargs):
            actual.append((task.language, task.prebuilt[0].build_image, task.prebuilt[0].image))
        def run(self):
            return {"status": "completed", "run_dir": "run"}
    monkeypatch.setattr(run, "Runner", Shared)
    monkeypatch.setattr(report, "render", lambda summary: "completed")
    assert cli.main(["resume", str(tmp_path), "--backend", "local"]) == 0
    assert actual == [(language, "pinned-compiler17", "pinned-runtime21")]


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
    with pytest.raises(ConfigError, match="still running"):
        continuation.prepare(root)


def test_resume_can_use_a_completed_harness_before_directed_started(tmp_path):
    root = tmp_path / "old"
    previous_run(root)
    shutil.move(root / "harnesses/parser/out/address", root / "saved-build")
    store = Store(root)
    store.save_harness(finished("parser", "fuzz", root / "saved-build"))
    store.close()
    assert continuation.prepare(root).prebuilt[0].asan_out == str(root / "saved-build")


def test_resume_preserves_saved_entry_context_before_directed_started(tmp_path):
    root = tmp_path / "old"
    previous_run(root)
    store = Store(root)
    store.save_harness(finished("parser", "fuzz", root / "harnesses/parser/out/address", entries=["api::parse", "api::release"],
                                about="Decode externally supplied records through the public API."))
    store.close()
    saved = continuation.prepare(root).prebuilt[0]
    assert saved.entries == ("api::parse", "api::release")
    assert saved.description == "Decode externally supplied records through the public API."


def test_resume_takes_entries_and_description_from_the_lg(tmp_path):
    from fbv3.harness.model import LogicGroup
    root = tmp_path / "old"
    previous_run(root)
    store = Store(root)
    harness = store.harness("parser")
    harness.lg = LogicGroup("parser", ("api::parse", "api::release"), description="Caller bytes reach the decoder.")
    store.save_harness(harness)
    store.close()
    saved = continuation.prepare(root).prebuilt[0]
    assert saved.entries == ("api::parse", "api::release")
    assert saved.description == "Caller bytes reach the decoder."


def test_resume_without_a_finished_harness_writes_them_again(tmp_path):
    root = tmp_path / "old"
    rid = previous_run(root)
    store = Store(root)
    store._x("DELETE FROM harnesses")
    store.close()
    task = continuation.prepare(root, time_limit_s=180)
    assert task.parent_run_id == rid and task.stages == ("harness", "directed")
    assert [lg["name"] for lg in task.lgs] == ["parser"] and task.prebuilt == []
    assert task.source_dir == str(root / "shared/src")
    assert task.limits.time_limit_seconds == 180


def test_explicit_restart_retains_the_original_source_stages(tmp_path):
    root = tmp_path / "old"
    previous_run(root)
    task = continuation.prepare(root, restart=True)
    assert task.stages == ("harness", "directed") and not task.prebuilt
    assert task.parent_run_dir == ""
    with pytest.raises(ConfigError, match="cannot be combined"):
        continuation.prepare(root, restart=True, targets=["parser"])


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
    from fbv3.common.time_limit import TimeLimitReached
    source, corpus = tmp_path / "source", tmp_path / "corpus"
    source.mkdir()
    (source / "seed").write_bytes(b"complete input")
    stopped = threading.Event()
    if reason == "cancel":
        stopped.set()
    with pytest.raises(TimeLimitReached):
        import_directories([source], corpus, stopped=stopped,
                           deadline=time.monotonic() - 1 if reason == "deadline" else None)
    assert not list(corpus.iterdir())
    assert not list(tmp_path.glob(".fbv3-seed-*"))


def test_resume_check_starts_nothing(tmp_path, monkeypatch, capsys):
    from fbv3 import run
    from fbv3.triage import triage
    root = tmp_path / "old"
    previous_run(root)
    monkeypatch.setattr(triage, "_image_ref", lambda name, **kw: {"id": "id", "reference": name, "requested": name})
    monkeypatch.setattr(run, "preflight", lambda task, **kw: run.Preflight(True, []))
    monkeypatch.setattr(run, "Runner", lambda *a, **k: pytest.fail("the check started a scan"))
    before = {p.name for p in tmp_path.iterdir()}
    assert cli.main(["resume", str(root), "--time-limit", "10m", "--check-only"]) == 0
    printed = capsys.readouterr().out
    assert "nothing was started" in printed and '"time_limit": "10m"' in printed
    assert {p.name for p in tmp_path.iterdir()} == before


def test_unfinished_hypotheses_are_copied_as_unverified_with_provenance(tmp_path):
    root = tmp_path / "old"
    parent = previous_run(root)
    lgs = root / "results/threat_model/lgs.json"
    lgs.parent.mkdir(parents=True)
    lgs.write_text(json.dumps({"source": "lg_discovery", "lgs": [{"name": "parser", "harness": "parser"},
                                                                 {"name": "other", "harness": "other"}]}))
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
    assert continuation.import_pending(task, fresh, harnesses(task)) == 5
    assert continuation.import_pending(task, fresh, harnesses(task)) == 0
    rows = fresh.vhs()
    assert len(rows) == 5 and all(row["status"] == "pending_verify" for row in rows)
    assert all(row["score"] is None and not row["poc_status"] and not row["finder_session"] for row in rows)
    assert all(row["evidence"] == "old evidence" for row in rows)
    saved = json.loads((Path(task.output) / "results/continuation.json").read_text())
    assert saved["parent_run_id"] == parent
    assert {row["parent_vh_id"] for row in saved["hypotheses"]} == {
        identifier for status, identifier in identifiers.items() if status not in ("poc_generated", "rejected")}
    assert all(row["record"]["score"] == 1 for row in saved["hypotheses"])
    continued = json.loads((Path(task.output) / "results/threat_model/lgs.json").read_text())
    assert continued["source"] == "continued" and continued["parent_run_id"] == parent
    assert [lg["harness"] for lg in continued["lgs"]] == ["parser"]
    fresh.close()
    old = Store(root)
    assert old.get_vh(identifiers["pending_poc"])["status"] == "pending_poc"
    old.close()


def test_continuation_rejects_replaced_parent_database(tmp_path):
    root = tmp_path / "old"
    previous_run(root)
    task = continuation.prepare(root, output=str(tmp_path / "new"))
    task.parent_run_id = "wrong run"
    fresh = Store(Path(task.output))
    fresh.start_run(task.name, task.to_dict())
    with pytest.raises(ConfigError, match="selected finished run"):
        continuation.import_pending(task, fresh, [finished("parser")])
    assert fresh.vhs() == []
    fresh.close()


def test_continued_lgs_contain_only_current_groups(tmp_path):
    root = tmp_path / "old"
    parent = previous_run(root)
    store = Store(root)
    store.save_harness(finished("parser", "fuzz", root / "harnesses/parser/out/address", coverage=root / "harnesses/parser/out/coverage", entries=["api::parse(int)"]))
    store.close()
    directory = root / "results/threat_model"
    directory.mkdir(parents=True)
    lgs = [{"name": "record parsing", "harness": "parser", "entry_functions": ["api::parse"]},
           {"name": "record writing", "harness": "writer", "entry_functions": ["api::write"]}]
    (directory / "lgs.json").write_text(json.dumps({"source": "lg_discovery", "method": "lg_discovery", "lgs": lgs}))
    (root / "results/source.json").write_text(json.dumps({"source_content_sha256": "original"}))
    task = continuation.prepare(root, targets=["parser"], output=str(tmp_path / "new"))
    fresh = Store(Path(task.output))
    fresh.start_run(task.name, task.to_dict())
    metadata = Path(task.output) / "results/source.json"
    metadata.parent.mkdir(parents=True, exist_ok=True)
    metadata.write_text(json.dumps({"source_content_sha256": "original"}))
    continuation.import_pending(task, fresh, harnesses(task))
    saved = json.loads((Path(task.output) / "results/threat_model/lgs.json").read_text())
    assert saved["source"] == "continued" and saved["parent_run_id"] == parent
    assert saved["lgs"] == lgs[:1]
    fresh.close()


@pytest.mark.parametrize("changed", ["", "binary", "runtime", "recorded_runtime", "recorded_change", "source", "unknown_source"])
def test_completed_function_analysis_requires_identical_source_and_binary(tmp_path, changed):
    from fbv3.agent.session import SessionResult
    root = tmp_path / "old"
    previous_run(root)
    old = Store(root)
    for identifier, subject in (("done", "parser/parsed"), ("local", "parser/decode@formats/text.c")):
        session = root / "harnesses/parser/sessions" / identifier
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
    (root / "results/threat_model").mkdir()
    (root / "results/threat_model/lgs.json").write_text(json.dumps({"lgs": [{"name": "parser", "harness": "parser"}]}))
    task = continuation.prepare(root, output=str(tmp_path / "new"))
    if changed in ("runtime", "recorded_runtime", "recorded_change"):
        original = root / "harnesses/parser/out/address"
        (original / "libparser.so").write_bytes(b"original runtime library")
        if changed.startswith("recorded_"):
            (root / "harnesses/parser/state/runtime.json").unlink()
            record_runtime(root / "harnesses/parser", "fuzz")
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
    continuation.import_pending(task, fresh, harnesses(task))
    saved = json.loads((Path(task.output) / "results/continuation.json").read_text())
    assert saved["completed_functions"] == ({"parser": ["decode@formats/text.c", "parsed"]}
                                           if changed in ("", "recorded_runtime") else {})
    assert saved["source_unchanged"] == (changed not in ("source", "unknown_source"))
    assert (Path(task.output) / "results/threat_model/lgs.json").exists() == saved["source_unchanged"]
    fresh.close()


@pytest.mark.parametrize("changed", ["", "binary", "runtime", "recorded_runtime", "recorded_change", "source", "unknown_source", "profile_link", "directory_link"])
def test_continuation_retains_only_compatible_owned_coverage(tmp_path, changed):
    import hashlib
    from fbv3.core.fuzz.coverage import measurement_key
    root = tmp_path / "old"
    previous_run(root)
    (root / "results").mkdir(exist_ok=True)
    (root / "results/source.json").write_text(json.dumps({"source_content_sha256": "original"}))
    binary_sha = hashlib.sha256(b"coverage").hexdigest()
    name = "profile-" + measurement_key("/ws/out/coverage/fuzz", "/ws/fuzz/global/corpus") + "-" + binary_sha + ".profdata"
    coverage = root / "harnesses/parser/coverage"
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
        original = root / "harnesses/parser/out/coverage"
        (original / "libparser.so").write_bytes(b"original instrumented library")
        if changed.startswith("recorded_"):
            (root / "harnesses/parser/state/runtime.json").unlink()
            record_runtime(root / "harnesses/parser", "fuzz")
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
    continuation.import_pending(task, fresh, harnesses(task))
    saved = json.loads((Path(task.output) / "results/continuation.json").read_text())
    retained = saved["coverage_profiles"]
    assert bool(retained) == (changed in ("", "recorded_runtime"))
    if retained:
        item = retained["parser"]
        assert item["binary_sha256"] == binary_sha
        assert (Path(task.output) / item["profile"]).read_bytes() == b"saved indexed profile"
        assert item["profile_sha256"] == hashlib.sha256(b"saved indexed profile").hexdigest()
        from fbv3.report import report
        assert "measured coverage retained for: parser" in report.render(report.summarize(fresh))
    fresh.close()


def test_cancelled_coverage_import_never_publishes_a_partial_profile(tmp_path, monkeypatch):
    import hashlib
    import threading
    from fbv3.common.time_limit import TimeLimitReached
    from fbv3.core.fuzz import runtime_identity
    from fbv3.core.fuzz.coverage import measurement_key
    root, destination = tmp_path / "old", tmp_path / "new"
    previous_run(root)
    task = continuation.prepare(root, output=str(destination))
    name = ("profile-" + measurement_key("/ws/out/coverage/fuzz", "/ws/fuzz/global/corpus") + "-"
            + hashlib.sha256(b"coverage").hexdigest() + ".profdata")
    saved = root / "harnesses/parser/coverage" / name
    saved.parent.mkdir()
    saved.write_bytes(b"complete indexed profile")
    stopped = threading.Event()
    compatible = runtime_identity.compatible
    def interrupt(*args, **kwargs):
        result = compatible(*args, **kwargs)
        stopped.set()
        return result
    monkeypatch.setattr(runtime_identity, "compatible", interrupt)
    with pytest.raises(TimeLimitReached):
        continuation._preserve_coverage(root, destination, task.prebuilt, stopped=stopped)
    assert saved.read_bytes() == b"complete indexed profile"
    assert not (destination / "harnesses/parser/coverage" / name).exists()
    assert not list(destination.rglob(".fbv3-profile-*"))
