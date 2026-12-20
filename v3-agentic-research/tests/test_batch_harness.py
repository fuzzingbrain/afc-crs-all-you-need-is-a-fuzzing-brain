"""Multi-LG source, compiler, review and repair contracts. No Docker or live model."""
import json
import subprocess
from pathlib import Path

import pytest

from fbv3.budget import BudgetExpired
from fbv3.build import batch, evidence
from fbv3.config import Target
from fbv3.fuzz import coverage
from fbv3.runtime.local_worker import accepted_submission
from fbv3.tools import server
from test_harness_pipeline import HARNESS_CODE, make


def test_overlay_collisions_and_duplicate_outputs_split():
    a = batch.Submission("a", 1, "/src/shared.cc", "a", "one")
    b = batch.Submission("b", 1, "/src/shared.cc", "b", "two")
    c = batch.Submission("c", 1, "/src/c.cc", "c", "two")
    assert batch.batches([a, b, c], 8) == [[a, c], [b]]
    assert batch.batches([a, b, c], 1) == [[a], [b], [c]]
    assert not batch.diagnostics("/src/sub/shared.cc:12: error: wrong file", a)


def binary(out, name, marker):
    path = out / name
    path.write_bytes(b"\x7fELF LLVMFuzzerTestOneInput " + marker.encode())
    path.chmod(0o755)


@pytest.mark.parametrize("mode", ["success", "wrong_name", "mixed"])
def test_image_markers_are_unique_and_expected_name_is_mandatory(tmp_path, monkeypatch, mode):
    items = [batch.Submission(lg, 1, f"/src/{lg}.cc", "code", lg) for lg in ("a", "b")]
    root = tmp_path / "build"

    def compiler(argv, **kwargs):
        assert all(f"target={i.path}" in " ".join(argv) for i in items)
        a, b = json.loads((root / "inputs.json").read_text())
        binary(root / "out", "wrong" if mode == "wrong_name" else "a", a["marker"] +
               (b["marker"] if mode == "mixed" else ""))
        binary(root / "out", "b", b["marker"])
        binary(root / "out", "extra", b["marker"])
        return subprocess.CompletedProcess(argv, 0, b"", b"")

    monkeypatch.setattr(batch.docker, "run_container", compiler)
    result = batch.build_batch(items, image="builder", source_dir=None, recipe=None, build_dir=root,
        sanitizer="address", engine="libfuzzer", language="c++", context_guidance=False, run_id="r",
        timeout_s=10, memory_mb=2048, cpus=1, allow_network=False, stopped=None)
    assert result["a"].ok == (mode == "success")
    assert result["b"].ok and not (root / "out/extra").exists()
    assert evidence.read(root / "out", "b")["provided_sources"] == {"/src/b.cc": items[1].identity()["sha256"]}


@pytest.mark.parametrize("failure", ["none", "syntax", "link", "review", "infra", "recipe", "deadline", "persistent", "stale", "entry", "common", "flags"])
def test_three_lgs_repair_only_the_owner(tmp_path, monkeypatch, failure):
    # The fake agent below swaps the process-global tool context, so it runs one target at a time.
    stage, pool, store, ws, _ = make(tmp_path, monkeypatch, research=False, max_rounds=2, parallelism=1,
                                     sanitizers=["address", "undefined"])
    stage.task.stages = ("threat_model_discovery", "integrate", "harness")
    stage.task.language = "c"
    sessions, builds, reviews = [], [], []
    original = pool.run

    def agent(role, **kwargs):
        ctx = kwargs["ctx"]
        result = original(role, **kwargs)
        monkeypatch.setattr(server, "CTX", dict(ctx, session_id=result.session_id,
                                               session_dir=result.session_dir, role=role))
        if role == "harness":
            sessions.append((ctx["lg"], ctx["revision"], kwargs["task"]))
            assert "build_harness" not in kwargs["tools"]
            receipt = server.submit_candidate(HARNESS_CODE + "// " + ctx["lg"])
            assert accepted_submission(ctx["submission_role"], "submit_candidate", json.dumps(receipt),
                                       Path(result.session_dir))
            if failure == "stale" and ctx["lg"] == "b":
                path = result.out_dir / "candidate.json"
                path.write_text(json.dumps({**json.loads(path.read_text()), "code": "wrong revision"}))
        if role == "integrator":
            receipt = server.submit_recipe("make library", {lg: "link " + lg for lg in ctx["batch_lgs"]})
            assert accepted_submission(ctx["submission_role"], "submit_recipe", json.dumps(receipt),
                                       Path(result.session_dir))
        if role == "reviewer":
            lg = kwargs["subject"]
            reject = failure == "review" and lg == "b" and lg not in reviews
            reviews.append(lg)
            (result.out_dir / "review.json").write_text(json.dumps(
                {"verdict": "request_fix" if reject else "accept", "feedback": "fix b" if reject else ""}))
        return result

    def compiler(argv, **kwargs):
        param = next(arg for arg in argv if "target=/out" in arg)
        out = Path(param.split("source=")[1].split(",")[0])
        manifest = json.loads((out.parent / "inputs.json").read_text())
        san = next(arg for arg in argv if arg.startswith("SANITIZER=")).split("=")[1]
        lgs = [item["lg"] for item in manifest]
        builds.append((san, lgs))
        script = (out.parent / "stage/build.sh").read_text()
        assert script.count("make library") == 1
        assert [lg for lg in "abc" if "link " + lg in script] == lgs
        if failure == "flags" and len(builds) == 1:
            for idx, item in enumerate(manifest):
                (out / f".fbv3-link-{idx}.rc").write_text("1")
                (out / f".fbv3-link-{idx}.log").write_text(
                    f"header.h:86:3: error: missing configuration macro in {item['lg']}")
            return subprocess.CompletedProcess(argv, 1, b"", b"")
        if failure == "common" and len(builds) == 1:
            (out / ".fbv3-phase").write_text("common\n")
            return subprocess.CompletedProcess(argv, 2, b"", b"make: *** missing project dependency")
        if failure == "infra" and len(builds) == 1:
            return subprocess.CompletedProcess(argv, 137, b"", b"")
        if failure == "link" and len(builds) == 1:
            return subprocess.CompletedProcess(argv, 1, b"", b"undefined reference to shared")
        if failure == "deadline" and san == "undefined" and lgs == ["b"]:
            raise BudgetExpired()
        if failure in ("recipe", "deadline") and san == "undefined" and (len(builds) == 3 or
                (lgs == ["b"] and reviews.count("b") == 1)):
            return subprocess.CompletedProcess(argv, 1, b"", b"missing library")
        for item in manifest:
            if item["lg"] == "b" and (failure == "persistent" or (failure == "syntax" and item["revision"] == 1)):
                return subprocess.CompletedProcess(argv, 1, b"",
                    b"/src/fbv3_b.c:42:1: error: invalid B\n/src/fbv3_c.c:9: note: unrelated")
            binary(out, item["binary"], item["marker"])
        return subprocess.CompletedProcess(argv, 0, b"", b"")

    monkeypatch.setattr(pool, "run", agent)
    monkeypatch.setattr(batch.docker, "run_container", compiler)
    monkeypatch.setattr(coverage, "collect_functions", lambda *a, **k: (
        [coverage.FunctionRow(lg, "/src/parser.c", 1, 4,
            0 if failure == "entry" and lg == "b" and len(sessions) == 3 else 1) for lg in "abc"], ""))
    outcomes = stage.run([Target(lg) for lg in "abc"])
    if failure in ("persistent", "deadline", "stale"):
        expected = ["accepted", "deferred", "deferred"] if failure == "deadline" else ["accepted", "failed", "accepted"]
        assert [o.status for o in outcomes] == expected
        assert not outcomes[1].builds
        if failure == "stale":
            assert all("b" not in group for _, group in builds)
        store.close()
        return
    assert [o.status for o in outcomes] == ["accepted"] * 3
    if failure == "flags":
        assert builds == [(san, list("abc")) for san in ("address", "address", "coverage", "undefined")]
        assert pool.calls.count("integrator") == 2
    if failure == "common":
        assert builds == [(san, list("abc")) for san in ("address", "address", "coverage", "undefined")]
        plans = [json.loads(task) for role, task in pool.prompts if role == "integrator"]
        assert len(plans) == 2 and "missing project dependency" in plans[1]["failure"]
    if failure == "recipe":
        assert reviews == ["a", "b", "c", "b"]
        assert builds.count(("address", ["b"])) == 1
    assert [lg for lg, rev, _ in sessions if rev == 2] == (["b"] if failure in ("syntax", "review", "entry") else [])
    if failure == "syntax":
        assert pool.calls.count("integrator") == 1
        assert "invalid B" in sessions[-1][2] and "unrelated" not in sessions[-1][2]
        assert ("address", ["c"]) in builds
    if failure == "none":
        assert builds == [(san, list("abc")) for san in ("address", "coverage", "undefined")]
    if failure == "entry":
        assert reviews == ["a", "c", "b"]
        assert "never executed" in sessions[-1][2]
    if failure == "review":
        assert pool.calls.count("integrator") == 1
        first, second = [json.loads(row["gate"]) for row in store.harness_rounds("b")]
        assert first["submission"]["revision"] == 1 and second["submission"]["revision"] == 2
        assert [x["batch_size"] for x in second["build_attempts"]] == [1, 1, 1]
        assert not {x["attempt_id"] for x in first["build_attempts"]}.intersection(
            x["attempt_id"] for x in second["build_attempts"])
        assert reviews == ["a", "b", "c", "b"] and "fix b" in sessions[-1][2]
    for outcome in outcomes:
        assert set(outcome.builds) == {"address", "coverage", "undefined"}
        for directory in outcome.builds.values():
            assert evidence.read(Path(directory), outcome.binary)["binary"] == outcome.binary
    store.close()


def test_cpp_header_notes_follow_the_correct_compilation_only():
    item = batch.Submission("a", 1, "a.cc", "code", "a")
    log = ("/src/a.cc:1:4: error: no matching constructor\n"
           "/src/include/fmt/core.h:427:13: note: cannot convert uint8_t to char\n"
           "/src/b.cc:12:5: error: unrelated error\n"
           "/src/include/fmt/core.h:123:1: note: another issue")
    assert "cannot convert" not in batch.diagnostics(log, item)
    detail = batch.diagnostics(log, item, isolated=True)
    assert "cannot convert" in detail and "another issue" not in detail and "unrelated" not in detail


def _work(*names):
    from fbv3.harness import batch as harness_batch, pipeline
    return [harness_batch.Work(Target(name), pipeline.HarnessOutcome(name, "pending")) for name in names]


def test_every_pending_target_is_written_at_the_same_time(tmp_path, monkeypatch):
    import threading
    from fbv3.harness.batch import BatchStage
    stage, pool, store, ws, _ = make(tmp_path, monkeypatch, parallelism=3)
    batch_stage = BatchStage(stage)
    meet = threading.Barrier(3)
    seen = []
    def generate(work, revision):
        meet.wait(5)  # only passes when all three are inside generate together
        seen.append(work.lg)
    monkeypatch.setattr(batch_stage, "generate", generate)
    batch_stage.generate_all(_work("a", "b", "c"), 1)
    assert sorted(seen) == ["a", "b", "c"]
    events = [json.loads(line) for line in store.events.read_text().splitlines()]
    assert [e["parallelism"] for e in events if e["event"] == "harness_generate"] == [3]


def test_the_parallelism_limit_bounds_how_many_are_written_at_once(tmp_path, monkeypatch):
    import threading
    from fbv3.harness.batch import BatchStage
    stage, pool, store, ws, _ = make(tmp_path, monkeypatch, parallelism=2)
    batch_stage = BatchStage(stage)
    lock, running, peak = threading.Lock(), [0], [0]
    def generate(work, revision):
        with lock:
            running[0] += 1
            peak[0] = max(peak[0], running[0])
        threading.Event().wait(0.05)
        with lock:
            running[0] -= 1
    monkeypatch.setattr(batch_stage, "generate", generate)
    batch_stage.generate_all(_work("a", "b", "c", "d", "e"), 1)
    assert peak[0] == 2


def test_a_failing_target_does_not_stop_the_others_but_a_refusal_does(tmp_path, monkeypatch):
    from fbv3.budget import ProviderRefusal
    from fbv3.harness.batch import BatchStage
    stage, pool, store, ws, _ = make(tmp_path, monkeypatch, parallelism=3)
    batch_stage = BatchStage(stage)
    done = []
    def generate(work, revision):
        if work.lg == "b":
            raise ValueError("broken harness")
        done.append(work.lg)
    monkeypatch.setattr(batch_stage, "generate", generate)
    works = _work("a", "b", "c")
    batch_stage.generate_all(works, 1)
    assert sorted(done) == ["a", "c"]
    assert works[1].verdict == "build_unresolved" and "broken harness" in works[1].feedback
    def refuse(work, revision):
        if work.lg == "b":
            raise ProviderRefusal({"backend": "claude", "role": "harness"})
        if work.lg == "a":
            raise BudgetExpired("late")
        done.append("finished-" + work.lg)
    monkeypatch.setattr(batch_stage, "generate", refuse)
    with pytest.raises(ProviderRefusal):
        batch_stage.generate_all(_work("a", "b", "c"), 1)
    assert "finished-c" in done  # the others were allowed to finish before the stage stopped
