"""The harness stage: rounds, the gate, the reviewer, and what is trusted.

The builder, the workspace container and the agents are stubbed. What is under
test is the control flow AGF got wrong: a build alone is not a pass, the gate
re-runs the smoke test itself, a rejected round comes back as feedback, and a
submission's claims are checked against the files on disk.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from fbv3.config import Target, Task
from fbv3.harness import pipeline
from fbv3.runtime.session import SessionResult
from fbv3.store import Store

HARNESS_CODE = """
#include <stdint.h>
int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) { return 0; }
"""


class FakePool:
    def __init__(self, root: Path):
        self.root, self.files, self.status = root, {}, {}
        self.calls, self.prompts = [], []
        self.stopped = __import__("threading").Event()
        self._n = 0

    def run(self, role, *, scope, system, task, tools, ctx, session_root, subject="", deadline=None):
        self._n += 1
        sid = f"{role}-{self._n}"
        self.calls.append(role)
        self.prompts.append((role, task))
        d = Path(session_root) / sid
        (d / "out").mkdir(parents=True, exist_ok=True)
        payload = self.files.get(role)
        if callable(payload):
            payload = payload(self._n)
        for name, content in (payload or {}).items():
            (d / "out" / name).write_text(content if isinstance(content, str)
                                          else json.dumps(content))
        return SessionResult(sid, role, "claude", self.status.get(role, "completed"), session_dir=str(d))


class FakeWorkspace:
    """Enough of a Workspace for the gate: paths, and a scripted smoke run."""

    def __init__(self, root: Path):
        self.root = Path(root)
        self.container = "fake"
        self.smoke_output = ("#2 INITED cov: 21 ft: 22 exec/s: 0 rss: 33Mb\n"
                             "#512 NEW cov: 300 ft: 330 exec/s: 9000 rss: 35Mb\n")
        self.execs = []

    def layout(self):
        for name in ("builds", "final", "sessions", "logs", "out/llvm"):
            (self.root / name).mkdir(parents=True, exist_ok=True)
        return self

    def path(self, rel: str) -> Path:
        return self.root / rel

    def to_container(self, host) -> str:
        return "/ws/" + str(Path(host).resolve().relative_to(self.root.resolve()))

    def exec(self, argv, *, timeout=600, env=None, workdir="/ws", stdin=None):
        import subprocess

        self.execs.append(argv)
        return subprocess.CompletedProcess(argv, 0, self.smoke_output.encode(), b"")


def build_result(tmp_path, ok=True, binary="fuzz", **kw):
    from fbv3.build.builder import BuildResult

    out = Path(kw.pop("out_dir", tmp_path / "out"))
    out.mkdir(parents=True, exist_ok=True)
    if ok:
        (out / binary).write_bytes(b"\x7fELF binary")
    return BuildResult(ok, "address", str(out), binary=binary if ok else "", **kw)


def make(tmp_path, monkeypatch, **harness_cfg):
    task = Task.from_dict({
        "name": "t", "project": "zlib", "builder_image": "img", "stages": ["harness"],
        "targets": [{"function": "compress2", "description": "compress", "overlay": "/src/x.c"}],
        "harness": harness_cfg,
    })
    store = Store(tmp_path / "run")
    store.start_run("t", {})
    ws = FakeWorkspace(tmp_path / "ws").layout()
    pool = FakePool(tmp_path / "ws" / "sessions")
    stage = pipeline.HarnessStage(task, store, pool, ws, run_id="r1", run_dir=tmp_path / "run")
    built = []

    def fake_build(**kw):
        built.append(kw)
        return build_result(tmp_path, out_dir=Path(kw["build_dir"]) / "out",
                            binary=kw.get("expected_binary") or "fuzz")

    monkeypatch.setattr(pipeline, "build_harness", fake_build)
    return stage, pool, store, ws, built


def submission(tmp_path, code=HARNESS_CODE, binary="fuzz", notes="n", build="b01"):
    """A harness.json as the generator's tool would have written it."""
    out = tmp_path / "ws" / "builds" / "compress2" / build / "out"
    out.mkdir(parents=True, exist_ok=True)
    (out / binary).write_bytes(b"\x7fELF")
    return {"harness.json": {"overlay": "/src/x.c", "binary": binary, "code": code, "notes": notes,
                             "build_dir": str(out.parent), "findings": [], "smoke": {}}}


def test_local_harness_deadline_defers_work_without_stopping_the_hunt(tmp_path, monkeypatch):
    from fbv3 import budget
    stage, pool, store, ws, built = make(tmp_path, monkeypatch, research=False)
    clock = [100.0]
    monkeypatch.setattr(budget.time, "monotonic", lambda: clock[0])
    pool.deadline = 300.0
    pool.files["harness"] = submission(tmp_path)
    original = pool.run
    def consume(*args, **kwargs):
        assert kwargs["deadline"] == 150.0
        result = original(*args, **kwargs)
        clock[0] = 151.0
        return result
    monkeypatch.setattr(pool, "run", consume)
    outcomes = stage.run([Target("compress2"), Target("uncompress")], deadline=150.0)
    assert [outcome.status for outcome in outcomes] == ["deferred", "deferred"]
    assert not pool.stopped.is_set() and pool.deadline == 300.0
    assert not ws.execs and not built
    assert {record["target"] for record in store.harnesses() if record["status"] == "deferred"} == {"compress2", "uncompress"}


def test_harness_smoke_and_agent_tools_share_the_task_memory_limits(tmp_path, monkeypatch):
    stage, _, _, ws, _ = make(tmp_path, monkeypatch, research=False)
    stage.task.limits.ws_memory_mb = 256
    stage.task.directed.rss_limit_mb = 128
    result = pipeline.gate(ws, stage.task, code=HARNESS_CODE,
                           binary_container="/ws/out/address/fuzz", harness_names=["fuzz"])
    assert result["smoke"]["rss_limit_mb"] == 128
    assert "-rss_limit_mb=128" in ws.execs[-1][-1]
    context = stage._ctx(Target("compress2"), "compress2")
    assert context["probe_memory_mb"] == 256 and context["smoke_rss_limit_mb"] == 128


def test_selected_entry_must_execute_before_review(tmp_path, monkeypatch):
    from fbv3.fuzz import coverage
    stage, pool, store, ws, built = make(tmp_path, monkeypatch, research=False, max_rounds=2)
    stage.task.stages = ("analysis", "harness")
    pool.files["harness"] = submission(tmp_path)
    pool.files["reviewer"] = {"review.json": {"verdict": "accept"}}
    counts = iter([0, 12])
    def replay(workspace, **kwargs):
        assert kwargs["corpus_dir"].startswith("/ws/logs/smoke-")
        return [coverage.FunctionRow("compress2", "/src/compress.c", 1, 10, next(counts))], ""
    monkeypatch.setattr(coverage, "collect_functions", replay)
    outcome = stage.run_target(stage.task.targets[0])
    assert outcome.status == "accepted" and outcome.rounds == 2
    assert pool.calls == ["harness", "harness", "reviewer"]
    assert "never executed" in pool.prompts[1][1]
    assert len(built) == 2  # the independently checked coverage build is reused
    rounds = store.harness_rounds("compress2")
    assert not json.loads(rounds[0]["gate"])["entry_reachability"]["passed"]
    assert json.loads(rounds[1]["gate"])["entry_reachability"]["matches"][0]["execution_count"] == 12


def test_entry_coverage_infrastructure_failure_is_not_accepted(tmp_path, monkeypatch):
    from fbv3.fuzz import coverage
    stage, pool, _, _, _ = make(tmp_path, monkeypatch, research=False, max_rounds=1)
    stage.task.stages = ("analysis", "harness")
    pool.files["harness"] = submission(tmp_path)
    monkeypatch.setattr(coverage, "collect_functions", lambda *a, **k: ([], "workspace vanished"))
    assert not stage.run_target(stage.task.targets[0]).usable
    assert pool.calls == ["harness"]


def test_smoke_corpus_is_preserved_and_deduplicated(tmp_path, monkeypatch):
    _, _, _, ws, _ = make(tmp_path, monkeypatch)
    source = ws.path("logs/smoke-check")
    source.mkdir()
    (source / "one").write_bytes(b"valid input")
    (source / "two").write_bytes(b"valid input")
    saved = pipeline.preserve_smoke_corpus(ws, "compress2", {"smoke": {"corpus_dir": "/ws/logs/smoke-check"}})
    assert len(saved) == 1 and [path.read_bytes() for path in Path(saved[0]).iterdir()] == [b"valid input"]
    (source / "one").write_bytes(b"later change")
    assert [path.read_bytes() for path in Path(saved[0]).iterdir()] == [b"valid input"]


# -- the gate ----------------------------------------------------------------------------------


def test_the_gate_runs_its_own_smoke_test(tmp_path, monkeypatch):
    stage, pool, store, ws, _ = make(tmp_path, monkeypatch)
    g = pipeline.gate(ws, stage.task, code=HARNESS_CODE, binary_container="/ws/b/fuzz",
                      harness_names=["fuzz"])
    assert g["passed"] and g["smoke"]["verdict"] == "ok" and g["smoke"]["edges"] == 300
    assert any("-max_total_time=" in " ".join(a) for a in ws.execs)


def test_the_gate_fails_a_dead_harness(tmp_path, monkeypatch):
    stage, pool, store, ws, _ = make(tmp_path, monkeypatch)
    ws.smoke_output = "#2 INITED cov: 3 ft: 3 exec/s: 9000 rss: 33Mb\n"
    g = pipeline.gate(ws, stage.task, code=HARNESS_CODE, binary_container="/ws/b/fuzz",
                      harness_names=["fuzz"])
    assert not g["passed"] and g["smoke"]["verdict"] == "dead"
    assert "P4" in pipeline._feedback_from_gate(g)


def test_the_gate_fails_a_static_error_before_fuzzing(tmp_path, monkeypatch):
    stage, _, _, ws, _ = make(tmp_path, monkeypatch)
    g = pipeline.gate(ws, stage.task, code="int main(void){return 0;}", binary_container="/ws/b/fuzz",
                      harness_names=["fuzz"])
    assert not g["passed"] and not g["reviewable"]
    assert any(f["severity"] == "error" for f in g["findings"])


def test_a_smoke_crash_is_reviewable_not_an_automatic_pass(tmp_path, monkeypatch):
    """It is either a harness bug or a real shallow bug: an agent must look."""
    stage, _, _, ws, _ = make(tmp_path, monkeypatch)
    ws.smoke_output += "==1==ERROR: AddressSanitizer: SEGV on unknown address 0x0\n    #0 0x1 in f /src/a.c:1\n"
    g = pipeline.gate(ws, stage.task, code=HARNESS_CODE, binary_container="/ws/b/fuzz",
                      harness_names=["fuzz"])
    assert g["smoke"]["verdict"] == "crash"
    assert g["reviewable"] and not g["passed"]


# -- the rounds --------------------------------------------------------------------------------


def test_an_accepted_harness_finishes_in_one_round(tmp_path, monkeypatch):
    stage, pool, store, ws, built = make(tmp_path, monkeypatch, research=False)
    pool.files["harness"] = submission(tmp_path)
    pool.files["reviewer"] = {"review.json": {"verdict": "accept", "violations": [], "feedback": ""}}
    outcome = stage.run_target(Target("compress2", "compress", overlay="/src/x.c"))
    assert outcome.status == "accepted" and outcome.rounds == 1 and outcome.usable
    assert pool.calls == ["harness", "reviewer"]
    assert store.harnesses()[0]["status"] == "accepted"
    assert "address" in outcome.builds and "coverage" in outcome.builds
    assert [k["sanitizer"] for k in built] == ["coverage"]


@pytest.mark.parametrize("failed_sanitizer", ["coverage", "undefined"])
def test_required_compiler_failure_returns_to_the_agent(tmp_path, monkeypatch, failed_sanitizer):
    stage, pool, store, _, built = make(tmp_path, monkeypatch, research=False, max_rounds=2,
                                        sanitizers=["address", "undefined"])
    pool.files["harness"] = submission(tmp_path)
    pool.files["reviewer"] = {"review.json": {"verdict": "accept"}}
    original = pipeline.build_harness
    failed = []
    def compiler(**kw):
        if kw["sanitizer"] == failed_sanitizer and not failed:
            failed.append(kw["build_dir"])
            from fbv3.build.builder import BuildResult
            return BuildResult(False, failed_sanitizer, "", error="compile exited 1",
                               log_excerpt="clang: required runtime symbol is missing")
        return original(**kw)
    monkeypatch.setattr(pipeline, "build_harness", compiler)
    outcome = stage.run_target(stage.task.targets[0])
    assert outcome.status == "accepted" and outcome.rounds == 2
    assert set(outcome.builds) == {"address", "coverage", "undefined"}
    assert "required runtime symbol is missing" in [text for role, text in pool.prompts if role == "harness"][1]
    assert [row["verdict"] for row in store.harness_rounds("compress2")] == ["required_build_failed", "accept"]
    assert failed[0] != next(kw["build_dir"] for kw in built if kw["sanitizer"] == failed_sanitizer)


def test_exhausted_required_build_repairs_never_publish_an_accepted_target(tmp_path, monkeypatch):
    from fbv3.build.builder import BuildResult
    stage, pool, store, _, _ = make(tmp_path, monkeypatch, research=False, max_rounds=2)
    pool.files["harness"] = submission(tmp_path)
    pool.files["reviewer"] = {"review.json": {"verdict": "accept"}}
    monkeypatch.setattr(pipeline, "build_harness", lambda **kw:
        BuildResult(False, kw["sanitizer"], "", error="missing coverage runtime"))
    outcome = stage.run_target(stage.task.targets[0])
    assert not outcome.usable and outcome.status == "failed" and not outcome.builds
    assert store.harnesses()[0]["status"] == "failed"
    assert pool.calls.count("harness") == 2


def integrated_candidate(stage, ws, tmp_path):
    from fbv3.harness.integrate import Integration
    item = submission(tmp_path)["harness.json"]
    source = ws.path("builds/integrate/fuzz.c")
    source.parent.mkdir(parents=True, exist_ok=True)
    source.write_text(item["code"])
    coverage = ws.path("builds/integrate/coverage/out")
    coverage.mkdir(parents=True)
    (coverage / "fuzz").write_bytes(b"coverage binary")
    evidence = pipeline.gate(ws, stage.task, code=item["code"],
                             binary_container="/ws/out/address/fuzz", harness_names=["fuzz"])
    evidence["entry_reachability"] = {"function": "compress2", "passed": True}
    stage.integration = Integration("integrate", "integrated", binary="fuzz", source_path=str(source),
        harness_path=item["overlay"], source_dir=str(ws.path("src")), build_sh="build original source",
        builds={"address": str(Path(item["build_dir"]) / "out"), "coverage": str(coverage)},
        entry_function="compress2", gate_result=evidence)


def test_integrated_entry_goes_directly_to_independent_review(tmp_path, monkeypatch):
    stage, pool, store, ws, built = make(tmp_path, monkeypatch, research=True)
    integrated_candidate(stage, ws, tmp_path)
    original = Path(stage.integration.builds["address"])
    (original / "compiler-scratch").mkdir()
    (original / "compiler-scratch/large.o").write_bytes(b"retained original build data")
    (original / "fuzz.dict").write_text('"seed"\n')
    execs = len(ws.execs)
    pool.files["reviewer"] = {"review.json": {"verdict": "accept", "violations": []}}
    outcome = stage.run_target(Target("compress2", overlay="/src/x.c"))
    assert outcome.status == "accepted" and outcome.rounds == 1
    assert pool.calls == ["reviewer"] and len(ws.execs) == execs and not built
    assert (Path(outcome.builds["coverage"]) / "fuzz").read_bytes() == b"coverage binary"
    assert not (Path(outcome.builds["address"]) / "compiler-scratch").exists()
    assert (Path(outcome.builds["address"]) / "fuzz.dict").is_file()
    assert (original / "compiler-scratch/large.o").is_file()
    assert store.harness_rounds("compress2")[0]["generator_session"] == ""
    assert not stage._integrated_candidate(Target("different_entry"))


def test_rejected_integrated_entry_runs_research_and_repairs(tmp_path, monkeypatch):
    from fbv3.build import workspace_build
    stage, pool, store, ws, _ = make(tmp_path, monkeypatch, research=True, max_rounds=2)
    integrated_candidate(stage, ws, tmp_path)
    monkeypatch.setattr(workspace_build, "build_workspace", lambda **kw:
        build_result(tmp_path, out_dir=Path(kw["build_dir"]) / "out"))
    pool.files["researcher"] = {"report.md": "Ownership requirements"}
    pool.files["harness"] = submission(tmp_path, build="fixed")
    reviews = iter([{"review.json": {"verdict": "request_fix", "feedback": "Fix ownership", "violations": []}},
                    {"review.json": {"verdict": "accept", "violations": []}}])
    pool.files["reviewer"] = lambda _: next(reviews)
    outcome = stage.run_target(Target("compress2", overlay="/src/x.c"))
    assert outcome.status == "accepted" and outcome.rounds == 2
    assert pool.calls == ["reviewer", "researcher", "harness", "reviewer"]
    assert not stage.integration.usable and stage.integration.status == "rejected"
    assert "Fix ownership" in next(text for role, text in pool.prompts if role == "harness")
    assert [row["verdict"] for row in store.harness_rounds("compress2")] == ["request_fix", "accept"]


def test_rejected_fallback_releases_reserve_until_a_repair_is_usable(tmp_path, monkeypatch):
    from fbv3 import budget
    from fbv3.build import workspace_build
    stage, pool, store, ws, _ = make(tmp_path, monkeypatch, research=False, max_rounds=2)
    integrated_candidate(stage, ws, tmp_path)
    clock = [100.0]
    monkeypatch.setattr(budget.time, "monotonic", lambda: clock[0])
    pool.deadline = 300.0
    monkeypatch.setattr(workspace_build, "build_workspace", lambda **kw:
        build_result(tmp_path, out_dir=Path(kw["build_dir"]) / "out"))
    pool.files["harness"] = submission(tmp_path, build="fixed")
    reviews = iter([{"review.json": {"verdict": "request_fix", "feedback": "Fix ownership"}},
                    {"review.json": {"verdict": "accept"}}])
    pool.files["reviewer"] = lambda _: next(reviews)
    original, deadlines = pool.run, []
    def consume(role, **kwargs):
        deadlines.append((role, kwargs["deadline"]))
        result = original(role, **kwargs)
        if role == "harness":
            clock[0] = 170.0
        return result
    monkeypatch.setattr(pool, "run", consume)
    outcomes = stage.run([Target("compress2"), Target("uncompress")], deadline=150.0)
    assert [item.status for item in outcomes] == ["accepted", "deferred"]
    assert deadlines == [("reviewer", 150.0), ("harness", 300.0), ("reviewer", 300.0)]
    assert stage.deadline == 150.0 and pool.deadline == 300.0
    assert not pool.stopped.is_set()


@pytest.mark.parametrize("reuse", [True, False])
def test_integrated_harness_repair_reuses_cited_research_when_enabled(tmp_path, monkeypatch, reuse):
    from fbv3 import program_analysis
    from fbv3.build import workspace_build
    stage, pool, store, ws, _ = make(tmp_path, monkeypatch, research=True, max_rounds=2,
                                    reuse_program_analysis=reuse)
    integrated_candidate(stage, ws, tmp_path)
    monkeypatch.setattr(program_analysis, "research_for_target", lambda *a, **k: "Cited whole-program API constraints")
    monkeypatch.setattr(workspace_build, "build_workspace", lambda **kw:
        build_result(tmp_path, out_dir=Path(kw["build_dir"]) / "out"))
    pool.files["researcher"] = {"report.md": "Fresh API research"}
    pool.files["harness"] = submission(tmp_path, build="fixed")
    reviews = iter([{"review.json": {"verdict": "request_fix", "feedback": "Fix allocation churn", "violations": []}},
                    {"review.json": {"verdict": "accept", "violations": []}}])
    pool.files["reviewer"] = lambda _: next(reviews)
    outcome = stage.run_target(Target("compress2", overlay="/src/x.c"))
    assert outcome.status == "accepted"
    assert pool.calls == (["reviewer", "harness", "reviewer"] if reuse else
                          ["reviewer", "researcher", "harness", "reviewer"])
    expected = "Cited whole-program API constraints" if reuse else "Fresh API research"
    assert expected in next(text for role, text in pool.prompts if role == "harness")


def test_exhausted_integrated_review_cannot_fall_back_to_the_rejected_build(tmp_path, monkeypatch):
    stage, pool, store, ws, _ = make(tmp_path, monkeypatch, research=False, max_rounds=1)
    integrated_candidate(stage, ws, tmp_path)
    pool.files["reviewer"] = {"review.json": {"verdict": "request_fix", "feedback": "Invalid object state"}}
    result = stage.run_target(Target("compress2"))
    assert not result.usable and not stage.integration.usable
    saved = next(item for item in store.harnesses() if item["target"] == "integrate")
    assert saved["status"] == "rejected" and saved["builds"]


def test_a_rejected_round_comes_back_as_feedback(tmp_path, monkeypatch):
    stage, pool, store, ws, _ = make(tmp_path, monkeypatch, research=False, max_rounds=2)
    pool.files["harness"] = submission(tmp_path)
    reviews = iter([{"review.json": {"verdict": "request_fix", "feedback": "initialise the stream first",
                                     "violations": [{"principle": "P2", "blocking": True,
                                                     "description": "deflateInit is missing"}]}},
                    {"review.json": {"verdict": "accept", "violations": [], "feedback": ""}}])
    pool.files["reviewer"] = lambda n: next(reviews)
    outcome = stage.run_target(Target("compress2", "compress", entries=("deflate",), overlay="/src/x.c"))
    assert outcome.status == "accepted" and outcome.rounds == 2
    assert outcome.description == "compress" and outcome.entries == ("compress2", "deflate")
    second = [t for role, t in pool.prompts if role == "harness"][1]
    assert "deflateInit is missing" in second and "initialise the stream first" in second
    assert "Previous code" in second
    assert [r["verdict"] for r in store.harness_rounds("compress2")] == ["request_fix", "accept"]


def test_a_harness_that_never_builds_fails(tmp_path, monkeypatch):
    stage, pool, store, ws, _ = make(tmp_path, monkeypatch, research=False, max_rounds=2)
    pool.files["harness"] = {}  # no harness.json and no last_build.json
    outcome = stage.run_target(Target("compress2", overlay="/src/x.c"))
    assert outcome.status == "failed" and not outcome.usable
    assert store.harnesses()[0]["status"] == "failed"
    assert [r["verdict"] for r in store.harness_rounds("compress2")] == ["no_build", "no_build"]


def test_a_submission_without_the_binary_is_not_believed(tmp_path, monkeypatch):
    stage, pool, store, ws, _ = make(tmp_path, monkeypatch, research=False, max_rounds=1)
    bad = submission(tmp_path)
    bad["harness.json"]["binary"] = "not_built"
    pool.files["harness"] = bad
    outcome = stage.run_target(Target("compress2", overlay="/src/x.c"))
    assert outcome.status == "failed"
    assert store.harness_rounds("compress2")[0]["verdict"] == "missing_binary"


def test_the_last_successful_build_is_used_when_the_session_ends_early(tmp_path, monkeypatch):
    """A generator that ran out of turns after a good build has still produced one."""
    stage, pool, store, ws, _ = make(tmp_path, monkeypatch, research=False, max_rounds=1, review=False)
    out = tmp_path / "ws" / "builds" / "compress2" / "b01" / "out"
    out.mkdir(parents=True, exist_ok=True)
    (out / "fuzz").write_bytes(b"\x7fELF")
    pool.status["harness"] = "max_turns"
    pool.files["harness"] = {"last_build.json": {"ok": True, "overlay": "/src/x.c", "binary": "fuzz",
                                                 "build_dir": str(out.parent), "code": HARNESS_CODE,
                                                 "n": 1, "findings": []}}
    outcome = stage.run_target(Target("compress2", overlay="/src/x.c"))
    assert outcome.usable and outcome.status == "gate_only"


def test_without_the_reviewer_the_gate_decides(tmp_path, monkeypatch):
    stage, pool, store, ws, _ = make(tmp_path, monkeypatch, research=False, review=False)
    pool.files["harness"] = submission(tmp_path)
    outcome = stage.run_target(Target("compress2", overlay="/src/x.c"))
    assert outcome.status == "gate_only" and pool.calls == ["harness"]


def test_memory_exhaustion_cannot_pass_without_a_reviewer(tmp_path, monkeypatch):
    stage, pool, store, ws, _ = make(tmp_path, monkeypatch, research=False, review=False, max_rounds=1)
    pool.files["harness"] = submission(tmp_path)
    ws.smoke_output = ("#100 INITED cov: 100 ft: 120 exec/s: 10000\n"
                       "==FBV3-SMOKE-EXIT==71\nERROR: libFuzzer: out-of-memory\n")
    outcome = stage.run_target(Target("compress2", overlay="/src/x.c"))
    assert not outcome.usable and outcome.status == "failed"
    assert pool.calls == ["harness"]


def test_research_is_passed_to_the_generator(tmp_path, monkeypatch):
    stage, pool, store, ws, _ = make(tmp_path, monkeypatch, research=True, review=False)
    pool.files["researcher"] = {"report.md": "## Signature\ncompress2(dest, destLen, source, sourceLen)"}
    pool.files["harness"] = submission(tmp_path)
    stage.run_target(Target("compress2", overlay="/src/x.c"))
    assert pool.calls[0] == "researcher"
    generator_task = [t for role, t in pool.prompts if role == "harness"][0]
    assert "compress2(dest, destLen" in generator_task
    assert (ws.path("builds/compress2") / "research.md").is_file()


@pytest.mark.parametrize("verdict", ["request_fix", "accept"])
def test_exhausted_rounds_do_not_promote_a_reviewer_rejected_harness(tmp_path, monkeypatch, verdict):
    stage, pool, store, ws, built = make(tmp_path, monkeypatch, research=False, max_rounds=2)
    pool.files["harness"] = submission(tmp_path)
    pool.files["reviewer"] = {"review.json": {"verdict": verdict, "feedback": "initialise the stream first",
        "violations": [{"principle": "P1", "blocking": True, "description": "invalid API state"}]}}
    outcome = stage.run_target(Target("compress2", overlay="/src/x.c"))
    assert outcome.status == "failed" and not outcome.usable
    assert outcome.rounds == 2
    assert not built and not ws.path("final/compress2").exists()
    assert [row["verdict"] for row in store.harness_rounds("compress2")] == ["request_fix", "request_fix"]
    assert all(Path(row["source_path"]).is_file() for row in store.harness_rounds("compress2"))


def test_missing_review_keeps_the_explicit_unreviewed_status(tmp_path, monkeypatch):
    stage, pool, _, _, _ = make(tmp_path, monkeypatch, research=False, max_rounds=1)
    pool.files["harness"] = submission(tmp_path)
    outcome = stage.run_target(Target("compress2", overlay="/src/x.c"))
    assert outcome.status == "accepted_unreviewed" and outcome.usable


def test_one_target_failing_does_not_stop_the_others(tmp_path, monkeypatch):
    stage, pool, store, ws, _ = make(tmp_path, monkeypatch, research=False, review=False, max_rounds=1)

    def explode(n):
        raise RuntimeError("docker is gone")

    pool.files["harness"] = explode
    outcomes = stage.run([Target("a"), Target("b")])
    assert [o.status for o in outcomes] == ["failed", "failed"]
    assert len(store.harnesses()) == 2


# -- discovery ---------------------------------------------------------------------------------


def test_discovery_returns_the_agents_targets(tmp_path, monkeypatch):
    stage, pool, store, ws, _ = make(tmp_path, monkeypatch)
    stage.task.discovery.max_targets = 2
    pool.files["discoverer"] = {"targets.jsonl": '{"function": "a", "description": "d"}\n'
                                                 '{"function": "b", "description": "d"}\n'
                                                 '{"function": "a", "description": "dup"}\n'
                                                 '{"function": "c", "description": "d"}\n'}
    targets = stage.discover()
    assert [t.function for t in targets] == ["a", "b"]  # deduplicated, capped


def test_discovery_with_no_submission_gives_nothing(tmp_path, monkeypatch):
    stage, pool, store, ws, _ = make(tmp_path, monkeypatch)
    assert stage.discover() == []
