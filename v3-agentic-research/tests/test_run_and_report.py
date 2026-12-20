"""Preflight, the result file, and the crash package.

A run must always leave a readable result behind, and a crash must arrive with
the input that caused it.
"""

from __future__ import annotations

import json
import subprocess
import signal

import pytest

from fbv3 import report, run as runmod
from fbv3.config import ConfigError, IntegrateConfig, Task
from fbv3.store import Store


def task(tmp_path, **kw) -> Task:
    out = tmp_path / "out"
    out.mkdir(exist_ok=True)
    (out / "fuzz").write_bytes(b"\x7fELF")
    coverage = tmp_path / "coverage"
    coverage.mkdir(exist_ok=True)
    (coverage / "fuzz").write_bytes(b"\x7fELF coverage")
    data = {"name": "t", "project": "zlib", "stages": ["directed"],
            "prebuilt": [{"name": "fuzz", "binary": "fuzz", "asan_out": str(out), "coverage_out": str(coverage)}]}
    data.update(kw)
    return Task.from_dict(data)


# -- preflight ---------------------------------------------------------------------------------


@pytest.fixture()
def stub(monkeypatch):
    """Docker and both logins succeed unless a test says otherwise."""
    monkeypatch.setattr(runmod.AgentPool, "run", lambda *a, **kw: pytest.fail("unexpected live agent session"))
    state = {"images": {"img", "runner", IntegrateConfig().base_image}, "logins": {"claude": "claude: max", "codex": "codex: ChatGPT"},
             "docker": (0, b"27.0", b"")}

    def fake_run(argv, *, timeout, input=None):
        if argv[:2] == ["docker", "version"]:
            rc, so, se = state["docker"]
            return subprocess.CompletedProcess(argv, rc, so, se)
        if argv[:3] == ["docker", "image", "inspect"]:
            return subprocess.CompletedProcess(argv, 0 if argv[3] in state["images"] else 1, b"", b"")
        return subprocess.CompletedProcess(argv, 0, b"", b"")

    monkeypatch.setattr(runmod.docker, "run", fake_run)
    monkeypatch.setattr(runmod.image, "ensure_image", lambda *a, **k: "fbv3-ws:test")
    monkeypatch.setattr(runmod.Workspace, "extract_llvm_tools", lambda *a, **k: None)

    def login(backend):
        value = state["logins"].get(backend)
        if value is None:
            raise runmod.auth.SubscriptionError(f"{backend} is not logged in")
        return value

    monkeypatch.setattr(runmod.auth, "CHECKS", {b: (lambda b=b: login(b)) for b in ("claude", "codex")})
    return state


def test_preflight_passes_when_everything_is_in_place(tmp_path, stub):
    pre = runmod.preflight(task(tmp_path, builder_image="img", runner_image="runner"))
    assert pre.ok, pre.text()
    assert "claude: max" in pre.text() and "codex: ChatGPT" in pre.text()


def test_preflight_accepts_a_header_only_cpp_library(tmp_path, stub):
    source = tmp_path / "header-only"
    source.mkdir()
    (source / "parser.hpp").write_text("inline int parse() { return 0; }\n")
    t = task(tmp_path, source_dir=str(source), language="auto", runner_image="runner", stages=["integrate"], prebuilt=[], lgs=[{"entry_functions": ["parse"]}])
    pre = runmod.preflight(t)
    assert pre.ok, pre.text()
    assert "1 C/C++ source/header files" in pre.text()


def test_preflight_fails_on_a_missing_image(tmp_path, stub):
    pre = runmod.preflight(task(tmp_path, builder_image="nope"))
    assert not pre.ok and "docker pull nope" in pre.text()


def test_prebuilt_triage_checks_its_toolchain_before_spending_sessions(tmp_path, stub):
    stub["images"].remove(IntegrateConfig().base_image)
    t = task(tmp_path, runner_image="runner")
    assert "triage toolchain image" in runmod.preflight(t).text()
    assert not runmod.preflight(t).ok
    t.triage.enabled = False
    assert not runmod.preflight(t).ok
    stub["images"].add(IntegrateConfig().base_image)
    assert runmod.preflight(t).ok


def test_retriage_preflight_needs_saved_runtime_but_not_hunt_inputs(tmp_path, stub):
    source = tmp_path / "source"
    source.mkdir()
    (source / "parser.h").write_text("int parse(const char *, unsigned);\n")
    t = task(tmp_path, builder_image="img", runner_image="runner", source_dir=str(source),
             stages=["integrate", "directed"], lgs=[{"entry_functions": ["parse"]}],
             integrate={"initial_build": str(tmp_path / "removed-build-draft.json")},
             directed={"corpus_dirs": [str(tmp_path / "removed-seeds")]})
    (tmp_path / "coverage/fuzz").unlink()
    assert not runmod.preflight(t, build_image=False).ok
    replay = runmod.preflight(t, build_image=False, triage_only=True)
    assert replay.ok, replay.text()
    assert not {"fuzz coverage", "integration draft", "seed corpus"} & {name for name, _, _ in replay.checks}
    (tmp_path / "out/fuzz").unlink()
    replay = runmod.preflight(t, build_image=False, triage_only=True)
    assert not replay.ok and "does not exist" in replay.text()


def test_one_subscription_is_enough_and_moves_every_role_to_it(tmp_path, stub):
    # Two backends is a default, not a requirement. A reader with one plan was
    # being told to fix an error that was only ever an opportunity.
    stub["logins"].pop("codex")
    t = task(tmp_path, builder_image="img", runner_image="runner")
    assert any(rc.backend == "codex" for rc in t.agents.roles.values())
    pre = runmod.preflight(t)
    assert pre.ok, pre.text()
    assert "every role runs on claude" in pre.text()
    assert {rc.backend for rc in t.agents.roles.values()} == {"claude"}
    assert t.agents.fallback is False  # nothing left to fail over to


def test_the_roles_that_moved_are_named(tmp_path, stub):
    stub["logins"].pop("claude")
    pre = runmod.preflight(task(tmp_path, builder_image="img", runner_image="runner"))
    assert pre.ok and "every role runs on codex" in pre.text()
    assert "verifier" in pre.text() and "finder" not in pre.text()


def test_no_subscription_at_all_still_fails(tmp_path, stub):
    stub["logins"].clear()
    pre = runmod.preflight(task(tmp_path))
    assert not pre.ok
    assert "claude is not logged in" in pre.text() and "codex is not logged in" in pre.text()


def test_both_logins_are_left_alone(tmp_path, stub):
    t = task(tmp_path, builder_image="img", runner_image="runner")
    before = {r: rc.backend for r, rc in t.agents.roles.items()}
    assert runmod.preflight(t).ok
    assert {r: rc.backend for r, rc in t.agents.roles.items()} == before
    assert t.agents.fallback is True


def test_requested_daybreak_is_visible_in_preflight(tmp_path, stub, monkeypatch):
    t = task(tmp_path, builder_image="img", runner_image="runner", agents={"codex_daybreak": True})
    monkeypatch.setattr(runmod.auth, "check_codex_daybreak", lambda: "requested; provider verifies access")
    result = runmod.preflight(t)
    assert result.ok and "Codex Daybreak" in result.text()
    stub["logins"].pop("codex")
    result = runmod.preflight(t)
    assert not result.ok and "no Codex backend" in result.text()


def test_preflight_fails_without_docker(tmp_path, stub):
    stub["docker"] = (1, b"", b"Cannot connect to the Docker daemon")
    pre = runmod.preflight(task(tmp_path))
    assert not pre.ok and "Cannot connect" in pre.text()


def test_preflight_stops_starting_checks_when_its_shared_budget_expires(tmp_path, stub, monkeypatch):
    now = [100.0]
    calls = []
    monkeypatch.setattr(runmod.time, "monotonic", lambda: now[0])
    def version(argv, *, timeout, **kwargs):
        calls.append((argv, timeout))
        now[0] = 102.0
        return subprocess.CompletedProcess(argv, 0, b"27.0", b"")
    monkeypatch.setattr(runmod.docker, "run", version)
    monkeypatch.setattr(runmod.image, "ensure_image", lambda **kw: pytest.fail("image build started after deadline"))
    monkeypatch.setattr(runmod.auth, "CHECKS", {"codex": lambda: pytest.fail("login started after deadline"),
                                               "claude": lambda: pytest.fail("login started after deadline")})
    pre = runmod.preflight(task(tmp_path), deadline=101.0)
    assert not pre.ok and "BudgetExpired" in pre.text()
    assert len(calls) == 1 and calls[0][1] == 1


def test_preflight_checks_the_prebuilt_paths(tmp_path, stub):
    t = task(tmp_path)
    t.prebuilt[0].binary = "missing"
    pre = runmod.preflight(t)
    assert not pre.ok and "does not exist" in pre.text()
    t = task(tmp_path)
    t.prebuilt[0].harness_sources = ("/nope/h.c",)
    assert "not found" in runmod.preflight(t).text()


def test_preflight_only_checks_the_backends_a_task_uses(tmp_path, stub):
    stub["logins"].pop("codex")
    t = task(tmp_path, runner_image="runner", agents={"fallback": False, "roles": {
        r: {"backend": "claude"} for r in ("lg_discoverer", "researcher", "harness", "reviewer", "seed",
                                           "mapper", "breaker", "finder", "verifier", "poc", "fp_seed")}})
    assert runmod.preflight(t).ok


# -- the result file ---------------------------------------------------------------------------


def filled_store(tmp_path):
    store = Store(tmp_path)
    store.start_run("zlib", {"project": "zlib"})
    store.set_harness("compress2", "accepted", binary="fuzz", overlay="/src/x.c", rounds=2,
                      builds={"address": "/a", "coverage": "/c"}, source_path="/src.c")
    vh = store.create_vh("compress2", function_name="deflate", finder_score=0.75, description="oob")
    store.move_vh(vh, "pending_poc")
    store.update_vh(vh, poc_status="crashed", evidence="see deflate.c:40")
    store.move_vh(vh, "poc_generated")
    store.create_vh("compress2", function_name="other")
    art = tmp_path / "crash.bin"
    art.write_bytes(b"\xff\xd8crash")
    store.add_crash("compress2", "key", "sig1", crash_class="heap-buffer-overflow", source="global",
                    vh_id=vh, artifact=str(art), top_frames=[["deflate", "deflate.c", "40"]],
                    output_tail="==1==ERROR: AddressSanitizer: heap-buffer-overflow")

    class R:
        session_id, role, backend, status = "s1", "finder", "codex", "completed"
        turns, duration_s, error = 5, 60.0, ""
        usage, session_dir = {}, "/tmp/s1"

    store.record_session(R(), "directed", "compress2")
    return store, vh


def test_the_summary_covers_every_part_of_a_run(tmp_path):
    store, vh = filled_store(tmp_path)
    s = report.summarize(store, status="completed", stages=["harness", "directed"],
                         logic_groups=[{"lg": "compress2", "vhs": 2, "pocs": 1, "crashes": 1,
                                        "functions_analysed": 7, "seeds": 12}], elapsed_s=600)
    assert s["status"] == "completed" and s["elapsed_minutes"] == 10.0
    assert s["distinct_bugs"] == 1 and s["vhs"] == {"total": 2, "by_status": {"pending_verify": 1,
                                                                             "poc_generated": 1},
                                                    "with_poc": 1}
    assert s["harnesses"][0]["builds"] == ["address", "coverage"]
    assert s["crashes"][0]["signature"] == "sig1" and s["crashes"][0]["where"] == "deflate"
    assert s["sessions"]["by_backend"] == {"codex": 1} and s["sessions"]["agent_minutes"] == 1.0


def test_the_package_keeps_the_input_and_writes_a_note(tmp_path):
    store, vh = filled_store(tmp_path)
    packaged = report.package(store, tmp_path)
    assert len(packaged) == 1
    blob = tmp_path / "results" / "pocs" / "compress2-sig1.bin"
    assert blob.read_bytes() == b"\xff\xd8crash"
    note = (tmp_path / "results" / "compress2-sig1.md").read_text()
    assert "heap-buffer-overflow" in note and "deflate" in note
    assert "see deflate.c:40" in note  # the verifier's evidence travels with the crash


def test_a_crash_whose_artifact_vanished_is_skipped(tmp_path):
    store = Store(tmp_path)
    store.start_run("t", {})
    store.add_crash("lg", "k", "sig", artifact=str(tmp_path / "gone.bin"))
    assert report.package(store, tmp_path) == []


def test_the_result_file_is_written_and_read_back(tmp_path):
    store, _ = filled_store(tmp_path)
    s = report.summarize(store, status="completed", elapsed_s=1)
    path = report.write_result(s, tmp_path)
    assert json.loads(path.read_text())["run_id"] == s["run_id"]
    assert report.load(tmp_path)["run_id"] == s["run_id"]


def test_a_run_without_a_result_file_is_summarized_from_the_store(tmp_path):
    store, _ = filled_store(tmp_path)
    store.close()
    loaded = report.load(tmp_path)
    assert loaded["vhs"]["total"] == 2 and loaded["distinct_bugs"] == 1


def test_loading_an_empty_directory_gives_nothing(tmp_path):
    assert report.load(tmp_path) == {}


def test_live_summary_retains_started_stages_and_finished_target_work(tmp_path):
    runner = runmod.Runner(task(tmp_path), out_dir=tmp_path / "live")
    try:
        runner.run_id = runner.store.start_run(runner.task.name, runner.task.to_dict())
        runner._start_stage("threat_model_discovery")
        runner._start_stage("integrate")
        runner._start_stage("directed")
        runner._groups.append({"lg": "parser", "functions_analysed": 3})
        runner._start_stage("triage")
        runner._start_stage("triage")
        summary = report.load(runner.run_dir)
        assert summary["status"] == "running"
        assert summary["stages"] == ["threat_model_discovery", "integrate", "directed", "triage"]
        assert summary["logic_groups"] == [{"lg": "parser", "functions_analysed": 3}]
    finally:
        runner.store.close()


def test_render_mentions_the_crashes_and_the_failures(tmp_path):
    store, _ = filled_store(tmp_path)
    s = report.summarize(store, status="completed", stages=["directed"], elapsed_s=60)
    s["sessions"]["by_status"]["timeout"] = 2
    text = report.render(s)
    assert "0 confirmed bug(s), 1 crash group(s)" in text and "heap-buffer-overflow" in text
    assert "reportable security findings: 0" in text and "distinct bug" not in text
    assert "session failures: timeout 2" in text
    s["crashes"] = []
    assert "no crashes" in report.render(s)


# -- the runner --------------------------------------------------------------------------------


@pytest.mark.parametrize("explicit", [False, True])
def test_failed_lg_discovery_does_not_invent_an_automatic_entry(tmp_path, stub, monkeypatch, explicit):
    from fbv3 import lg_discovery
    source = tmp_path / "src"
    source.mkdir()
    (source / "api.h").write_text("int parse(const char *data);\n")
    t = task(tmp_path, output=str(tmp_path / "run"), source_dir=str(source), prebuilt=[],
             stages=["threat_model_discovery", "integrate", "harness", "directed"],
             lgs=[{"entry_functions": ["parse"]}] if explicit else [])
    monkeypatch.setattr(runmod.Runner, "_source", lambda self: source)
    monkeypatch.setattr(runmod.Workspace, "start", lambda *a, **k: None)
    monkeypatch.setattr(runmod.Workspace, "stop", lambda *a, **k: None)
    monkeypatch.setattr(runmod.Workspace, "extract_llvm_tools", lambda *a, **k: None)
    monkeypatch.setattr(lg_discovery, "run", lambda *a, **k: {
        "status": "incomplete", "end_reason": "5 rounds in a row produced no new LG", "lgs": [], "targets": []})
    selected = []
    def collect(stage, targets, deadline=None):
        selected.extend(t.function for t in targets)
        raise runmod.StageIncomplete("explicit target reached batch generation")
    monkeypatch.setattr(runmod.HarnessStage, "run", collect)
    result = runmod.Runner(t).run()
    assert result["status"] == "incomplete"
    assert selected == (["parse"] if explicit else [])
    # Written LGs are kept as they are; lg_discovery runs only without them.
    assert result["stages"] == (["threat_model_discovery", "integrate", "harness"] if explicit
                                else ["threat_model_discovery"])
    saved = json.loads((tmp_path / "run/results/threat_model/lgs.json").read_text())
    assert saved["source"] == ("lgs" if explicit else "lg_discovery")
    if not explicit:
        assert "found no LG" in result["end_reason"]
    assert (tmp_path / "run/report.md").is_file()


def test_a_run_writes_a_result_even_when_a_stage_explodes(tmp_path, stub, monkeypatch):
    t = task(tmp_path, output=str(tmp_path / "run"))
    monkeypatch.setattr(runmod.Workspace, "layout", lambda self: self)
    monkeypatch.setattr(runmod.Runner, "_source", lambda self: tmp_path / "src")

    def explode(*a, **k):
        raise RuntimeError("the workspace container died")

    monkeypatch.setattr(runmod, "DirectedRun", explode)
    summary = runmod.Runner(t).run()
    assert summary["status"] == "error" and "container died" in summary["error"]
    assert (tmp_path / "run" / "result.json").is_file()
    assert json.loads((tmp_path / "run" / "result.json").read_text())["status"] == "error"


def test_security_refusal_stops_and_preserves_a_readable_report(tmp_path, stub, monkeypatch):
    from fbv3.budget import ProviderRefusal
    from fbv3.runtime.session import SessionResult
    t = task(tmp_path, output=str(tmp_path / "refused"))
    monkeypatch.setattr(runmod.Workspace, "layout", lambda self: self)
    monkeypatch.setattr(runmod.Runner, "_source", lambda self: tmp_path / "src")
    removed = []
    monkeypatch.setattr(runmod.docker, "kill_run_containers", lambda rid: removed.append(rid) or 0)
    def refused(task, lg, store, pool, **kwargs):
        pool._refused(SessionResult("s1", "finder", "codex", "content_filtered", error="Provider denied the request"))
        raise ProviderRefusal(pool.refusal)
    monkeypatch.setattr(runmod, "DirectedRun", refused)
    result = runmod.Runner(t).run()
    assert result["status"] == "incomplete" and "provider security refusal" in result["end_reason"]
    assert result["provider_refusal"]["session_id"] == "s1"
    assert removed and set(removed) == {result["run_id"]}
    assert "SCAN STOPPED" in report.render(result)
    assert "Provider denied the request" in (tmp_path / "refused/report.md").read_text()


def test_whole_run_budget_stops_work_preserves_report_and_restores_signals(tmp_path, stub, monkeypatch):
    t = task(tmp_path, output=str(tmp_path / "limited"), limits={"wall_time_seconds": 1})
    monkeypatch.setattr(runmod.Workspace, "layout", lambda self: self)
    monkeypatch.setattr(runmod.Runner, "_source", lambda self: tmp_path / "src")
    removed = []
    monkeypatch.setattr(runmod.docker, "kill_run_containers", lambda rid: removed.append(rid) or 0)
    class WaitingStage:
        def __init__(self, *a, **kw):
            self.stop = kw["stop"]
        def extend_deadline(self, end):
            return False
        def run(self):
            assert self.stop.wait(5), "whole-run timer did not stop the stage"
            return {"lg": "fuzz", "crashes": 0}
    monkeypatch.setattr(runmod, "DirectedRun", WaitingStage)
    before = {sig: signal.getsignal(sig) for sig in (signal.SIGINT, signal.SIGTERM)}
    runner = runmod.Runner(t)
    summary = runner.run()
    assert summary["status"] == "incomplete" and "budget exhausted" in summary["end_reason"]
    assert runner.pool.stopped.is_set() and runner.pool.deadline is not None
    assert removed and set(removed) == {summary["run_id"]}
    assert (tmp_path / "limited/report.md").is_file()
    assert {sig: signal.getsignal(sig) for sig in before} == before


def test_storage_exhaustion_stops_the_hunt_and_records_an_incomplete_result(tmp_path, stub, monkeypatch):
    import shutil
    from types import SimpleNamespace

    t = task(tmp_path, output=str(tmp_path / "storage-limited"))
    monkeypatch.setattr(runmod.Workspace, "layout", lambda self: self)
    monkeypatch.setattr(runmod.Runner, "_source", lambda self: tmp_path / "src")
    removed = []
    monkeypatch.setattr(runmod.docker, "kill_run_containers", lambda rid: removed.append(rid) or 0)
    class WaitingStage:
        def __init__(self, *a, **kw):
            self.stop = kw["stop"]
        def extend_deadline(self, end):
            return False
        def run(self):
            monkeypatch.setattr(shutil, "disk_usage", lambda path: SimpleNamespace(free=0))
            assert self.stop.wait(5), "storage exhaustion did not stop active work"
            return {"lg": "fuzz", "crashes": 0}
    monkeypatch.setattr(runmod, "DirectedRun", WaitingStage)
    result = runmod.Runner(t).run()
    assert result["status"] == "incomplete" and "workspace disk space exhausted" in result["end_reason"]
    assert removed and set(removed) == {result["run_id"]}
    saved = json.loads((tmp_path / "storage-limited/result.json").read_text())
    assert saved["end_reason"] == result["end_reason"]
    assert "free space before resuming" in (tmp_path / "storage-limited/report.md").read_text()
    assert not list((tmp_path / "storage-limited").glob(".fbv3-reserve-*"))


def test_shared_exploration_deadline_reserves_triage_once(tmp_path, monkeypatch):
    from types import SimpleNamespace
    t = task(tmp_path, output=str(tmp_path / "time-plan"), directed={"duration_seconds": 1800})
    runner = runmod.Runner(t)
    try:
        monkeypatch.setattr(runmod.time, "monotonic", lambda: 100.0)
        assert runner._exploration_deadline() is None
        runner.pool.deadline = 1300.0
        assert runner._harness_deadline(None) == 1300.0
        assert runner._harness_deadline(SimpleNamespace(usable=True)) == 700.0
        assert runner._exploration_deadline() == 700.0
        t.triage.enabled = False
        assert runner._exploration_deadline() == 1300.0
        t.triage.enabled = True
        t.triage.reserve_seconds = 0
        assert runner._exploration_deadline() == 1300.0
        t.directed.duration_seconds = 30
        assert runner._harness_deadline(SimpleNamespace(usable=True)) == 1270.0
    finally:
        runner.store.close()


def multi_runner(tmp_path, count, width):
    t = task(tmp_path, output=str(tmp_path / "parallel"),
             directed={"lg_parallelism": width, "duration_seconds": 43200}, triage={"enabled": False})
    t.prebuilt = [type(t.prebuilt[0])(**{**vars(t.prebuilt[0]), "name": f"lg{i}"}) for i in range(count)]
    return runmod.Runner(t)


@pytest.mark.parametrize("count,width", [(15, 5), (10, 10), (3, 2), (2, 1), (2, 10)])
def test_parallel_lgs_share_deadlines_and_preserve_order(tmp_path, monkeypatch, count, width):
    import threading
    runner = multi_runner(tmp_path, count, width)
    groups = runner._logic_groups([])
    clock = [100.0]
    monkeypatch.setattr(runmod.time, "monotonic", lambda: clock[0])
    runner.pool.deadline = 3700.0
    waves = (count + width - 1) // width
    seconds = 3600 / waves
    barriers = [threading.Barrier(min(width, count-i), action=lambda: clock.__setitem__(0, clock[0]+seconds))
                for i in range(0, count, width)]
    seen = {}
    class Directed:
        def __init__(self, task, lg, store, pool, **kw):
            self.lg = lg
            seen[lg.name] = (kw["deadline"], kw["lg_root"])
        def extend_deadline(self, end):
            return False
        def run(self):
            barriers[int(self.lg.name[2:]) // width].wait(5)
            return {"lg": self.lg.name, "crashes": 0}
    monkeypatch.setattr(runmod, "DirectedRun", Directed)
    try:
        assert not runner._run_parallel_groups(groups, src=tmp_path, ws_image="test", llvm=None)
        assert [g["lg"] for g in runner._groups] == [g.name for g in groups]
        for i, group in enumerate(groups):
            assert seen[group.name] == (100 + (1+i//width)*seconds, runner.run_dir / "lg" / group.name)
    finally:
        runner.store.close()


def test_parallel_slot_refills_before_other_worker_finishes(tmp_path, monkeypatch):
    import threading
    runner = multi_runner(tmp_path, 3, 2)
    groups = runner._logic_groups([])
    both = threading.Barrier(2)
    started = threading.Event()
    class Directed:
        def __init__(self, task, lg, store, pool, **kw):
            self.name, self.reserve = lg.name, kw["reserve_successor"]
        def extend_deadline(self, end):
            return False
        def run(self):
            if self.name == "lg0":
                assert self.reserve()
                both.wait(5)
            elif self.name == "lg1":
                both.wait(5)
                assert not self.reserve()
                assert started.wait(5)
            else:
                started.set()
            return {"lg": self.name}
    monkeypatch.setattr(runmod, "DirectedRun", Directed)
    try:
        assert not runner._run_parallel_groups(groups, src=tmp_path, ws_image="test", llvm=None)
        assert started.is_set()
    finally:
        runner.store.close()


def test_last_started_lgs_take_the_time_no_one_is_waiting_for(tmp_path, monkeypatch):
    import threading
    runner = multi_runner(tmp_path, 3, 2)
    groups = runner._logic_groups([])
    runner.pool.deadline = runmod.time.monotonic() + 3600
    third = threading.Event()
    extended = {}
    class Directed:
        def __init__(self, task, lg, store, pool, **kw):
            self.name, self.reserve = lg.name, kw["reserve_successor"]
        def extend_deadline(self, end):
            extended.setdefault(self.name, []).append(end)
            if self.name == "lg1":
                third.set()
            return True
        def run(self):
            if self.name == "lg0":
                assert self.reserve()
            elif self.name == "lg1":
                assert third.wait(5), "lg1 stayed on its share after every LG had a slot"
            return {"lg": self.name}
    monkeypatch.setattr(runmod, "DirectedRun", Directed)
    try:
        assert not runner._run_parallel_groups(groups, src=tmp_path, ws_image="test", llvm=None)
        assert "lg1" in extended and len(set(extended["lg1"])) == 1
    finally:
        runner.store.close()




def test_triage_consumes_crashes_while_parallel_workers_continue(tmp_path, monkeypatch):
    import threading
    from fbv3 import triage
    runner = multi_runner(tmp_path, 2, 2)
    runner.task.triage.enabled = True
    first_review = threading.Event()
    producers_finished = threading.Event()
    seen = []
    class Directed:
        def __init__(self, task, lg, store, pool, **kw):
            self.lg, self.store = lg, store
        def extend_deadline(self, end):
            return False
        def run(self):
            if self.lg.name == "lg0":
                self.store.add_crash("lg0", "first", "first", crash_class="heap-buffer-overflow")
                assert first_review.wait(5), "triage waited for exploration to finish"
                self.store.add_crash("lg0", "first", "first", crash_class="heap-buffer-overflow")
            else:
                assert first_review.wait(5)
                self.store.add_crash("lg1", "second", "second", crash_class="ABRT")
                producers_finished.set()
            return {"lg": self.lg.name}
    def review(stage, lg, *, only_id):
        seen.append((only_id, threading.get_ident()))
        assert stage.deadline == runner.pool.deadline
        if lg.name == "lg0":
            first_review.set()
            assert producers_finished.wait(5), "report verification blocked the fuzz workers"
        stage.interrupted = lg.name == "lg0"
    monkeypatch.setattr(runmod, "DirectedRun", Directed)
    monkeypatch.setattr(triage.TriageStage, "run", review)
    try:
        result = runner._run_parallel_groups(runner._logic_groups([]), src=tmp_path, ws_image="test", llvm=None)
        assert "lg0-first: report triage did not finish" in result
        assert [item[0] for item in seen] == ["lg0-first", "lg1-second"]
        assert len({item[1] for item in seen}) == 1
        assert seen[0][1] != threading.get_ident()
    finally:
        runner.store.close()


def test_a_deferred_harness_still_fuzzes_the_verified_integration(tmp_path, stub, monkeypatch):
    from fbv3 import triage
    from fbv3.harness.integrate import Integration
    from fbv3.harness.pipeline import HarnessOutcome
    src = tmp_path / "src"
    src.mkdir()
    harness = src / "fuzz.c"
    harness.write_text("/* retained integration */\n")
    t = task(tmp_path, output=str(tmp_path / "reserved-hunt"), stages=["integrate", "harness", "directed"],
             source_dir=str(src), prebuilt=[], lgs=[{"entry_functions": ["compress2"]}])
    clock, events = [100.0], []
    monkeypatch.setattr(runmod.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(runmod.Workspace, "layout", lambda self: self)
    monkeypatch.setattr(runmod.Workspace, "start", lambda *a, **k: "container")
    monkeypatch.setattr(runmod.Workspace, "stop", lambda *a: None)
    monkeypatch.setattr(runmod.Workspace, "extract_llvm_tools", lambda *a: None)
    monkeypatch.setattr(runmod.Runner, "_source", lambda self: src)
    t.integrate.initial_build = "saved-build.json"
    monkeypatch.setattr("fbv3.harness.integrate.read_initial_build", lambda path: {"ok": True})
    integrated = Integration("integrate", "integrated", binary="fuzz", source_path=str(harness),
        builds={"address": str(tmp_path / "out"), "coverage": str(tmp_path / "coverage")}, harness_path="fuzz.c", source_dir=str(src))
    monkeypatch.setattr(runmod.IntegrateStage, "run", lambda *a: integrated)
    def improve(stage, targets, deadline=None):
        assert deadline == 700.0
        clock[0] = deadline
        return [HarnessOutcome("compress2", "deferred")]
    monkeypatch.setattr(runmod.HarnessStage, "run", improve)
    class Directed:
        def __init__(self, task, lg, store, pool, **kwargs):
            self.lg, self.deadline = lg, kwargs["deadline"]
        def extend_deadline(self, end):
            return False
        def run(self):
            events.append(("hunt", self.lg.name, self.deadline))
            clock[0] = self.deadline
            return {"lg": self.lg.name, "crashes": 0}
    monkeypatch.setattr(runmod, "DirectedRun", Directed)
    monkeypatch.setattr(triage.TriageStage, "run", lambda *a, **kw: pytest.fail("no crashes to triage"))
    runner = runmod.Runner(t)
    runner.pool.deadline = 1300.0
    result = runner.run()
    assert result["status"] == "incomplete" and "harness" in result["end_reason"]
    assert events == [("hunt", "integrate", 1000.0)]


def test_a_stopped_run_is_recorded_as_cancelled(tmp_path, stub, monkeypatch):
    t = task(tmp_path, output=str(tmp_path / "run2"))
    monkeypatch.setattr(runmod.Workspace, "layout", lambda self: self)
    monkeypatch.setattr(runmod.Runner, "_source", lambda self: tmp_path / "src")
    runner = runmod.Runner(t)
    runner.stop.set()
    summary = runner.run()
    assert summary["status"] == "cancelled"
    assert summary["run_dir"] == str(tmp_path / "run2")


@pytest.mark.parametrize("stages,reason", [
    (["harness", "directed"], "no usable fuzz target"),
    (["harness"], "harness targets failed"),
])
def test_missing_harnesses_make_the_run_incomplete(tmp_path, stub, monkeypatch, stages, reason):
    t = Task.from_dict({"name": "t", "project": "p", "stages": stages,
                        "builder_image": "img", "lgs": [{"entry_functions": ["f"]}]})
    t.output = str(tmp_path / "run3")
    monkeypatch.setattr(runmod.Workspace, "layout", lambda self: self)
    monkeypatch.setattr(runmod.Workspace, "start", lambda self, *a, **k: "c")
    monkeypatch.setattr(runmod.Workspace, "stop", lambda self: None)
    monkeypatch.setattr(runmod.Workspace, "extract_llvm_tools", lambda self, image: None)
    monkeypatch.setattr(runmod.Runner, "_source", lambda self: tmp_path / "src")
    monkeypatch.setattr(runmod.HarnessStage, "run", lambda self, targets, deadline=None: [])
    summary = runmod.Runner(t).run()
    assert summary["status"] == "incomplete"
    assert reason in summary["end_reason"]


def test_a_previous_run_directory_is_not_reused(tmp_path):
    t = task(tmp_path, output=str(tmp_path / "run"))
    first = runmod.Runner(t)
    first.store.start_run("old", {})
    first.store.create_vh("fuzz", function_name="old_function")
    first.store.close()
    before = (tmp_path / "run" / "fbv3.sqlite").read_bytes()
    with pytest.raises(ConfigError, match="not empty"):
        runmod.Runner(t)
    assert (tmp_path / "run" / "fbv3.sqlite").read_bytes() == before


def test_an_existing_empty_directory_can_be_claimed_only_once(tmp_path):
    t = task(tmp_path, output=str(tmp_path / "run"))
    (tmp_path / "run").mkdir()
    first = runmod.Runner(t)
    try:
        with pytest.raises(ConfigError, match="not empty"):
            runmod.Runner(t)
    finally:
        first.store.close()


def test_recursion_groups_merge_transitively_in_every_order():
    from itertools import permutations

    crashes = [{"id": "a", "cycle": ["a"]}, {"id": "b", "cycle": ["b"]},
               {"id": "bridge", "cycle": ["a", "b"]}, {"id": "other", "cycle": []}]
    for ordering in permutations(crashes):
        groups = report.merge_recursions(list(ordering))
        assert {frozenset(c["id"] for c in g) for g in groups} == {
            frozenset(("a", "b", "bridge")), frozenset(("other",))}


def test_viewing_a_directory_with_no_run_creates_nothing(tmp_path):
    assert report.load(tmp_path) == {}
    assert list(tmp_path.iterdir()) == []


def test_the_logic_group_fuzzes_the_sanitizer_that_was_asked_for(tmp_path, stub):
    from fbv3.harness.pipeline import HarnessOutcome

    t = Task.from_dict({"name": "t", "project": "p", "stages": ["harness", "directed"],
                        "builder_image": "img", "runner_image": "runner",
                        "lgs": [{"entry_functions": ["f"]}],
                        "harness": {"sanitizers": ["address", "undefined"]},
                        "directed": {"sanitizer": "undefined"}})
    runner = runmod.Runner(t, out_dir=tmp_path / "run")
    h = HarnessOutcome("t1", "accepted", binary="fuzz", source_path="/s.c",
                       builds={"address": "/a", "undefined": "/u", "coverage": "/c"})
    lg = runner._logic_groups([h])[0]
    assert lg.sanitizer == "undefined" and str(lg.asan_out) == "/u"
    assert str(lg.coverage_out) == "/c"  # the index still comes from the coverage build


def test_a_missing_requested_sanitizer_cannot_silently_change_the_hunt(tmp_path, stub):
    from fbv3.harness.pipeline import HarnessOutcome

    t = Task.from_dict({"name": "t", "project": "p", "stages": ["directed"],
                        "prebuilt": [{"name": "f", "binary": "f", "asan_out": str(tmp_path)}],
                        "directed": {"sanitizer": "memory"}})
    runner = runmod.Runner(t, out_dir=tmp_path / "run2")
    h = HarnessOutcome("t1", "accepted", binary="fuzz", builds={"address": "/a"})
    with pytest.raises(runmod.StageIncomplete, match="missing required builds: coverage, memory"):
        runner._logic_groups([h])


def test_prebuilt_without_coverage_requires_an_explicit_baseline(tmp_path, stub):
    t = task(tmp_path, builder_image="img", runner_image="runner")
    t.prebuilt[0].coverage_out = ""
    pre = runmod.preflight(t)
    assert not pre.ok and "--coverage-build" in pre.text() and "--mode baseline" in pre.text()
    assert not any("login" in name for name, _, _ in pre.checks)
    t.directed.mode = "baseline"
    assert runmod.preflight(t).ok


def test_prebuilt_scan_requires_its_coverage_toolchain_even_without_triage(tmp_path, stub, monkeypatch):
    t = task(tmp_path, runner_image="runner", directed={"mode": "baseline"}, triage={"enabled": False})
    stub["images"].remove(t.integrate.base_image)
    pre = runmod.preflight(t)
    assert not pre.ok and "coverage toolchain image" in pre.text()
    stub["images"].add(t.integrate.base_image)
    assert runmod.preflight(t).ok
    asked = []
    monkeypatch.setattr(runmod.Workspace, "extract_llvm_tools", lambda self, image: asked.append(image))
    monkeypatch.setattr(runmod.Workspace, "stop", lambda self: None)
    monkeypatch.setattr(runmod.Runner, "_source", lambda self: tmp_path)
    monkeypatch.setattr(runmod.Runner, "_logic_groups", lambda self, harnesses: [])
    monkeypatch.setattr(runmod.docker, "kill_run_containers", lambda rid: 0)
    runmod.Runner(t, out_dir=tmp_path / "run").run()
    assert asked == [t.integrate.base_image]


def test_the_report_carries_the_reasoning_not_just_the_counts(tmp_path):
    """``render`` answers "did it find anything" and nothing else. The reasoning
    is the product -- a rejected hypothesis is a finding about the code too --
    and it was reachable only by opening the SQLite file by hand."""
    store, vh = filled_store(tmp_path)
    store.add_harness_round("compress2", 1, verdict="reject", build_ok=1, binary="fuzz",
                            gate={"smoke": {"verdict": "ok", "edges": 812, "exec_s": 5141},
                                  "findings": [{"principle": "P2", "severity": "high", "line": 7,
                                                "message": "the length is not derived from the input"}]},
                            review={"violations": [{"principle": "P1", "blocking": True,
                                                    "lines": "42-50", "description": "NUL truncation",
                                                    "consequence": "half the input space is dead"}]})
    rejected = store.create_vh("compress2", function_name="late", finder_score=0.5,
                               description="missing bound on ImgNum")
    store.update_vh(rejected, score=0.12, verifier_session="v1",
                    verification_notes="the IsStealth throw at fx.c:2427 aborts translation first")
    store.move_vh(rejected, "rejected", reason="verifier score 0.12 below the PoC threshold")

    summary = report.summarize(store, status="completed", stages=["harness", "directed"],
                               logic_groups=[{"lg": "compress2", "seeds": 12, "functions_analysed": 7,
                                              "functions_queued": 40,
                                              "coverage_initial": {"functions_covered": 169,
                                                                   "functions_total": 1000},
                                              "coverage_final": {"functions_covered": 441}}],
                               elapsed_s=600)
    md = report.markdown(store, summary, tmp_path)

    assert "1 crash(es) reproduced" in md
    # the harness, round by round, with the gate and the reviewer in their own words
    assert "**round 1**, reject, build ok, smoke ok, 812 edges" in md
    assert "P2 [high] line 7: the length is not derived from the input" in md
    assert "P1 [blocking] lines 42-50: NUL truncation" in md
    assert "half the input space is dead" in md
    # every hypothesis, including the one nothing crashed for
    assert "### late — rejected" in md
    assert "missing bound on ImgNum" in md
    assert "the IsStealth throw at fx.c:2427 aborts translation first" in md
    assert "verifier score 0.12 below the PoC threshold" in md
    # the crash, with the input a human can replay
    assert "heap-buffer-overflow" in md and "crash.bin" in md
    assert "AddressSanitizer" in md
    # and what it cost
    assert "coverage: 169 -> 441 of 1000 functions" in md
    assert "| finder | 1 | codex | 0 | 1.0 |" in md


def test_the_report_is_written_next_to_the_run(tmp_path):
    store, _vh = filled_store(tmp_path)
    summary = report.summarize(store, status="completed", stages=["directed"], elapsed_s=1)
    path = report.write_markdown(store, summary, tmp_path)
    assert path == tmp_path / "report.md" and path.read_text().startswith("# zlib")


def test_a_crash_with_no_stack_trace_still_says_where_it_came_from(tmp_path):
    """libyaml's stack overflow prints nothing: the fault lands inside ASan's
    own interceptor with the stack gone, so there are no frames to name it.
    "segv at ?" throws away the one thing that locates it -- the hypothesis the
    input was generated for."""
    store = Store(tmp_path)
    store.start_run("libyaml", {"project": "libyaml"})
    store.set_harness("yaml_parser_load", "accepted", binary="libyaml_fuzzer")
    vh = store.create_vh("yaml_parser_load", function_name="yaml_parser_load_sequence",
                         function_file="/src/libyaml/src/loader.c", sink_line=360,
                         finder_score=0.5, description="unbounded recursion")
    art = tmp_path / "crash-deep"
    art.write_bytes(b"[" * 1000)
    store.add_crash("yaml_parser_load", "segv", "sig9", crash_class="segv", source="poc_agent",
                    vh_id=vh, artifact=str(art), top_frames=[],
                    output_tail="Running: /input\n")
    summary = report.summarize(store, status="completed", stages=["directed"],
                               logic_groups=[{"lg": "yaml_parser_load"}], elapsed_s=600)
    md = report.markdown(store, summary, tmp_path)

    assert "### segv at yaml_parser_load_sequence" in md
    assert "died on a fatal signal without printing a report" in md
    assert "**yaml_parser_load_sequence**" in md and "loader.c:360" in md


def test_a_crash_report_names_its_frames_the_way_a_human_reads_them(tmp_path):
    """A frame is (function, file, line). Joining them as if they were strings
    is a TypeError, and the only run that had crashes was recorded before the
    markdown report existed, so nothing caught it until the report was
    regenerated for that run."""
    store, vh = filled_store(tmp_path)
    summary = report.summarize(store, status="completed", stages=["directed"],
                               logic_groups=[{"lg": "compress2"}], elapsed_s=600)
    md = report.markdown(store, summary, tmp_path)
    assert "### heap-buffer-overflow at deflate (deflate.c:40)" in md


def test_a_run_recorded_before_a_column_existed_is_still_readable(tmp_path):
    """The report is how a finished run is read. A run whose SQLite predates a
    schema change must not take it down -- `fbv3 view --write` on the only run
    with a PoC died on the missing `cycle` column."""
    store = Store(tmp_path)
    store.start_run("old", {})
    store.add_crash("lg", "key", "sig1", crash_class="segv", source="global",
                    top_frames=[["f", "f.c", "1"]])
    store._db.execute("ALTER TABLE crashes DROP COLUMN cycle")
    store._db.commit()
    rows = store.crashes()
    assert len(rows) == 1 and rows[0]["cycle"] == [] and rows[0]["top_frames"] == [["f", "f.c", "1"]]
