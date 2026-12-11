"""The command line: the flags must describe a whole task with no file."""

from __future__ import annotations

import json

import pytest

from fbv3 import cli
from fbv3.config import ConfigError


def task(*argv):
    args = cli.build_parser().parse_args(["run", *argv])
    return cli.task_from_args(args)


def test_daybreak_is_explicit_and_saved_in_the_task():
    assert not task("--project", "p", "--image", "i").agents.codex_daybreak
    assert task("--project", "p", "--image", "i", "--daybreak").to_dict()["agents"]["codex_daybreak"] is True
    args = cli.build_parser().parse_args(["resume", "saved-run", "--daybreak", "--dry-run"])
    assert args.daybreak


def test_explicit_provider_selection_replaces_inherited_provider_mode(tmp_path):
    saved = tmp_path / "task.json"
    saved.write_text(json.dumps({"name": "p", "project": "p", "builder_image": "i", "runner_image": "i",
                                 "agents": {"codex_daybreak": True}}))
    assert task(str(saved)).agents.codex_daybreak
    assert not task(str(saved), "--backend", "claude").agents.codex_daybreak
    assert task(str(saved), "--backend", "claude", "--daybreak").agents.codex_daybreak
    assert task(str(saved), "--backend", "claude", "--set", "agents.codex_daybreak=true").agents.codex_daybreak


def test_task_file_paths_follow_the_file_when_invoked_elsewhere(tmp_path, monkeypatch):
    config = tmp_path / "project/config/task.json"
    config.parent.mkdir(parents=True)
    config.write_text(json.dumps({"name": "p", "project": "p", "source_dir": "../src", "output": "../runs/result",
        "stages": ["integrate", "directed"], "integrate": {"initial_build": "attempt.json"},
        "analysis": {"initial_analysis": "analysis.json"},
        "directed": {"corpus_dirs": ["../seeds"]}, "triage": {"security_proxy": "policy.yaml"}}))
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)
    result = task(str(config), "--set", "triage.policy_dir=../policies")
    assert result.source_dir == str(tmp_path / "project/src")
    assert result.output == str(tmp_path / "project/runs/result")
    assert result.integrate.initial_build == str(config.parent / "attempt.json")
    assert result.analysis.initial_analysis == str(config.parent / "analysis.json")
    assert result.directed.corpus_dirs == (str(tmp_path / "project/seeds"),)
    assert result.triage.security_proxy == str(config.parent / "policy.yaml")
    assert result.triage.policy_dir == str(tmp_path / "project/policies")


def test_repository_url_and_revision_are_a_complete_scan():
    result = task("https://github.com/rxi/microtar.git", "--revision", "27076e1b9290e9c7842bb7890a54fcf172406c84")
    assert result.project == "microtar" and result.stages == ("analysis", "integrate", "harness", "directed")
    assert result.repository_url == "https://github.com/rxi/microtar.git"
    assert result.revision == "27076e1b9290e9c7842bb7890a54fcf172406c84"
    assert result.language == "auto"
    assert result.runner_image == result.integrate.base_image
    with pytest.raises(ConfigError, match="cannot be combined"):
        task("https://github.com/rxi/microtar", "--src", ".")


def test_explicit_harness_language_overrides_source_detection():
    assert task(".").language == "auto"
    assert task(".", "--language", "c").language == "c"
    assert task(".", "--language", "c++").language == "c++"
    assert task("--project", "p", "--image", "i").language == "c"


def test_explicit_repository_submodules_are_saved_and_validated():
    result = task("https://example.com/main.git", "--submodule", "deps/json=https://example.com/json.git")
    assert result.to_dict()["repository_submodules"] == {"deps/json": "https://example.com/json.git"}
    with pytest.raises(ConfigError, match="expects PATH"):
        task("https://example.com/main.git", "--submodule", "deps/json")
    with pytest.raises(ConfigError, match="conflicting repositories"):
        task("https://example.com/main.git", "--submodule", "deps/json=https://example.com/one.git",
             "--submodule", "deps/json=https://example.com/two.git")
    with pytest.raises(ConfigError, match="requires an HTTPS repository checkout"):
        task(".", "--submodule", "deps/json=https://example.com/json.git")


def test_a_project_and_an_image_are_enough():
    t = task("--project", "libpng", "--image", "gcr.io/oss-fuzz/libpng")
    assert t.project == "libpng" and t.name == "libpng"
    assert t.stages == ("analysis", "discovery", "harness", "directed")
    assert t.runner_image == "gcr.io/oss-fuzz/libpng"  # not base-runner: it is too old for new builds


@pytest.mark.parametrize("status,exit_code", [("completed", 0), ("incomplete", 1),
                                              ("error", 1), ("cancelled", 1)])
def test_run_exit_code_reflects_whether_the_scan_completed(monkeypatch, status, exit_code):
    from fbv3 import run as runmod

    summary = {"status": status, "run_dir": "/tmp/run"}
    monkeypatch.setattr(runmod, "preflight", lambda task: runmod.Preflight(True, []))
    monkeypatch.setattr(runmod, "Runner", lambda *a, **k: type("R", (), {"run": lambda self: summary})())
    monkeypatch.setattr(cli.report, "render", lambda result: result["status"])
    assert cli.main(["run", "--project", "p", "--image", "i"]) == exit_code


@pytest.mark.parametrize("profile_args", [[], ["--profile", "auto"]])
def test_scan_passes_one_deadline_through_preflight_and_runner(monkeypatch, profile_args):
    from fbv3 import run as runmod
    from fbv3 import resources
    now = [100.0]
    observed = []
    monkeypatch.setattr(runmod.time, "monotonic", lambda: now[0])
    monkeypatch.delenv("FBV3_RESOURCE_PROFILE", raising=False)
    def detect_capacity():
        now[0] += 5
        return "standard"
    monkeypatch.setattr(resources, "automatic", detect_capacity)
    def preflight(task, *, deadline):
        observed.append(deadline)
        now[0] += 8
        return runmod.Preflight(True, [])
    def runner(task, **kwargs):
        observed.append(kwargs["deadline"])
        assert task.limits.wall_time_seconds == 1200
        return type("R", (), {"run": lambda self: {"status": "completed", "run_dir": "/tmp/run"}})()
    monkeypatch.setattr(runmod, "preflight", preflight)
    monkeypatch.setattr(runmod, "Runner", runner)
    monkeypatch.setattr(cli.report, "render", lambda result: result["status"])
    assert cli.main(["scan", "--project", "p", "--image", "i", "--budget", "20", *profile_args]) == 0
    assert observed == [1300.0, 1300.0]


def test_check_honors_the_whole_preflight_budget(monkeypatch):
    from fbv3 import run as runmod
    observed = []
    monkeypatch.setattr(runmod.time, "monotonic", lambda: 100.0)
    def preflight(task, *, build_image, deadline):
        observed.append((build_image, deadline))
        return runmod.Preflight(True, [])
    monkeypatch.setattr(runmod, "preflight", preflight)
    assert cli.main(["check", "--project", "p", "--image", "i", "--budget", "1", "--fast"]) == 0
    assert observed == [(False, 160.0)]


@pytest.mark.parametrize("interrupted,expected_exit", [(False, 0), (True, 1)])
def test_retry_triage_uses_the_saved_run_and_preserves_its_status(tmp_path, monkeypatch, interrupted, expected_exit):
    from fbv3 import run as runmod, triage
    from fbv3.store import Store

    monkeypatch.delenv("FBV3_RESOURCE_PROFILE", raising=False)
    root = tmp_path / "run"
    runtime = root / "lg/f/out/address"
    runtime.mkdir(parents=True)
    (runtime / "fuzz").write_bytes(b"binary")
    (root / "shared/src").mkdir(parents=True)
    saved_build = root / "lg/f/build.sh"
    saved_build.write_text("#!/bin/sh\nexit 0\n")
    task = {"name": "t", "project": "p", "stages": ["directed"], "runner_image": "image", "resource_profile": "small",
            "output": "/gone/run", "directed": {"corpus_dirs": ["/gone/seeds"]},
            "prebuilt": [{"name": "f", "binary": "fuzz", "asan_out": "/gone",
                          "coverage_out": "/gone/coverage", "build_recipe": "/gone/build.sh",
                          "corpus_dirs": ["/gone/target-seeds"]}],
            "agents": {"codex_daybreak": True}}
    store = Store(root)
    store.start_run("t", task)
    store.add_crash("f", "key", "short", artifact="/gone")
    store.end_run("incomplete", "previous scan was incomplete")
    store.close()
    calls = []
    def preflight(task, **kwargs):
        assert kwargs["triage_only"] is True
        assert task.output == str(root) and task.source_dir == str(root / "shared/src")
        assert not task.directed.corpus_dirs and not task.prebuilt[0].corpus_dirs
        assert task.prebuilt[0].build_recipe == str(saved_build) and not task.prebuilt[0].coverage_out
        assert not task.agents.codex_daybreak
        assert {role.backend for role in task.agents.roles.values()} == {"claude"}
        assert task.agents.max_sessions == 1  # The small profile caps parallel sessions.
        return runmod.Preflight(True, [])
    monkeypatch.setattr(runmod, "preflight", preflight)
    def retry(self, lg, **kw):
        self.interrupted = interrupted
        assert runmod.docker.effective_limits(4096, 2) == (1024, 1)
        calls.append((lg.name, lg.asan_out))
    monkeypatch.setattr(triage.TriageStage, "run", retry)
    monkeypatch.setattr(runmod.docker, "kill_run_containers", lambda rid: 0)
    assert cli.main(["triage", str(root), "--backend", "claude", "--sessions", "2"]) == expected_exit
    assert calls == [("f", runtime)]
    assert runmod.docker.effective_limits(4096, 2)[0] == 4096
    result = json.loads((root / "result.json").read_text())
    assert result["status"] == "incomplete" and "triage" in result["stages"]
    assert result["operation"]["status"] == ("incomplete" if interrupted else "completed")
    assert not cli.report.pending_refresh(root)
    assert not cli.report._metadata_value(root, "active_operation")


def test_retry_triage_orders_unfinished_targets_and_shares_remaining_time(tmp_path, monkeypatch):
    import time
    from fbv3 import run as runmod, triage
    from fbv3.store import Store
    root = tmp_path / "run"
    (root / "shared/src").mkdir(parents=True)
    targets = ["a_policy", "b_fresh", "c_feedback", "d_resolved"]
    for name in targets:
        runtime = root / "lg" / name / "out/address"
        runtime.mkdir(parents=True)
        (runtime / "fuzz").write_bytes(b"binary")
    saved = {"name": "t", "project": "p", "stages": ["directed"], "runner_image": "image",
             "prebuilt": [{"name": name, "binary": "fuzz", "asan_out": "/gone"} for name in targets]}
    store = Store(root)
    store.start_run("t", saved)
    for name in targets:
        store.add_crash(name, name, "sig", artifact="/gone")
    for name, fields in [("a_policy", {"basic_verified": True, "production_verified": True}),
                         ("c_feedback", {"feedback_pending": True}),
                         ("d_resolved", {"status": "harness_only"})]:
        record = {"id": name + "-sig", "lg": name, "status": "needs_review",
                  "report": f"results/findings/{name}-sig/report.md",
                  "verification_version": triage.upstream.VERIFICATION_VERSION, **fields}
        store.set_triage(record["id"], name, record["status"], record)
    store.end_run("completed")
    store.close()
    clock = [100.0]
    calls = []
    monkeypatch.setattr(time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(runmod, "preflight", lambda *a, **k: runmod.Preflight(True, []))
    monkeypatch.setattr(runmod.docker, "kill_run_containers", lambda rid: 0)
    def consume(stage, lg, **kw):
        calls.append((lg.name, stage.deadline))
        clock[0] = stage.deadline
    monkeypatch.setattr(triage.TriageStage, "run", consume)
    assert cli.main(["triage", str(root), "--budget", "20"]) == 0
    assert calls == [("c_feedback", 500.0), ("b_fresh", 900.0), ("a_policy", 1300.0)]


def test_retry_triage_does_not_complete_before_its_report_is_saved(tmp_path, monkeypatch):
    from fbv3 import run as runmod
    from fbv3.store import Store
    root = tmp_path / 'run'
    (root/'shared/src').mkdir(parents=True)
    runtime = root/'lg/f/out/address'
    runtime.mkdir(parents=True)
    (runtime/'fuzz').write_bytes(b'binary')
    saved = {'name':'t','project':'p','stages':['directed'],'runner_image':'image',
             'prebuilt':[{'name':'f','binary':'fuzz','asan_out':str(runtime)}]}
    store = Store(root)
    store.start_run('t', saved)
    store.end_run('completed')
    store.close()
    monkeypatch.setattr(runmod,'preflight',lambda *a, **k:runmod.Preflight(True, []))
    monkeypatch.setattr(runmod.docker,'kill_run_containers',lambda rid:0)
    def fail(*args, **kwargs):
        raise OSError('report disk full')
    with monkeypatch.context() as failure:
        failure.setattr(cli.report,'write_result',fail)
        with pytest.raises(OSError,match='report disk full'):
            cli.main(['triage',str(root),'--budget','1'])
    store = Store(root)
    try:
        last = json.loads(store._rows("SELECT value FROM run_metadata WHERE key='last_operation'")[0]['value'])
        assert last['status'] == 'failed'
    finally:
        store.close()
    assert json.loads((root/last['provenance']).read_text())['operation']['status'] == 'failed'
    assert cli.report.pending_refresh(root)
    assert cli.main(['triage',str(root),'--budget','1']) == 0
    assert json.loads((root/'result.json').read_text())['status'] == 'completed'
    assert not cli.report.pending_refresh(root)


def test_naming_a_function_skips_discovery():
    t = task("--project", "zlib", "--image", "img", "--function", "compress2",
             "--describe", "the compression entry", "--overlay", "/src/compress_fuzzer.c")
    assert t.stages == ("harness", "directed")
    assert t.targets[0].function == "compress2"
    assert t.targets[0].description == "the compression entry"
    assert t.targets[0].overlay == "/src/compress_fuzzer.c"


def test_several_functions_keep_their_order_and_pairing():
    t = task("--project", "p", "--image", "i", "--function", "a", "--function", "b",
             "--describe", "da", "--describe", "db", "--overlay", "/src/a.c", "--overlay", "/src/b.c")
    assert [(x.function, x.description, x.overlay) for x in t.targets] == [
        ("a", "da", "/src/a.c"), ("b", "db", "/src/b.c")]


def test_a_prebuilt_target_runs_the_directed_stage_alone(tmp_path):
    out = tmp_path / "out"
    out.mkdir()
    (out / "fuzz_disassemble").write_bytes(b"\x7fELF")
    src = tmp_path / "src"
    src.mkdir()
    harness = tmp_path / "h.c"
    harness.write_text("int LLVMFuzzerTestOneInput(const uint8_t*d, size_t n){return 0;}")
    t = task("--project", "binutils", "--prebuilt", str(out), "--binary", "fuzz_disassemble",
             "--src", str(src), "--harness", str(harness), "--entry", "disassemble")
    assert t.stages == ("directed",)
    p = t.prebuilt[0]
    assert p.binary == "fuzz_disassemble" and p.entries == ("disassemble",)
    assert p.asan_out == str(out) and p.source_dir == str(src)
    assert p.harness_sources == (str(harness),)


def test_prebuilt_needs_a_binary_name(tmp_path):
    with pytest.raises(ConfigError, match="needs --binary"):
        task("--project", "p", "--prebuilt", str(tmp_path))


def test_prebuilt_cli_preserves_the_selected_runtime_and_explicit_target_metadata(tmp_path):
    config = tmp_path / "task.json"
    config.write_text(json.dumps({"name": "p", "project": "p", "builder_image": "i",
        "prebuilt": [{"name": "existing", "binary": "existing", "asan_out": str(tmp_path),
                      "sanitizer": "memory"}], "directed": {"sanitizer": "memory"}}))
    selected = task(str(config), "--prebuilt", str(tmp_path), "--binary", "new",
                    "--sanitizer", "address", "--set", "directed.sanitizer=undefined",
                    "--set", "engine=afl")
    assert [(p.name, p.sanitizer, p.engine) for p in selected.prebuilt] == [
        ("existing", "memory", "libfuzzer"), ("new", "undefined", "afl")]


def test_the_budget_flags_land_where_they_belong():
    t = task("--profile", "standard", "--project", "p", "--image", "i", "--function", "f", "--duration", "600", "--rounds", "2",
             "--sessions", "3", "--mode", "baseline", "--no-review", "--no-research", "--no-breaker")
    assert t.directed.duration_seconds == 600 and t.directed.mode == "baseline"
    assert not t.directed.breaker
    assert t.harness.max_rounds == 2 and not t.harness.review and not t.harness.research
    assert t.agents.max_sessions == 3
    assert task("--project", "p", "--image", "i", "--budget", "20").limits.wall_time_seconds == 1200
    with pytest.raises(ConfigError, match="positive"):
        task("--project", "p", "--image", "i", "--budget", "0")
    for invalid in ("nan", "inf", "-inf", "1e308"):
        with pytest.raises(ConfigError, match="finite"):
            task("--project", "p", "--image", "i", "--budget=" + invalid)
    for flag in ("--duration", "--rounds", "--sessions"):
        with pytest.raises(ConfigError, match="positive|at least"):
            task("--project", "p", "--image", "i", flag, "0")


def test_whole_scan_budget_sets_only_an_unspecified_directed_duration(tmp_path):
    args = ("--project", "p", "--image", "i")
    assert task(*args).directed.duration_seconds == 1800
    assert task(*args, "--budget", "60").directed.duration_seconds == 3600
    assert task(*args, "--budget", "60", "--duration", "240").directed.duration_seconds == 240
    assert task(*args, "--budget", "60", "--set", "directed.duration_seconds=120").directed.duration_seconds == 120
    path = tmp_path / "task.json"
    path.write_text(json.dumps({"name": "p", "project": "p", "builder_image": "i",
                                "directed": {"duration_seconds": 900}}))
    assert task(str(path), "--budget", "60").directed.duration_seconds == 900


@pytest.mark.parametrize("backend", ["claude", "codex"])
def test_one_backend_can_take_every_role(backend):
    t = task("--project", "p", "--image", "i", "--function", "f", "--backend", backend)
    assert {r.backend for r in t.agents.roles.values()} == {backend}


def test_source_directory_alone_is_a_complete_scan(tmp_path, capsys):
    source = tmp_path / "library"
    source.mkdir()
    assert cli.main(["scan", str(source), "--dry-run"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["project"] == "library"
    assert data["source_dir"] == str(source)
    assert data["stages"] == ["analysis", "integrate", "harness", "directed"]
    assert data["triage"]["enabled"]


def test_conflicting_source_directories_are_rejected(tmp_path):
    with pytest.raises(ConfigError, match="conflicts"):
        task(str(tmp_path), "--src", str(tmp_path / "other"))


def test_malformed_task_files_produce_actionable_errors(tmp_path, capsys):
    path = tmp_path / "task.json"
    path.write_text("{broken")
    assert cli.main(["run", str(path)]) == 2
    assert "cannot read task file" in capsys.readouterr().err


def test_stages_can_be_chosen_explicitly():
    t = task("--project", "p", "--image", "i", "--function", "f", "--stage", "harness")
    assert t.stages == ("harness",)


def test_discover_asks_for_a_number_of_targets():
    t = task("--profile", "standard", "--project", "p", "--image", "i", "--discover", "3")
    assert t.discovery.max_targets == 3 and "discovery" in t.stages


def test_set_overrides_any_field():
    t = task("--profile", "standard", "--project", "p", "--image", "i", "--function", "f",
             "--set", "directed.poc_threshold=0.7", "--set", "limits.ws_cpus=2",
             "--set", "agents.roles.poc.max_turns=120")
    assert t.directed.poc_threshold == 0.7 and t.limits.ws_cpus == 2
    assert t.agents.roles["poc"].max_turns == 120


def test_a_bad_set_is_reported():
    with pytest.raises(ConfigError, match="key=value"):
        task("--project", "p", "--image", "i", "--function", "f", "--set", "nonsense")


def test_a_task_file_can_be_overridden(tmp_path):
    path = tmp_path / "t.json"
    path.write_text(json.dumps({"name": "orig", "project": "zlib", "builder_image": "img",
                                "stages": ["harness", "directed"], "targets": [{"function": "a"}],
                                "directed": {"duration_seconds": 10}}))
    t = task(str(path), "--duration", "900", "--function", "b")
    assert t.name == "orig" and t.directed.duration_seconds == 900
    assert [x.function for x in t.targets] == ["a", "b"]


def test_a_missing_task_file_is_an_error(tmp_path):
    with pytest.raises(Exception):
        task(str(tmp_path / "nope.json"))


def test_a_project_is_required():
    with pytest.raises(ConfigError, match="--project is required"):
        task("--image", "img")


def test_dry_run_prints_the_task_and_starts_nothing(capsys):
    rc = cli.main(["run", "--project", "zlib", "--image", "img", "--function", "compress2", "--dry-run"])
    assert rc == 0
    printed = json.loads(capsys.readouterr().out)
    assert printed["project"] == "zlib" and printed["targets"][0]["function"] == "compress2"


def test_init_writes_a_task_file(tmp_path, capsys):
    path = tmp_path / "task.json"
    rc = cli.main(["init", "--project", "zlib", "--image", "img", "--function", "compress2",
                   "-f", str(path)])
    assert rc == 0 and json.loads(path.read_text())["project"] == "zlib"


def test_view_reports_a_missing_run(tmp_path, capsys):
    assert cli.main(["view", str(tmp_path / "nope")]) == 2


def test_view_renders_a_result(tmp_path, capsys):
    (tmp_path / "result.json").write_text(json.dumps({
        "run_id": "abc123abc123", "name": "zlib", "status": "completed", "end_reason": "",
        "elapsed_minutes": 3.0, "stages": ["directed"], "harnesses": [], "logic_groups": [],
        "crashes": [{"lg": "fuzz", "signature": "sig1", "class": "heap-buffer-overflow",
                     "source": "global", "vh_id": None, "where": "deflate", "artifact": "/x"}],
        "vhs": {"total": 2, "by_status": {"poc_generated": 1}, "with_poc": 1},
        "sessions": {"total": 5, "by_backend": {"claude": 5}, "by_role": {}, "by_status": {"completed": 5},
                     "agent_minutes": 12.0},
        "distinct_bugs": 1}))
    assert cli.main(["view", str(tmp_path)]) == 0
    text = capsys.readouterr().out
    assert "heap-buffer-overflow" in text and "0 confirmed bug(s), 1 crash group(s)" in text
    assert cli.main(["view", str(tmp_path), "--json"]) == 0


def test_configuration_errors_exit_cleanly(capsys):
    assert cli.main(["run", "--image", "img"]) == 2
    assert "configuration error" in capsys.readouterr().err
