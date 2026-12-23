"""The command line of a scan: options, task files, the check before the start, the exit code."""

from __future__ import annotations

import json

import pytest

from fbv3 import cli
from fbv3.report import report
from fbv3.common import settings
from fbv3.common.config import ConfigError

IMAGE = ("--project", "p", "--image", "i")


def scan(*argv):
    argv = [*argv]
    if not any(a.endswith(".json") for a in argv):
        argv += [] if "--language" in argv else ["--language", "c"]
        argv += [] if {"--backend", "--local-url", "--local-model"} & set(argv) else ["--backend", "claude,codex"]
    return cli.task_from_args(cli.build_parser().parse_args(["scan", *argv]))


def write(path, **data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"language": "c", "backend": "claude,codex", **data}))
    return str(path)


@pytest.fixture
def ready(monkeypatch):
    """Every check passes and a scan ends at once; the list holds what the runner was given."""
    from fbv3 import run as runmod
    started = []
    monkeypatch.setattr(runmod, "preflight", lambda task, **kw: runmod.Preflight(True, []))
    monkeypatch.setattr(runmod, "Runner", lambda task, **kw: started.append((task, kw)) or type("R", (), {
        "run": lambda self: {"status": "completed", "run_dir": "/tmp/run"}})())
    monkeypatch.setattr(report, "render", lambda result: result["status"])
    return started


def test_the_only_commands_are_the_fifteen_we_publish():
    commands = next(a for a in cli.build_parser()._actions if a.dest == "command").choices
    assert set(commands) == {"setup", "doctor", "scan", "resume", "triage", "cancel", "watch", "open", "findings", "compare",
                             "reproduce", "minimize", "verify-fix", "export", "clean"}


def test_every_setting_is_an_option_of_scan_or_the_lgs_of_a_file():
    args = vars(cli.build_parser().parse_args(["scan", "x"]))
    assert set(settings.SETTINGS) - set(args) == {"lgs"}


def test_task_file_paths_follow_the_file_when_invoked_elsewhere(tmp_path, monkeypatch):
    for name in ("project/src", "project/seeds", "elsewhere"):
        (tmp_path / name).mkdir(parents=True)
    path = write(tmp_path / "project/config/task.json", source="../src", output="../runs/result", corpus=["../seeds"],
                 lgs=[{"entry_functions": ["parse"]}])
    monkeypatch.chdir(tmp_path / "elsewhere")
    task = scan(path)
    assert task.source_dir == str(tmp_path / "project/src") and task.project == "src"
    assert task.output == str(tmp_path / "project/runs/result")
    assert task.directed.corpus_dirs == (str(tmp_path / "project/seeds"),)


def test_an_option_wins_over_the_task_file(tmp_path):
    path = write(tmp_path / "t.json", project="zlib", image="img", time_limit="10m", max_lgs=2)
    task = scan(path, "--time-limit", "15m", "--max-lgs", "1", "--backend", "codex")
    assert task.limits.time_limit_seconds == 900 and task.max_lgs == 1
    assert task.backend == "codex" and task.project == "zlib"


@pytest.mark.parametrize("content,message", [
    ("{broken", "cannot read task file"), ("[]", "must contain a JSON object"),
    ('{"budget": 20}', "unknown key.*budget"), ('{"directed": {}}', "unknown key.*directed"),
    ('{"language": "c", "backend": "claude", "project": "p", "image": "i", "time_limit": 20}', "has no unit"),
    ('{"language": "c", "backend": "claude", "project": "p", "image": "i", "max_lgs": "2"}', "--max-lgs must be a whole number"),
    ('{"language": "c", "backend": "claude", "project": "p", "image": "i", "corpus": "seeds"}', "--corpus must be a list"),
    ('{"language": "c", "backend": "claude", "project": "p", "image": "i", "mode": "fast"}', "--mode must be one of"),
])
def test_a_wrong_task_file_says_what_to_change(tmp_path, content, message):
    path = tmp_path / "task.json"
    path.write_text(content)
    with pytest.raises(ConfigError, match=message):
        scan(str(path))


def test_repository_url_and_revision_are_a_complete_scan():
    task = scan("https://github.com/rxi/microtar.git", "--revision", "27076e1b9290e9c7842bb7890a54fcf172406c84")
    assert task.project == "microtar" and task.stages == ("threat_model_discovery", "harness", "directed")
    assert task.repository_url == "https://github.com/rxi/microtar.git"
    assert task.revision == "27076e1b9290e9c7842bb7890a54fcf172406c84"
    assert not task.builder_image and not task.runner_image  # the build agent chooses


def test_explicit_repository_submodules_are_saved_and_validated(tmp_path):
    main, json_git = "https://example.com/main.git", "deps/json=https://example.com/json.git"
    assert scan(main, "--submodule", json_git).to_dict()["repository_submodules"] == {
        "deps/json": "https://example.com/json.git"}
    with pytest.raises(ConfigError, match="expects PATH"):
        scan(main, "--submodule", "deps/json")
    with pytest.raises(ConfigError, match="conflicting repositories"):
        scan(main, "--submodule", json_git, "--submodule", "deps/json=https://example.com/two.git")


def test_a_project_and_an_image_are_enough():
    task = scan("--project", "libpng", "--image", "gcr.io/oss-fuzz/libpng")
    assert task.project == task.name == "libpng" and task.stages == ("threat_model_discovery", "harness", "directed")
    assert task.builder_image == "gcr.io/oss-fuzz/libpng" and not task.runner_image


def test_named_entries_are_the_lgs_and_keep_their_order():
    task = scan(*IMAGE, "--lg-entry", "a", "--lg-entry", "b")
    assert [lg["entry_functions"] for lg in task.lgs] == [["a"], ["b"]]
    assert scan(*IMAGE, "--max-lgs", "1").max_lgs == 1


def test_a_prebuilt_target_runs_the_directed_stage_alone(tmp_path):
    task = scan("--project", "binutils", "--prebuilt", str(tmp_path), "--binary", "fuzz_disassemble",
                "--src", str(tmp_path), "--harness", str(tmp_path / "h.c"), "--sanitizer", "undefined")
    assert task.stages == ("directed",)
    target = task.prebuilt[0]
    assert (target.name, target.binary, target.sanitizer) == ("fuzz_disassemble", "fuzz_disassemble", "undefined")
    assert target.asan_out == target.source_dir == str(tmp_path) and target.harness_sources == (str(tmp_path / "h.c"),)


@pytest.mark.parametrize("argv,message", [
    (["--prebuilt", "."], "needs --binary"),
    (["--prebuilt", ".", "--binary", "f", "--max-lgs", "1"], "--max-lgs: --prebuilt has its harness"),
    (["--prebuilt", ".", "--binary", "f", "--stage", "harness"], "runs the directed stage only"),
    ([".", "--prebuilt", ".", "--binary", "f"], "give its source with --src"),
    ([".", "--src", "."], "--src: only for a fuzz target that exists"),
    ([".", "--runner-image", "i"], "--runner-image: only for a fuzz target"),
    ([".", "--revision", "main"], "--revision: only when the source is an HTTPS"),
    ([".", "--submodule", "a=https://example.com/a"], "--submodule: only when"),
    ([".", "--lg-entry", "f", "--max-lgs", "1"], "keep one of them"),
    ([".", "--stage", "threat_model_discovery", "--mode", "baseline"], "--mode: only for the directed stage"),
    ([".", "--backend", "claude", "--local-model", "m"], "contradicts"),
    ([".", "--backend", "claude", "--daybreak"], "--daybreak is for Codex"),
    ([".", "--language", "jvm", "--engine", "afl"], "--engine afl is for C/C\\+\\+"),
    ([".", "--language", "jvm", "--sanitizer", "memory"], "--sanitizer memory is for C/C\\+\\+"),
    (["--image", "i"], "--project is required"), ([], "nothing to scan"),
    (["./missing"], "not a directory"),
])
def test_an_option_without_effect_or_against_another_is_an_error(tmp_path, monkeypatch, argv, message):
    monkeypatch.chdir(tmp_path)
    with pytest.raises(ConfigError, match=message):
        scan(*argv)


@pytest.mark.parametrize("given,seconds,per_harness", [(None, 0, 1800), ("90s", 90, 90), ("20m", 1200, 1200), ("1.5h", 5400, 5400), ("1d", 86400, 86400)])
def test_the_time_limit_is_for_the_whole_scan_and_without_one_each_harness_gets_half_an_hour(given, seconds, per_harness):
    task = scan(*IMAGE, *(("--time-limit", given) if given else ()))
    assert (task.limits.time_limit_seconds, task.directed.duration_seconds) == (seconds, per_harness)


@pytest.mark.parametrize("value", ["20", "0m", "-5m", "nan", "20 min", "", "1e9h"])
def test_a_time_needs_a_number_and_a_unit(value):
    if value == "":
        assert scan(*IMAGE, "--time-limit=").limits.time_limit_seconds == 0
        return
    with pytest.raises(ConfigError, match="time"):
        scan(*IMAGE, "--time-limit=" + value)


@pytest.mark.parametrize("backend,agents,timeout", [("claude", 10, 900), ("codex", 10, 900), ("local", 1, 1800)])
def test_one_backend_takes_every_agent_with_its_own_limits(monkeypatch, backend, agents, timeout):
    monkeypatch.setenv("FBV3_RESOURCE_PROFILE", "standard")
    task = scan(*IMAGE, "--backend", backend)
    assert {role.backend for role in task.agents.roles.values()} == {backend}
    assert task.agents.max_agents == agents and task.agents.roles["finder"].timeout_s == timeout
    assert scan(*IMAGE, "--backend", backend, "--max-agents", "3").agents.max_agents == 3


def test_a_backend_picked_on_the_command_line_replaces_the_local_model_of_the_file(tmp_path):
    path = write(tmp_path / "t.json", project="p", image="i", backend="local", local_model="qwen")
    assert scan(path).local_model == "qwen"
    task = scan(path, "--backend", "codex")
    assert task.backend == "codex" and not task.local_model


@pytest.mark.parametrize("missing", ["--language", "--backend"])
def test_language_and_backend_are_required(missing, capsys):
    argv = {"--language": "c", "--backend": "claude"}
    del argv[missing]
    assert cli.main(["scan", *IMAGE, *(part for pair in argv.items() for part in pair)]) == 2
    error = capsys.readouterr().err
    assert "configuration error" in error and "add " + missing in error


def test_check_only_prints_settings_that_are_a_task_file_and_starts_nothing(tmp_path, ready, capsys):
    source = tmp_path / "library"
    source.mkdir()
    assert cli.main(["scan", str(source), "--language", "cpp", "--backend", "local", "--time-limit", "2h",
                     "--lg-entry", "parse", "--check-only"]) == 0
    printed = capsys.readouterr().out
    text = printed[printed.index("{"):printed.rindex("}") + 1]
    final = json.loads(text)
    assert final["project"] == "library" and final["time_limit"] == "2h" and final["max_agents"] == 1
    assert "nothing was started" in printed and ready == []
    again = tmp_path / "again.json"
    again.write_text(text)
    assert settings.final(scan(str(again))) == final


@pytest.mark.parametrize("status,exit_code", [("completed", 0), ("incomplete", 1), ("error", 1), ("cancelled", 1)])
def test_the_exit_code_says_whether_the_scan_completed(monkeypatch, ready, status, exit_code):
    from fbv3 import run as runmod
    monkeypatch.setattr(runmod, "Runner", lambda *a, **k: type("R", (), {
        "run": lambda self: {"status": status, "run_dir": "/tmp/run"}})())
    assert cli.main(["scan", "--language", "c", "--backend", "claude", *IMAGE]) == exit_code


@pytest.mark.parametrize("profile_args", [[], ["--profile", "auto"]])
def test_the_time_limit_counts_from_the_moment_the_command_was_typed(monkeypatch, ready, profile_args):
    from fbv3.common import resources
    from fbv3 import run as runmod
    now, observed = [100.0], []
    monkeypatch.setattr(runmod.time, "monotonic", lambda: now[0])
    monkeypatch.delenv("FBV3_RESOURCE_PROFILE", raising=False)

    def detect_capacity():
        now[0] += 5
        return "standard"

    def preflight(task, *, build_image, deadline):
        observed.append(deadline)
        now[0] += 8
        return runmod.Preflight(True, [])
    monkeypatch.setattr(resources, "automatic", detect_capacity)
    monkeypatch.setattr(runmod, "preflight", preflight)
    assert cli.main(["scan", "--language", "c", "--backend", "claude", *IMAGE, "--time-limit", "20m", *profile_args]) == 0
    assert observed == [1300.0] and ready[0][1]["deadline"] == 1300.0
    assert ready[0][0].limits.time_limit_seconds == 1200


def test_a_failed_check_starts_nothing(monkeypatch, ready, capsys):
    from fbv3 import run as runmod
    monkeypatch.setattr(runmod, "preflight", lambda task, **kw: runmod.Preflight(False, [("docker", False, "not running")]))
    assert cli.main(["scan", "--language", "c", "--backend", "claude", *IMAGE]) == 2
    assert "nothing was started" in capsys.readouterr().err and ready == []
