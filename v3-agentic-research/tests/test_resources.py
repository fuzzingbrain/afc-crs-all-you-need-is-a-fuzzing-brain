import json
import pytest

from fbv3 import cli
from fbv3.common.config import Task
from fbv3.common.sandbox import docker


@pytest.fixture(autouse=True)
def ready(monkeypatch):
    from fbv3 import run
    monkeypatch.setattr(run, "preflight", lambda task, **kw: run.Preflight(True, []))


def final(capsys):
    """The settings a check prints."""
    text = capsys.readouterr().out
    return json.loads(text[text.index("{"):text.rindex("}") + 1])


@pytest.mark.parametrize("gib,cpus,expected", [(2, 1, "small"), (4, 4, "small"),
                                                (8, 1, "small"), (8, 2, "standard")])
@pytest.mark.parametrize("profile_args", [[], ["--profile", "auto"]])
def test_native_auto_profile_saves_a_concrete_choice_for_the_selected_engine(monkeypatch, capsys, gib, cpus, expected, profile_args):
    from fbv3 import commands
    monkeypatch.delenv("FBV3_RESOURCE_PROFILE", raising=False)
    calls = []
    def engine_info(**kwargs):
        calls.append(kwargs)
        return {"memory_bytes": gib * 1024 ** 3, "cpus": cpus}
    monkeypatch.setattr(docker, "engine_info", engine_info)
    monkeypatch.setattr(commands, "_effective_engine_resources", lambda info: (info["memory_bytes"], info["cpus"]))
    assert cli.main(["scan", "--language", "c", "--backend", "claude,codex", "--project", "p", "--image", "i", *profile_args, "--check-only"]) == 0
    saved = final(capsys)
    assert saved["profile"] == expected and calls == [{"timeout": 10}]


def test_auto_profile_keeps_offline_configuration_usable_when_docker_is_unavailable(monkeypatch, capsys):
    monkeypatch.setenv("FBV3_RESOURCE_PROFILE", "auto")
    def unavailable(**kwargs):
        raise RuntimeError("daemon is not running")
    monkeypatch.setattr(docker, "engine_info", unavailable)
    assert cli.main(["scan", "--language", "c", "--backend", "claude,codex", "--project", "p", "--image", "i", "--check-only"]) == 0
    assert final(capsys)["profile"] == "small"


def test_explicit_native_task_profile_avoids_capacity_autodetection(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("FBV3_RESOURCE_PROFILE", raising=False)
    monkeypatch.setattr(docker, "engine_info", lambda **kwargs: pytest.fail("explicit profile queried Docker capacity"))
    task = tmp_path / "task.json"
    task.write_text(json.dumps({"project": "p", "language": "c", "backend": "claude,codex", "image": "i", "profile": "standard"}))
    assert cli.main(["scan", "--language", "c", "--backend", "claude,codex", str(task), "--check-only"]) == 0
    saved = final(capsys)
    assert saved["profile"] == "standard"


def test_small_profile_caps_saved_tasks_without_raising_a_lower_value(monkeypatch):
    original = Task.from_dict({"name": "p", "project": "p", "language": "c", "backend": "claude,codex", "source_dir": "/src",
        "stages": ["harness", "directed"], "lgs": [{"entry_functions": ["f"]}], "harness": {"build_memory_mb": 256}}).to_dict()
    monkeypatch.setenv("FBV3_RESOURCE_PROFILE", "small")
    task = Task.from_dict(original)
    assert task.resource_profile == "small"
    assert task.harness.build_memory_mb == 256
    assert task.directed.fuzzer_memory_mb == 768 and task.directed.rss_limit_mb == 512
    assert task.agents.max_agents == 1
    assert Task.from_dict({**original, "max_agents": 3}).agents.max_agents == 3  # what the user asks for wins


def test_scan_profile_is_saved_and_compiler_parallelism_uses_effective_limits(monkeypatch):
    args = cli.build_parser().parse_args(["scan", "--language", "c", "--backend", "claude,codex", "--project", "p", "--image", "i", "--profile", "small"])
    task = cli.task_from_args(args)
    assert task.to_dict()["resource_profile"] == "small"
    monkeypatch.setenv("FBV3_RESOURCE_PROFILE", "small")
    monkeypatch.setenv("FBV3_DOCKER_MEMORY_MB", "512")
    assert docker.effective_limits(8192, 4) == (512, 1)
    assert "MAKEFLAGS=-j1" in docker.build_environment(8192, 4)
    assert "CMAKE_BUILD_PARALLEL_LEVEL=1" in docker.build_environment(8192, 4)
    assert docker.rss_limit(4096, 2048) == 384
    from fbv3.harness.adversarial_probing.smoke import script
    assert "-rss_limit_mb=384" in script("/out/fuzz", "/work", 10, "/seeds", docker.rss_limit(4096, 2048))


def test_resource_profile_can_follow_operational_commands():
    parser = cli.build_parser()
    for command in (["resume", "saved-run"], ["triage", "saved-run"],
                    ["reproduce", "report.tar.gz"], ["doctor"]):
        assert parser.parse_args(["--profile", "small", *command]).profile == "small"
        assert parser.parse_args([*command, "--profile", "small"]).profile == "small"
        assert parser.parse_args(["--profile", "standard", *command, "--profile", "small"]).profile == "small"


def test_forked_fuzzers_share_the_actual_container_budget(tmp_path, monkeypatch):
    from fbv3.core.fuzz.fuzzer import Fuzzer, FuzzerSpec

    monkeypatch.setenv("FBV3_DOCKER_MEMORY_MB", "768")
    for workers in (0, 1, 2, 4):
        spec = FuzzerSpec(name="bounded", image="image", build_out=tmp_path / "out", binary="fuzz",
                          corpus=tmp_path / "corpus", crashes=tmp_path / "crashes", fork=workers,
                          memory_mb=4096, rss_limit_mb=2048)
        command = Fuzzer(spec, run_id="test").argv()
        rss = int(next(arg.split("=", 1)[1] for arg in command if arg.startswith("-rss_limit_mb=")))
        assert "--memory=768m" in command
        assert rss * max(1, workers + 1) <= 576
        options = next(arg.removeprefix("ASAN_OPTIONS=") for arg in command if arg.startswith("ASAN_OPTIONS="))
        quarantine = int(next(item.split("=", 1)[1] for item in options.split(":")
                              if item.startswith("quarantine_size_mb=")))
        assert 0 < quarantine <= rss // 8
        assert "symbolize=1" in options and "allocator_may_return_null=1" in options
    assert docker.fuzzer_rss_limit(768, 64, 1) == 64
    from fbv3.core.fuzz.fuzzer import ASAN_OPTIONS
    assert "quarantine_size_mb" not in ASAN_OPTIONS


def test_large_customer_seed_is_fuzzed_in_full(tmp_path):
    from fbv3.core.fuzz.fuzzer import Fuzzer, FuzzerSpec
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    seed = corpus / "large-document"
    with seed.open("wb") as stream:
        stream.truncate(2097169)
    spec = FuzzerSpec(name="parser", image="image", build_out=tmp_path / "out", binary="fuzz",
                      corpus=corpus, crashes=tmp_path / "crashes")
    assert "-max_len=2097169" in Fuzzer(spec).argv()
    assert seed.stat().st_size == 2097169


def test_late_large_seed_restarts_only_the_owned_engine_and_keeps_its_deadline(tmp_path, monkeypatch):
    import subprocess
    import sys
    import time
    from pathlib import Path
    from fbv3.core.fuzz import fuzzer

    original_popen = subprocess.Popen
    processes, commands, failures = [], [], []
    def launch(argv, **kwargs):
        commands.append(argv)
        process = original_popen([sys.executable, "-u", "-c",
            "import time; print('INFO: Loaded test engine', flush=True); time.sleep(60)"], **kwargs)
        processes.append(process)
        return process
    monkeypatch.setattr(fuzzer.subprocess, "Popen", launch)
    monkeypatch.setattr(fuzzer.docker, "run", lambda argv, **kw: subprocess.CompletedProcess(argv, 0, b"", b""))
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    (corpus / "initial").write_bytes(b"first")
    spec = fuzzer.FuzzerSpec(name="late", image="image", build_out=tmp_path / "out", binary="fuzz",
        corpus=corpus, crashes=tmp_path / "crashes", max_total_time=60)
    engine = fuzzer.Fuzzer(spec, on_exit=failures.append)
    try:
        engine.start()
        until = time.monotonic() + 5
        while not engine.initialized() and time.monotonic() < until:
            time.sleep(.01)
        assert engine.initialized()
        time.sleep(1.05)
        (corpus / "late").write_bytes(b"x" * 18000)
        changed = engine.refresh_inputs()
        assert changed and changed["input_limit"] >= 18000
        assert "INFO: Loaded test engine" in Path(changed["previous_log"]).read_text()
        assert len(commands) == 2 and processes[0].poll() is not None
        remaining = int(next(arg.split("=", 1)[1] for arg in commands[1] if arg.startswith("-max_total_time=")))
        assert 0 < remaining <= 59
        assert engine.refresh_inputs() is None and len(commands) == 2
    finally:
        engine.stop()
    assert all(process.poll() is not None for process in processes)
    assert not failures
