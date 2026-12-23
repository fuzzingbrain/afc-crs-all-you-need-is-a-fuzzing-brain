"""The checked Task a saved run keeps: unknown keys, wrong types and impossible values are errors."""

import pytest

from fbv3.common.config import ConfigError, Task


def base(**kw) -> dict:
    return {"name": "t", "project": "zlib", "language": "c", "backend": "claude,codex", "builder_image": "img",
            "stages": ["harness", "directed"], "lgs": [{"entry_functions": ["compress2"]}], **kw}


def test_minimal_task_loads_and_survives_a_round_trip():
    task = Task.from_dict(base(directed={"duration_seconds": 60}))
    assert task.lgs[0]["entry_functions"] == ["compress2"] and task.lgs[0]["name"] == "compress2"
    assert task.harness.sanitizers == ("address",) and task.directed.duration_seconds == 60
    assert Task.from_dict(task.to_dict()).to_dict() == task.to_dict()
    assert "agents" not in task.to_dict()  # agents.yaml defines them


@pytest.mark.parametrize("settings,match", [
    ({"budget": 20}, "unknown task key 'budget'"), ({"agents": {"roles": {}}}, "unknown task key 'agents'"),
    ({"harness": {"rounds": 3}}, "unknown key 'rounds'"), ({"directed": {"breaker": False}}, "unknown key 'breaker'"),
    ({"directed": {"duration_seconds": "600"}}, "duration_seconds"), ({"directed": {"duration_seconds": 0}}, "duration_seconds"),
    ({"directed": {"fuzzer_cpus": float("nan")}}, "fuzzer_cpus"), ({"directed": {"mode": "fast"}}, "mode"),
    ({"directed": {"sanitizer": "thread"}}, "directed.sanitizer"), ({"directed": {"sanitizer": "undefined"}}, "never made"),
    ({"harness": {"sanitizers": ["thread"]}}, "sanitizers"), ({"limits": {"time_limit_seconds": 1e300}}, "time_limit_seconds|time limit"),
    ({"max_lgs": 0}, "max_lgs"), ({"max_agents": -1}, "max-agents"),
    ({"stages": "directed"}, "stages"), ({"stages": ["policy"]}, "unknown stages"), ({"lgs": {}}, "lgs"),
    ({"lgs": [{"entry_functions": []}]}, "entry_functions"), ({"lgs": [{"entry_functions": ["f"], "typo": "x"}]}, "unknown key"),
    ({"name": "../other"}, "name"), ({"project": ".."}, "project"), ({"language": "rust"}, "language"),
    ({"backend": "gemini"}, "backend"), ({"builder_image": ""}, "needs source_dir, repository_url or builder_image"),
    ({"lgs": []}, "needs lgs, or the threat_model_discovery stage"), ({"stages": ["directed"]}, "needs a fuzz target"),
    ({"prebuilt": [{"name": "../outside", "binary": "f", "asan_out": "/tmp"}]}, "prebuilt"),
    ({"stages": ["directed"], "prebuilt": [{"name": "f", "binary": "f", "asan_out": "/tmp"}] * 2}, "unique"),
])
def test_a_wrong_task_fails_before_anything_starts(settings, match):
    with pytest.raises(ConfigError, match=match):
        Task.from_dict(base(**settings))


def test_missing_required_task_fields_give_a_configuration_error():
    with pytest.raises(ConfigError, match="invalid task"):
        Task.from_dict({"project": "p"})


def test_a_prebuilt_target_may_have_any_sanitizer_it_was_built_with():
    task = Task.from_dict(base(stages=["directed"], lgs=[], directed={"sanitizer": "undefined"},
                               prebuilt=[{"name": "f", "binary": "f", "asan_out": "/tmp/o"}]))
    assert task.directed.sanitizer == "undefined"


def test_with_both_backends_the_agents_that_trigger_bugs_run_on_claude():
    """The ChatGPT plan refuses them, as measured."""
    roles = Task.from_dict(base()).agents.roles
    assert {name for name in ("verifier", "poc", "breaker", "fp_seed", "seed") if roles[name].backend != "claude"} == set()
    assert {roles[name].backend for name in ("finder", "mapper", "lg_discoverer", "researcher")} == {"codex"}


def test_in_the_toolbox_this_machine_is_the_docker_host(monkeypatch):
    def url(value=""):
        return Task.from_dict(base(backend="local", local_url=value)).agents.chat.base_url
    assert url() == "http://127.0.0.1:8080/v1"
    monkeypatch.setenv("FBV3_HOST_WORKSPACE", "/work")
    assert url() == "http://host.docker.internal:8080/v1"
    assert url("http://localhost:9000/v1") == "http://host.docker.internal:9000/v1"
