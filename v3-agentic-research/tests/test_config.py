import json

import pytest

from fbv3.config import ConfigError, ROLES, Task


def base(**kw) -> dict:
    data = {"name": "t", "project": "zlib", "builder_image": "img", "stages": ["harness", "directed"],
            "lgs": [{"entry_functions": ["compress2"]}]}
    data.update(kw)
    return data


def test_minimal_task_loads():
    task = Task.from_dict(base())
    assert task.lgs[0]["entry_functions"] == ["compress2"] and task.lgs[0]["name"] == "compress2"
    assert task.directed.finder_slots == 1
    assert task.harness.sanitizers == ("address",)


def test_unknown_keys_are_errors_at_every_level():
    with pytest.raises(ConfigError, match="unknown task key 'budget'"):
        Task.from_dict(base(budget=20))
    with pytest.raises(ConfigError, match="unknown key 'rounds'"):
        Task.from_dict(base(harness={"rounds": 3}))
    with pytest.raises(ConfigError, match="unknown role 'hacker'"):
        Task.from_dict(base(agents={"roles": {"hacker": {}}}))
    with pytest.raises(ConfigError, match="unknown key 'provider'"):
        Task.from_dict(base(agents={"roles": {"poc": {"provider": "x"}}}))


@pytest.mark.parametrize("settings,match", [
    ({"directed": {"duration_seconds": "600"}}, "duration_seconds"),
    ({"directed": {"coverage_interval_s": 0}}, "coverage_interval_s"),
    ({"directed": {"context_wall_share": 0}}, "context_wall_share"),
    ({"directed": {"context_wall_share": 1.1}}, "context_wall_share"),
    ({"directed": {"context_wall_share": float("nan")}}, "context_wall_share"),
    ({"directed": {"fuzzer_cpus": float("nan")}}, "fuzzer_cpus"),
    ({"directed": {"poc_threshold": 2.0}}, "poc_threshold"),
    ({"directed": {"libfuzzer_max_len": -1}}, "libfuzzer_max_len"),
    ({"directed": {"breaker_finder_interval": -1}}, "breaker_finder_interval"),
    ({"directed": {"breaker_slice_s": -1}}, "breaker_slice_s"),
    ({"directed": {"libfuzzer_max_len": 2147483648}}, "libfuzzer_max_len"),
    ({"triage": {"enabled": "false"}}, "triage.enabled"),
    ({"jvm": {"review_history_limit": 0}}, "review_history_limit"),
    ({"jvm": {"review_history_limit": 129}}, "review_history_limit"),
    ({"jvm": {"review_history_limit": True}}, "review_history_limit"),
    ({"agents": {"roles": []}}, "roles"),
    ({"stages": "directed"}, "stages"),
    ({"lgs": {}}, "lgs"),
    ({"lgs": [{"entry_functions": []}]}, "entry_functions"),
    ({"lgs": [{"entry_functions": ["f"], "overlay": "x"}]}, "unknown key"),
    ({"threat_model_discovery": {"method": "manual"}}, "method"),
    ({"name": "../other"}, "name"),
    ({"project": ".."}, "project"),
    ({"prebuilt": [{"name": "../outside", "binary": "f", "asan_out": "/tmp"}]}, "prebuilt"),
])
def test_invalid_types_resources_and_paths_fail_before_starting(settings, match):
    with pytest.raises(ConfigError, match=match):
        Task.from_dict(base(**settings))


def test_missing_required_task_fields_give_a_configuration_error():
    with pytest.raises(ConfigError, match="invalid task"):
        Task.from_dict({"project": "p"})


def test_stage_requirements():
    with pytest.raises(ConfigError, match="needs builder_image"):
        Task.from_dict(base(builder_image=""))
    with pytest.raises(ConfigError, match="need lgs, or the threat_model_discovery stage"):
        Task.from_dict(base(lgs=[]))
    assert Task.from_dict(base(lgs=[], stages=["threat_model_discovery", "harness", "directed"])).lgs == []
    with pytest.raises(ConfigError, match="needs a fuzz target"):
        Task.from_dict(base(stages=["directed"], lgs=[]))
    task = Task.from_dict({"name": "t", "project": "p", "stages": ["directed"],
                           "prebuilt": [{"name": "f", "binary": "f", "asan_out": "/tmp/out"}]})
    assert task.prebuilt[0].binary == "f"


def test_validation_rejects_bad_values():
    with pytest.raises(ConfigError, match="language"):
        Task.from_dict(base(language="rust"))
    with pytest.raises(ConfigError, match="sanitizers"):
        Task.from_dict(base(harness={"sanitizers": ["thread"]}))
    with pytest.raises(ConfigError, match="mode"):
        Task.from_dict(base(directed={"mode": "fast"}))
    with pytest.raises(ConfigError, match="duration_seconds"):
        Task.from_dict(base(directed={"duration_seconds": 0}))
    with pytest.raises(ConfigError, match="backend"):
        Task.from_dict(base(agents={"roles": {"poc": {"backend": "gemini"}}}))
    with pytest.raises(ConfigError, match="unique"):
        Task.from_dict(base(stages=["directed"], lgs=[], prebuilt=[{"name": "f", "binary": "f", "asan_out": "/tmp"}] * 2))


def test_role_defaults_keep_the_refusing_roles_on_claude():
    """The ChatGPT plan refuses the roles that trigger a bug (AGF measured this)."""
    roles = Task.from_dict(base()).agents.roles
    assert roles["verifier"].backend == "claude"
    assert roles["poc"].backend == "claude"
    assert roles["breaker"].backend == "claude"
    assert roles["fp_seed"].backend == "claude"
    # Measured live: codex refused the seed role three times for three, before
    # its first turn, while these ran on codex in the same runs.
    assert roles["seed"].backend == "claude"
    assert roles["finder"].backend == "codex"
    assert roles["mapper"].backend == "codex"
    assert roles["lg_discoverer"].backend == "codex"
    assert roles["researcher"].backend == "codex"


def test_backends_used_covers_the_fallback():
    assert Task.from_dict(base()).backends_used() == {"claude", "codex"}
    one = Task.from_dict(base(agents={"fallback": False, "roles": {
        r: {"backend": "claude"} for r in ROLES}}))
    assert one.backends_used() == {"claude"}


def test_target_slug_is_a_safe_directory_name():
    from fbv3.config import Target

    assert Target("png_read_png").slug() == "png_read_png"
    assert Target("ns::Class::method").slug() == "ns_Class_method"
    assert Target("a/b c").slug() == "a_b_c"


def test_round_trips_through_json(tmp_path):
    path = tmp_path / "t.json"
    path.write_text(json.dumps(base(directed={"duration_seconds": 60})))
    task = Task.load(path)
    assert task.directed.duration_seconds == 60
    assert Task.from_dict(task.to_dict()).to_dict() == task.to_dict()


def test_loading_task_resolves_relative_prebuilt_paths(tmp_path):
    path = tmp_path / "config/task.json"
    path.parent.mkdir()
    path.write_text(json.dumps({"name": "p", "project": "p", "stages": ["directed"],
        "prebuilt": [{"name": "f", "binary": "f", "asan_out": "../build", "coverage_out": "../cov",
                      "source_dir": "../src", "harness_sources": ["../fuzz.c"], "harness_root":"..", "corpus_dirs": ["../seeds"]}]}))
    saved = Task.load(path).prebuilt[0]
    assert saved.asan_out == str(tmp_path / "build") and saved.coverage_out == str(tmp_path / "cov")
    assert saved.source_dir == str(tmp_path / "src")
    assert saved.harness_sources == (str(tmp_path / "fuzz.c"),)
    assert saved.harness_root == str(tmp_path)
    assert saved.corpus_dirs == (str(tmp_path / "seeds"),)


def test_the_directed_stage_can_be_pointed_at_another_sanitizer():
    task = Task.from_dict(base(harness={"sanitizers": ["address", "undefined"]},
                               directed={"sanitizer": "undefined"}))
    assert task.directed.sanitizer == "undefined"


def test_asking_to_fuzz_a_build_that_is_never_made_is_an_error():
    """The extra sanitizer builds were produced and then never fuzzed; asking for
    one the harness stage does not build would have been silently ignored."""
    with pytest.raises(ConfigError, match="never made"):
        Task.from_dict(base(directed={"sanitizer": "undefined"}))
    with pytest.raises(ConfigError, match="directed.sanitizer"):
        Task.from_dict(base(directed={"sanitizer": "thread"}))
    # a prebuilt task has no harness stage, so it may name whatever it built
    Task.from_dict({"name": "t", "project": "p", "stages": ["directed"],
                    "prebuilt": [{"name": "f", "binary": "f", "asan_out": "/tmp/o"}],
                    "directed": {"sanitizer": "undefined"}})


@pytest.mark.parametrize("limits", [{"ws_memory_mb": 5}, {"ws_cpus": 0.001}])
def test_docker_minimum_resource_limits_are_checked_before_start(limits):
    with pytest.raises(ConfigError, match="at least 6 MiB"):
        Task.from_dict(base(limits=limits))


@pytest.mark.parametrize("language", ["java", "jvm"])
def test_native_coverage_control_does_not_silently_run_on_jvm(language):
    with pytest.raises(ConfigError, match="native C"):
        Task.from_dict(base(language=language, directed={"compare_baseline": True}))


def test_removed_settings_are_unknown_keys():
    for settings, match in (({"agents": {"max_sessions": 4}}, "max_sessions"), ({"targets": []}, "targets"),
                            ({"analysis": {}}, "analysis"), ({"discovery": {}}, "discovery"),
                            ({"directed": {"poc_fork": 7}}, "poc_fork")):
        with pytest.raises(ConfigError, match=match):
            Task.from_dict(base(**settings))
