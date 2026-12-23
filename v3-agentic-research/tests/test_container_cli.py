import base64
import io
import json
import os
import subprocess
from pathlib import Path

import pytest

from fbv3 import container_cli
from fbv3.config import ConfigError


@pytest.fixture(autouse=True)
def command_registry(tmp_path, monkeypatch):
    from fbv3 import instance_activity
    monkeypatch.setattr(instance_activity, "directory", lambda: tmp_path / "activity")


@pytest.mark.parametrize("host,value,expected", [
    ("/Users/me/work", "/Users/me/work/lib", "/workspace/lib"),
    ("/Users/me/work", "lib with spaces/src", "/workspace/lib with spaces/src"),
    (r"C:\Users\Me\Work", r"c:\users\me\work\lib", "/workspace/lib"),
    (r"C:\Users\Me\Work", r".\lib\src", "/workspace/lib/src"),
    (r"\\server\share\work", r"\\server\share\work\lib", "/workspace/lib"),
    (r"C:\Users\Me\Work", "/workspace/runs/run", "/workspace/runs/run"),
])
def test_host_paths_map_without_exposing_other_directories(host, value, expected):
    assert container_cli.workspace_path(value, host) == expected


@pytest.mark.parametrize("host,value", [("/tmp/work", "/etc/passwd"), ("/tmp/work", "../secret"),
    (r"C:\work", r"D:\other"), (r"C:\work", r"C:\work-other\file"), (r"C:\work", r"..\secret")])
def test_outside_paths_are_rejected(host, value):
    with pytest.raises(ConfigError):
        container_cli.workspace_path(value, host)


def test_windows_authored_task_paths_are_mapped_and_relative_to_task_file():
    data = {"source_dir": r"C:\work\lib", "output": "runs/result", "prebuilt": [{
        "asan_out": "../build", "harness_sources": [r"C:\work\harness.c"], "corpus_dirs": ["../seeds"]}],
        "directed": {"corpus_dirs": [r"C:\work\more-seeds"]},
        "triage": {"security_proxy": "policy.yaml"}}
    got = container_cli.map_task_config(data, r"C:\work", Path("/workspace/config"))
    assert got["source_dir"] == "/workspace/lib"
    assert got["output"] == "/workspace/config/runs/result"
    assert got["prebuilt"][0]["asan_out"] == "/workspace/build"
    assert got["prebuilt"][0]["harness_sources"] == ["/workspace/harness.c"]
    assert got["prebuilt"][0]["corpus_dirs"] == ["/workspace/seeds"]
    assert got["directed"]["corpus_dirs"] == ["/workspace/more-seeds"]
    assert got["triage"]["security_proxy"] == "/workspace/config/policy.yaml"
    assert data["source_dir"] == r"C:\work\lib"


def test_container_login_uses_subscription_authentication(monkeypatch):
    calls = []
    monkeypatch.setattr(container_cli.subprocess, "call", lambda argv, **kw: calls.append((argv, kw)) or 0)
    monkeypatch.setenv("OPENAI_API_KEY", "must-not-be-passed")
    assert container_cli.main(["login", "codex"]) == 0
    assert calls[0][0] == ["codex", "login", "--device-auth"]
    assert "OPENAI_API_KEY" not in calls[0][1]["env"]
    assert container_cli.main(["login", "claude"]) == 0
    assert calls[1][0] == ["claude", "auth", "login", "--claudeai"]


def test_setup_prepares_only_what_every_project_shares(monkeypatch, capsys):
    calls = []
    monkeypatch.setattr(container_cli.image, "ensure_image", lambda: calls.append("workspace"))
    monkeypatch.setattr(container_cli.subprocess, "call", lambda *a, **k: pytest.fail("setup prepared a project's image"))
    assert container_cli.main(["setup"]) == 0
    assert calls == ["workspace"] and "Ready" in capsys.readouterr().out


@pytest.fixture
def image_builds(monkeypatch):
    """Every image build that Java asks for: its arguments, its files and its environment."""
    from types import SimpleNamespace
    from fbv3.jvm import toolchain
    calls = []

    def build(argv, *, env, **_):
        context = {p.name: p.read_text() for p in Path(argv[-1]).iterdir()}
        calls.append(SimpleNamespace(argv=argv[:-1], files=context, env=env))
        return subprocess.CompletedProcess(argv, 0, b"", b"")
    monkeypatch.setattr(toolchain, "run_process", build)
    monkeypatch.setattr(toolchain.docker, "image_exists", lambda image: False)
    monkeypatch.setattr(toolchain.docker, "effective_limits", lambda memory, cpus: (4096, 2))
    monkeypatch.setattr(toolchain.docker, "build_resource_args", lambda: ["--memory=1024m"])
    return calls


def test_a_target_jdk_is_added_to_the_pinned_jazzer(monkeypatch, image_builds):
    from fbv3.jvm import jdks, toolchain
    monkeypatch.setattr(toolchain, "ensure_image", lambda **_: toolchain.IMAGE)
    assert jdks.ensure(8) == toolchain.IMAGE + "-jdk8"
    call, = image_builds
    assert "JDK_IMAGE=" + jdks.IMAGES[8] in call.argv and "BASE_IMAGE=" + toolchain.IMAGE in call.argv
    assert "JAVA_TOOLS_HOME=/usr/lib/jvm/java-21-openjdk-amd64" in call.argv
    assert call.argv[-2:] == ["-t", toolchain.IMAGE + "-jdk8"]
    assert "COPY --from=target_jdk /opt/java/openjdk" in call.files["Dockerfile"]
    assert jdks.ensure(21) == toolchain.IMAGE and len(image_builds) == 1


def test_java27_has_an_engine_of_its_own(monkeypatch, image_builds):
    from fbv3.jvm import jdks, toolchain
    monkeypatch.setattr(toolchain, "ensure_java27_image", lambda **_: toolchain.JAVA27_IMAGE)
    assert jdks.ensure(27) == toolchain.JAVA27_IMAGE + "-jdk27"
    assert "BASE_IMAGE=" + toolchain.JAVA27_IMAGE in image_builds[0].argv
    assert "JDK_IMAGE=" + jdks.IMAGES[27] in image_builds[0].argv


def test_java27_build_budget_does_not_block_an_existing_image(monkeypatch):
    from fbv3.jvm import toolchain
    monkeypatch.setattr(toolchain.docker, "image_exists", lambda image: False)
    monkeypatch.setattr(toolchain.docker, "effective_limits", lambda memory, cpus: (1024, 1))
    with pytest.raises(ConfigError, match="4096 MiB"):
        toolchain.ensure_java27_image()
    monkeypatch.setattr(toolchain.docker, "image_exists", lambda image: image == toolchain.JAVA27_IMAGE)
    assert toolchain.ensure_java27_image() == toolchain.JAVA27_IMAGE


def test_existing_java27_engine_gets_log_upgrade_with_small_limits(monkeypatch):
    from fbv3.jvm import toolchain
    calls = []
    monkeypatch.setattr(toolchain.docker, "image_exists", lambda image: image == toolchain.JAVA27_BASE_IMAGE)
    monkeypatch.setattr(toolchain.docker, "effective_limits", lambda memory, cpus: (1024, 1))
    monkeypatch.setattr(toolchain, "ensure_image", lambda **_: toolchain.IMAGE)
    monkeypatch.setattr(toolchain, "_ensure", lambda tag, filename, **kwargs:
                        calls.append((tag, filename, kwargs)) or tag)
    assert toolchain.ensure_java27_image() == toolchain.JAVA27_IMAGE
    assert calls == [(toolchain.JAVA27_FAULT_IMAGE, "fault-types.Dockerfile", {
        "context": ("fault-types.patch",), "build_args": {"BASE_IMAGE": toolchain.JAVA27_BASE_IMAGE}}),
        (toolchain.JAVA27_UNSAFE_IMAGE, "unsafe-widths.Dockerfile", {
        "context": ("unsafe-widths.patch",), "build_args": {"BASE_IMAGE": toolchain.JAVA27_FAULT_IMAGE}}),
        (toolchain.JAVA27_IMAGE, "legacy-hook-overlay.Dockerfile", {"build_args": {
            "BASE_IMAGE": toolchain.JAVA27_UNSAFE_IMAGE, "HOOKS_IMAGE": toolchain.IMAGE}})]


def test_existing_java27_unsafe_engine_only_copies_corrected_hooks(monkeypatch):
    from fbv3.jvm import toolchain
    base = toolchain.JAVA27_UNSAFE_IMAGE
    calls = []
    monkeypatch.setattr(toolchain.docker, "image_exists", lambda image: image == base)
    monkeypatch.setattr(toolchain.docker, "effective_limits", lambda memory, cpus: (1024, 1))
    monkeypatch.setattr(toolchain, "ensure_image", lambda **_: toolchain.IMAGE)
    monkeypatch.setattr(toolchain, "_ensure", lambda tag, filename, **kwargs:
                        calls.append((tag, filename, kwargs)) or tag)
    assert toolchain.ensure_java27_image() == toolchain.JAVA27_IMAGE
    assert calls == [(toolchain.JAVA27_IMAGE, "legacy-hook-overlay.Dockerfile", {
        "build_args": {"BASE_IMAGE": base, "HOOKS_IMAGE": toolchain.IMAGE}})]


def test_jvm_inventory_maps_windows_source_path(monkeypatch):
    seen = []
    monkeypatch.setenv("FBV3_HOST_WORKSPACE", r"C:\work")
    monkeypatch.setattr(container_cli.cli, "dispatch", lambda args: seen.append(args.source) or 0)
    assert container_cli.main(["inspect-jvm", r"C:\work\java-project", "--json"]) == 0
    assert seen == ["/workspace/java-project"]


def test_the_jazzer_recipe_is_packaged_and_uses_the_selected_engine(monkeypatch, image_builds):
    from fbv3.jvm import toolchain
    monkeypatch.setenv("DOCKER_HOST", "unix:///selected-engine.sock")
    assert toolchain.ensure_image() == toolchain.IMAGE
    upstream, coverage, utf8, faults, unsafe, hooks = image_builds
    assert upstream.argv == ["docker", "build", "--platform", "linux/amd64", "--memory=1024m", "-t", "fbv3-jazzer:0.30.0"]
    assert "sha256sum -c -" in upstream.files["Dockerfile"] and "openjdk-21" in upstream.files["Dockerfile"]
    assert all(call.env["DOCKER_HOST"] == "unix:///selected-engine.sock" for call in image_builds)
    assert coverage.argv[-1] == toolchain.COVERAGE_IMAGE and set(coverage.files) == {"Dockerfile", "coverage-counters.patch"}
    recipe, patch = coverage.files["Dockerfile"], coverage.files["coverage-counters.patch"]
    assert "dd9416b74d263b56fc848cd782b061baf5f962a6" in recipe
    assert "sha256sum -c -" in recipe and "--jobs=2" in recipe
    assert "CountersTracker::CoverageId" in patch and "initialExecutionRecorded" in patch
    assert utf8.argv[-1] == toolchain.UTF8_IMAGE and "BASE_IMAGE=" + toolchain.COVERAGE_IMAGE in utf8.argv
    assert "ENV LANG=C.UTF-8 LC_ALL=C.UTF-8" in utf8.files["Dockerfile"]
    assert faults.argv[-1] == toolchain.FAULT_IMAGE and "BASE_IMAGE=" + toolchain.UTF8_IMAGE in faults.argv
    assert set(faults.files) == {"Dockerfile", "fault-types.patch"} and "LOG_SOURCE_SHA256=" in faults.files["Dockerfile"]
    assert "FBV3_THROWABLE_CHAIN" in faults.files["fault-types.patch"]
    assert unsafe.argv[-1] == toolchain.UNSAFE_IMAGE and "BASE_IMAGE=" + toolchain.FAULT_IMAGE in unsafe.argv
    assert set(unsafe.files) == {"Dockerfile", "unsafe-widths.patch"} and "UNSAFE_SOURCE_SHA256=" in unsafe.files["Dockerfile"]
    assert "checkByteSizedAccess(arguments, 8)" in unsafe.files["unsafe-widths.patch"]
    assert hooks.argv[-1] == toolchain.IMAGE and "BASE_IMAGE=" + toolchain.UNSAFE_IMAGE in hooks.argv
    assert set(hooks.files) == {"Dockerfile", "coverage-counters.patch", "legacy-hooks.patch"}
    assert "fbv3_legacy_hooks_shaded" in hooks.files["Dockerfile"] and "findSpecial" in hooks.files["legacy-hooks.patch"]


def test_jazzer_needs_memory_unless_it_is_already_there(monkeypatch, image_builds):
    from fbv3.jvm import toolchain
    monkeypatch.setattr(toolchain.docker, "image_exists", lambda image: image == toolchain.COVERAGE_IMAGE)
    monkeypatch.setattr(toolchain.docker, "effective_limits", lambda memory, cpus: (1024, 1))
    with pytest.raises(ConfigError, match="4096 MiB"):
        toolchain.ensure_image()
    assert not image_builds and not toolchain.can_install()
    monkeypatch.setattr(toolchain.docker, "image_exists", lambda image: image == toolchain.IMAGE)
    assert toolchain.ensure_image() == toolchain.IMAGE


def test_jvm_coverage_build_fails_before_download_when_memory_cap_is_too_small(monkeypatch):
    from fbv3.jvm import toolchain
    monkeypatch.setattr(toolchain.docker, "image_exists", lambda image: False)
    monkeypatch.setattr(toolchain.docker, "effective_limits", lambda memory, cpus: (1024, 1))
    monkeypatch.setattr(toolchain.subprocess, "run", lambda *args, **kwargs: pytest.fail("started a doomed build"))
    with pytest.raises(ConfigError, match="4096 MiB"):
        toolchain.ensure_image()


def test_encoded_arguments_preserve_json_quotes_and_unicode(monkeypatch):
    calls = []
    monkeypatch.setattr(container_cli.subprocess, "call", lambda argv, **kw: calls.append(argv) or 0)
    original = ["engine", "inspect", "a \"quoted\" 名称\nline"]
    encoded = base64.b64encode(json.dumps(original).encode()).decode()
    assert container_cli.main(["--encoded-argv", encoded]) == 0
    assert calls == [["docker", "inspect", original[-1]]]
    for bad in ("invalid?", base64.b64encode(b'{"not": "argv"}').decode(),
                base64.b64encode(b'[1]').decode()):
        assert container_cli.main(["--encoded-argv", bad]) == 2


def test_repository_url_is_not_mapped_as_a_windows_file(monkeypatch):
    selected = []
    monkeypatch.setenv("FBV3_HOST_WORKSPACE", r"C:\work")
    monkeypatch.setattr(container_cli.cli, "dispatch", lambda args: selected.append(args) or 0)
    assert container_cli.main(["scan", "https://github.com/rxi/microtar", "--revision", "main", "--dry-run"]) == 0
    assert selected[0].task == "https://github.com/rxi/microtar" and selected[0].revision == "main"


def test_container_commands_register_activity_and_remove_it_on_failure(monkeypatch, capsys):
    from fbv3 import instance_activity
    monkeypatch.setattr(instance_activity, "identity", lambda pid: {"pid": pid})
    monkeypatch.setattr(instance_activity, "owner_state", lambda owner: "owned")
    def failed(args):
        assert instance_activity.active()[0]["command"] == "scan"
        assert container_cli.main(["active-jobs"]) == 0
        raise ConfigError("expected failure")
    monkeypatch.setattr(container_cli.cli, "dispatch", failed)
    assert container_cli.main(["scan", "project"]) == 2
    assert "scan (pid " in capsys.readouterr().out
    assert not list(instance_activity.directory().glob("*.json"))


def test_comparison_maps_both_windows_report_paths(monkeypatch):
    selected = []
    monkeypatch.setenv("FBV3_HOST_WORKSPACE", r"C:\work")
    monkeypatch.setattr(container_cli.cli, "dispatch", lambda args: selected.append(args) or 0)
    assert container_cli.main(["compare", r"C:\work\runs\old", r".\reports\new.tar.gz"]) == 0
    assert selected[0].before == "/workspace/runs/old"
    assert selected[0].after == "/workspace/reports/new.tar.gz"


def test_report_generation_is_registered_before_toolbox_replacement(monkeypatch):
    from fbv3 import instance_activity
    monkeypatch.setattr(instance_activity, "identity", lambda pid: {"pid": pid})
    monkeypatch.setattr(instance_activity, "owner_state", lambda owner: "owned")
    observed = []
    def dispatched(args):
        observed.append([item["command"] for item in instance_activity.active()])
        return 0
    monkeypatch.setattr(container_cli.cli, "dispatch", dispatched)
    assert container_cli.main(["view", "report.tar.gz", "--html"]) == 0
    assert container_cli.main(["view", "run", "--write"]) == 0
    assert container_cli.main(["view", "run", "--json"]) == 0
    assert observed == [["view"], ["view"], []]


def test_import_login_restores_previous_credential_on_auth_failure(tmp_path, monkeypatch):
    from types import SimpleNamespace
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    destination = tmp_path / ".codex/auth.json"
    destination.parent.mkdir()
    destination.write_text('{"old": true}')
    monkeypatch.setattr(container_cli.sys, "stdin", SimpleNamespace(buffer=io.BytesIO(b'{"new": true}')))
    def rejected():
        raise RuntimeError("not a subscription")
    monkeypatch.setitem(container_cli.auth.CHECKS, "codex", rejected)
    assert container_cli.main(["import-login", "codex"]) == 2
    assert json.loads(destination.read_text()) == {"old": True}
    monkeypatch.setattr(container_cli.sys, "stdin", SimpleNamespace(buffer=io.BytesIO(b'{"new": true}')))
    monkeypatch.setitem(container_cli.auth.CHECKS, "codex", lambda: "ChatGPT")
    assert container_cli.main(["import-login", "codex"]) == 0
    assert json.loads(destination.read_text()) == {"new": True}
    if os.name != "nt":
        assert destination.stat().st_mode & 0o077 == 0


def test_encoded_login_restores_exact_bytes_and_rejects_bad_transport(tmp_path, monkeypatch):
    from types import SimpleNamespace
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setitem(container_cli.auth.CHECKS, "codex", lambda: "ChatGPT")
    destination = tmp_path / ".codex/auth.json"
    payload = '{\r\n  "token": "test-\\u2603"\r\n}\r\n'.encode("utf-8")
    def imported(raw):
        monkeypatch.setattr(container_cli.sys, "stdin", SimpleNamespace(buffer=io.BytesIO(raw)))
        return container_cli.main(["import-login", "codex", "--encoded-stdin"])
    assert imported(base64.b64encode(payload) + b"\r\n") == 0
    assert destination.read_bytes() == payload
    assert imported(b"\xef\xbb\xbf" + base64.b64encode(payload) + b"\r\n") == 0
    assert destination.read_bytes() == payload
    for malformed in (b"not base64?", base64.b64encode(b"[]"), base64.b64encode(b"x" * (1024 * 1024 + 1))):
        assert imported(malformed) == 2
        assert destination.read_bytes() == payload
