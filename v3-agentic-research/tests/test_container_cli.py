import json
import base64
import io
import os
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
        "triage": {"security_proxy": "policy.yaml"}, "integrate": {"initial_build": "attempt.json"}}
    got = container_cli.map_task_config(data, r"C:\work", Path("/workspace/config"))
    assert got["source_dir"] == "/workspace/lib"
    assert got["output"] == "/workspace/config/runs/result"
    assert got["prebuilt"][0]["asan_out"] == "/workspace/build"
    assert got["prebuilt"][0]["harness_sources"] == ["/workspace/harness.c"]
    assert got["prebuilt"][0]["corpus_dirs"] == ["/workspace/seeds"]
    assert got["directed"]["corpus_dirs"] == ["/workspace/more-seeds"]
    assert got["triage"]["security_proxy"] == "/workspace/config/policy.yaml"
    assert got["integrate"]["initial_build"] == "/workspace/config/attempt.json"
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


def test_jvm_setup_installs_only_the_selected_toolchain(monkeypatch):
    from fbv3.jvm import toolchain
    calls = []
    monkeypatch.setattr(toolchain, "ensure_image", lambda: calls.append("jazzer"))
    monkeypatch.setattr(container_cli.image, "ensure_image", lambda: calls.append("native"))
    monkeypatch.setattr(container_cli.docker, "image_exists", lambda image: True)
    assert container_cli.main(["setup", "--language", "jvm"]) == 0
    assert calls == ["jazzer"]
    assert container_cli.main(["setup", "--language", "all"]) == 0
    assert calls == ["jazzer", "native", "jazzer"]


def test_target_jdk_setup_uses_pinned_runtime_and_analysis_jdk(monkeypatch):
    import subprocess
    from fbv3.config import JvmConfig
    from fbv3.jvm import jdks, toolchain
    calls = []
    monkeypatch.setattr(toolchain, "ensure_image", lambda: JvmConfig().image)
    monkeypatch.setattr(toolchain.docker, "image_exists", lambda image: False)
    monkeypatch.setattr(toolchain.docker, "build_resource_args", lambda: ["--memory=1024m"])
    monkeypatch.setattr(toolchain.subprocess, "run", lambda argv, **kw:
        calls.append((argv, kw)) or subprocess.CompletedProcess(argv, 0))
    assert container_cli.main(["setup", "--language", "jvm", "--jdk", "8"]) == 0
    argv, options = calls[-1]
    assert "JDK_IMAGE=" + jdks.IMAGES[8] in argv
    assert "JAVA_TOOLS_HOME=/usr/lib/jvm/java-21-openjdk-amd64" in argv
    assert argv[-3:] == ["-t", JvmConfig().image + "-jdk8", "-"]
    assert "COPY --from=target_jdk /opt/java/openjdk" in options["input"]
    assert container_cli.main(["setup", "--jdk", "8"]) == 2
    assert jdks.ensure(21, JvmConfig().image) == JvmConfig().image


def test_java27_setup_preserves_build_tools_with_the_new_coverage_engine(monkeypatch):
    from fbv3.config import JvmConfig
    from fbv3.jvm import jdks, toolchain
    calls = []
    monkeypatch.setattr(toolchain, "ensure_java27_image", lambda: toolchain.JAVA27_IMAGE)
    monkeypatch.setattr(toolchain, "_ensure", lambda tag, filename, **kwargs:
                        calls.append((tag, filename, kwargs)) or tag)
    assert jdks.ensure(27, JvmConfig().image) == toolchain.JAVA27_IMAGE + "-jdk27"
    assert calls[-1][2]["build_args"]["BASE_IMAGE"] == toolchain.JAVA27_IMAGE
    assert calls[-1][2]["build_args"]["JDK_IMAGE"] == jdks.IMAGES[27]
    assert jdks.ensure(27, toolchain.BUILDER_IMAGE) == "fbv3-java-builder:jdk27-v7"
    assert calls[-2][1] == "runtime-engine.Dockerfile"
    assert calls[-2][2]["build_args"] == {"BASE_IMAGE": toolchain.BUILDER_IMAGE, "ENGINE_IMAGE": toolchain.JAVA27_IMAGE}
    assert calls[-1][2]["build_args"]["BASE_IMAGE"] == calls[-2][0]


def test_java27_build_budget_does_not_block_an_existing_image(monkeypatch):
    from fbv3.jvm import toolchain
    monkeypatch.setattr(toolchain.docker, "image_exists", lambda image: False)
    monkeypatch.setattr(toolchain.docker, "effective_limits", lambda memory, cpus: (1024, 1))
    with pytest.raises(ConfigError, match="4096 MiB"):
        toolchain.ensure_java27_image()
    monkeypatch.setattr(toolchain.docker, "image_exists", lambda image: image == toolchain.JAVA27_IMAGE)
    assert toolchain.ensure_java27_image() == toolchain.JAVA27_IMAGE


def test_existing_java27_engine_gets_log_upgrade_with_small_limits(monkeypatch):
    from fbv3.config import JvmConfig
    from fbv3.jvm import toolchain
    calls = []
    monkeypatch.setattr(toolchain.docker, "image_exists", lambda image: image == toolchain.JAVA27_BASE_IMAGE)
    monkeypatch.setattr(toolchain.docker, "effective_limits", lambda memory, cpus: (1024, 1))
    monkeypatch.setattr(toolchain, "ensure_image", lambda: JvmConfig().image)
    monkeypatch.setattr(toolchain, "_ensure", lambda tag, filename, **kwargs:
                        calls.append((tag, filename, kwargs)) or tag)
    assert toolchain.ensure_java27_image() == toolchain.JAVA27_IMAGE
    assert calls == [(toolchain.JAVA27_FAULT_IMAGE, "fault-types.Dockerfile", {
        "context": ("fault-types.patch",), "build_args": {"BASE_IMAGE": toolchain.JAVA27_BASE_IMAGE}}),
        (toolchain.JAVA27_UNSAFE_IMAGE, "unsafe-widths.Dockerfile", {
        "context": ("unsafe-widths.patch",), "build_args": {"BASE_IMAGE": toolchain.JAVA27_FAULT_IMAGE}}),
        (toolchain.JAVA27_IMAGE, "legacy-hook-overlay.Dockerfile", {"build_args": {
            "BASE_IMAGE": toolchain.JAVA27_UNSAFE_IMAGE, "HOOKS_IMAGE": JvmConfig().image}})]


def test_existing_builder_and_jni_images_retain_tools_when_engine_is_upgraded(monkeypatch):
    from fbv3.config import JvmConfig
    from fbv3.jvm import toolchain
    calls = []
    monkeypatch.setattr(toolchain, "ensure_image", lambda: JvmConfig().image)
    monkeypatch.setattr(toolchain.docker, "image_exists", lambda image:
                        image in (toolchain.LEGACY_BUILDER_IMAGE, toolchain.LEGACY_NATIVE_IMAGE))
    monkeypatch.setattr(toolchain, "_ensure", lambda tag, filename, **kwargs:
                        calls.append((tag, filename, kwargs)) or tag)
    assert toolchain.ensure_builder_image() == toolchain.BUILDER_IMAGE
    assert toolchain.ensure_native_image() == toolchain.NATIVE_IMAGE
    assert all(row[1] == "runtime-engine.Dockerfile" for row in calls)
    assert calls[0][2]["build_args"] == {"BASE_IMAGE": toolchain.LEGACY_BUILDER_IMAGE, "ENGINE_IMAGE": JvmConfig().image}
    assert calls[-1][2]["build_args"] == {"BASE_IMAGE": toolchain.LEGACY_NATIVE_IMAGE, "ENGINE_IMAGE": JvmConfig().image}


def test_existing_java27_unsafe_engine_only_copies_corrected_hooks(monkeypatch):
    from fbv3.config import JvmConfig
    from fbv3.jvm import toolchain
    base = toolchain.JAVA27_UNSAFE_IMAGE
    calls = []
    monkeypatch.setattr(toolchain.docker, "image_exists", lambda image: image == base)
    monkeypatch.setattr(toolchain.docker, "effective_limits", lambda memory, cpus: (1024, 1))
    monkeypatch.setattr(toolchain, "ensure_image", lambda: JvmConfig().image)
    monkeypatch.setattr(toolchain, "_ensure", lambda tag, filename, **kwargs:
                        calls.append((tag, filename, kwargs)) or tag)
    assert toolchain.ensure_java27_image() == toolchain.JAVA27_IMAGE
    assert calls == [(toolchain.JAVA27_IMAGE, "legacy-hook-overlay.Dockerfile", {
        "build_args": {"BASE_IMAGE": base, "HOOKS_IMAGE": JvmConfig().image}})]


def test_optional_java_build_tools_are_explicit_and_packaged(monkeypatch):
    import subprocess
    from fbv3.jvm import toolchain
    calls = []
    monkeypatch.setattr(toolchain, "ensure_image", lambda: calls.append("jazzer"))
    monkeypatch.setattr(toolchain.docker, "image_exists", lambda image: False)
    monkeypatch.setattr(toolchain.docker, "build_resource_args", lambda: ["--memory=1024m"])
    monkeypatch.setattr(toolchain.subprocess, "run", lambda argv, **kw:
        calls.append((argv, kw)) or subprocess.CompletedProcess(argv, 0))
    assert container_cli.main(["setup", "--language", "jvm", "--build-tools"]) == 0
    argv, options = calls[-1]
    assert argv[-3:] == ["-t", toolchain.BUILDER_IMAGE, "-"]
    assert "ant nodejs" in options["input"] and "BAZELISK_SHA256=" in options["input"]
    assert "sha256sum -c -" in options["input"]
    assert container_cli.main(["setup", "--build-tools"]) == 2


def test_jvm_inventory_maps_windows_source_path(monkeypatch):
    seen = []
    monkeypatch.setenv("FBV3_HOST_WORKSPACE", r"C:\work")
    monkeypatch.setattr(container_cli.cli, "dispatch", lambda args: seen.append(args.source) or 0)
    assert container_cli.main(["inspect-jvm", r"C:\work\java-project", "--json"]) == 0
    assert seen == ["/workspace/java-project"]


def test_optional_jni_toolchain_is_explicit_and_packaged(monkeypatch):
    import subprocess
    from fbv3.jvm import toolchain
    calls = []
    monkeypatch.setattr(toolchain, "ensure_image", lambda: calls.append("jazzer"))
    monkeypatch.setattr(toolchain, "ensure_builder_image", lambda: calls.append("builder"))
    monkeypatch.setattr(toolchain.docker, "image_exists", lambda image: False)
    monkeypatch.setattr(toolchain.docker, "build_resource_args", lambda: ["--memory=1024m"])
    monkeypatch.setattr(toolchain.subprocess, "run", lambda argv, **kw:
        calls.append((argv, kw)) or subprocess.CompletedProcess(argv, 0))
    assert container_cli.main(["setup", "--language", "jvm", "--native-libraries"]) == 0
    argv, options = calls[-1]
    assert argv[-3:] == ["-t", toolchain.NATIVE_IMAGE, "-"]
    assert "libclang-rt-18-dev" in options["input"] and "ASAN_SYMBOLIZER_PATH=" in options["input"]
    assert container_cli.main(["setup", "--native-libraries"]) == 2


def test_jvm_toolchain_recipe_is_packaged_and_uses_selected_engine(monkeypatch):
    import subprocess
    import tarfile
    from fbv3.config import JvmConfig
    from fbv3.jvm import toolchain
    calls = []
    monkeypatch.setenv("DOCKER_HOST", "unix:///selected-engine.sock")
    monkeypatch.setattr(toolchain.docker, "image_exists", lambda image: False)
    monkeypatch.setattr(toolchain.docker, "effective_limits", lambda memory, cpus: (4096, 2))
    monkeypatch.setattr(toolchain.docker, "build_resource_args", lambda: ["--memory=1024m"])
    monkeypatch.setattr(toolchain.subprocess, "run", lambda argv, **kw:
        calls.append((argv, kw)) or subprocess.CompletedProcess(argv, 0))
    assert toolchain.ensure_image() == JvmConfig().image
    argv, options = calls[0]
    assert argv == ["docker", "build", "--platform", "linux/amd64", "--memory=1024m", "-t", "fbv3-jazzer:0.30.0", "-"]
    assert "sha256sum -c -" in options["input"] and "openjdk-21" in options["input"]
    assert options["env"]["DOCKER_HOST"] == "unix:///selected-engine.sock"
    argv, options = calls[1]
    assert argv[-3:] == ["-t", toolchain.COVERAGE_IMAGE, "-"] and not options["text"]
    with tarfile.open(fileobj=io.BytesIO(options["input"])) as archive:
        assert set(archive.getnames()) == {"Dockerfile", "coverage-counters.patch"}
        recipe = archive.extractfile("Dockerfile").read().decode()
        patch = archive.extractfile("coverage-counters.patch").read().decode()
    assert "dd9416b74d263b56fc848cd782b061baf5f962a6" in recipe
    assert "sha256sum -c -" in recipe and "--jobs=2" in recipe
    assert "CountersTracker::CoverageId" in patch and "initialExecutionRecorded" in patch
    argv, options = calls[2]
    assert argv[-3:] == ["-t", toolchain.UTF8_IMAGE, "-"]
    assert "BASE_IMAGE=" + toolchain.COVERAGE_IMAGE in argv
    assert "ENV LANG=C.UTF-8 LC_ALL=C.UTF-8" in options["input"]
    argv, options = calls[3]
    assert argv[-3:] == ["-t", toolchain.FAULT_IMAGE, "-"]
    assert "BASE_IMAGE=" + toolchain.UTF8_IMAGE in argv
    with tarfile.open(fileobj=io.BytesIO(options["input"])) as archive:
        assert set(archive.getnames()) == {"Dockerfile", "fault-types.patch"}
        assert "LOG_SOURCE_SHA256=" in archive.extractfile("Dockerfile").read().decode()
        assert "FBV3_THROWABLE_CHAIN" in archive.extractfile("fault-types.patch").read().decode()
    argv, options = calls[4]
    assert argv[-3:] == ["-t", toolchain.UNSAFE_IMAGE, "-"]
    assert "BASE_IMAGE=" + toolchain.FAULT_IMAGE in argv
    with tarfile.open(fileobj=io.BytesIO(options["input"])) as archive:
        assert set(archive.getnames()) == {"Dockerfile", "unsafe-widths.patch"}
        assert "UNSAFE_SOURCE_SHA256=" in archive.extractfile("Dockerfile").read().decode()
        assert "checkByteSizedAccess(arguments, 8)" in archive.extractfile("unsafe-widths.patch").read().decode()
    argv, options = calls[5]
    assert argv[-3:] == ["-t", JvmConfig().image, "-"]
    assert "BASE_IMAGE=" + toolchain.UNSAFE_IMAGE in argv
    with tarfile.open(fileobj=io.BytesIO(options["input"])) as archive:
        assert set(archive.getnames()) == {"Dockerfile", "coverage-counters.patch", "legacy-hooks.patch"}
        assert "fbv3_legacy_hooks_shaded" in archive.extractfile("Dockerfile").read().decode()
        assert "findSpecial" in archive.extractfile("legacy-hooks.patch").read().decode()


def test_jvm_legacy_hooks_require_source_build_budget_even_with_old_coverage_image(monkeypatch):
    import subprocess
    from fbv3.config import JvmConfig
    from fbv3.jvm import toolchain
    calls = []
    monkeypatch.setattr(toolchain.docker, "image_exists", lambda image: image == toolchain.COVERAGE_IMAGE)
    monkeypatch.setattr(toolchain.docker, "effective_limits", lambda memory, cpus: (1024, 1))
    monkeypatch.setattr(toolchain.docker, "build_resource_args", lambda: ["--memory=1024m"])
    monkeypatch.setattr(toolchain.subprocess, "run", lambda argv, **kw:
        calls.append((argv, kw)) or subprocess.CompletedProcess(argv, 0))
    with pytest.raises(ConfigError, match="legacy-hook.*4096 MiB"):
        toolchain.ensure_image()
    assert not calls
    monkeypatch.setattr(toolchain.docker, "image_exists", lambda image: image == JvmConfig().image)
    assert toolchain.ensure_image() == JvmConfig().image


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
