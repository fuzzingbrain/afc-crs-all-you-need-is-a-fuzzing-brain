"""Keep actual Jazzer replacement sanitizers active in legacy class files."""
import os
import shutil
import struct
from pathlib import Path

import pytest

from fbv3.core.jvm.evidence import digest, save, vm_options
from fbv3.common.sandbox import docker
from fbv3.common.source import git_metadata
from fbv3.harness.build.jvm.toolchain import IMAGE

pytestmark = pytest.mark.docker


@pytest.mark.parametrize("version,major,name,payload", (
    ("1.4", 48, "RegexInsecureQuoteInjection", b"\\E["),
    ("6", 50, "RegexSplitInjection", b"\\E]\\E]]]]]]"),
    ("8", 52, "RegexSplitInjection", b"\\E]\\E]]]]]]"),
))
def test_real_upstream_regex_detector_runs_on_legacy_and_modern_bytecode(tmp_path, version, major, name, payload):
    location = os.environ.get("FBV3_TEST_JAZZER_SOURCE")
    image = os.environ.get("FBV3_TEST_LEGACY_HOOKS_IMAGE", IMAGE)
    compiler = os.environ.get("FBV3_TEST_LEGACY_HOOKS_COMPILER", IMAGE + "-jdk8")
    if not location or not docker.image_exists(image) or not docker.image_exists(compiler):
        pytest.skip("set pinned Jazzer source and install the selected runtime plus JDK 8")
    source = Path(location).resolve()
    metadata = git_metadata(source)
    assert metadata["source_commit"] == "dd9416b74d263b56fc848cd782b061baf5f962a6" and not metadata["source_dirty"]
    original = source / "sanitizers/src/test/java/com/example" / (name + ".java")
    shutil.copyfile(original, tmp_path / original.name)
    assert digest(original) == digest(tmp_path / original.name)
    (tmp_path / "input").write_bytes(payload)
    (tmp_path / "ordinary").write_bytes(b"simple")

    def invoke(selected, command, name, timeout=60):
        result = docker.run_container(["docker", "run", "--rm", "--network", "none",
            *docker.resource_args(1536, 1, 128), "--user", docker.uid_gid(), "-w", "/control",
            *docker.bind_mount(tmp_path, "/control"), "--entrypoint", command[0], selected, *command[1:]],
            timeout=timeout)
        (tmp_path / (name + ".log")).write_bytes(result.stdout + result.stderr)
        return result.returncode, (result.stdout + result.stderr).decode(errors="replace")
    (tmp_path / "classes").mkdir()
    code, text = invoke(compiler, ["javac", "-source", version, "-target", version, "-g",
        "-cp", "/opt/jazzer/jazzer_standalone.jar", "-d", "/control/classes",
        "/control/" + name + ".java"], "compile")
    assert code == 0, text
    assert struct.unpack(">H", (tmp_path / "classes/com/example" / (name + ".class")).read_bytes()[6:8])[0] == major
    command = ["/opt/jazzer/jazzer", "--cp=/control/classes",
        "--target_class=com.example." + name, "--instrumentation_includes=com.example.**",
        "--jvm_args=" + vm_options(512, 1), "--keep_going=1", "-runs=1"]
    ordinary_code, ordinary_text = invoke(image, [*command, "/control/ordinary"], "ordinary")
    assert ordinary_code == 0, ordinary_text[-3000:]
    code, text = invoke(image, [*command, "/control/input"], "jazzer")
    assert code == 77 and "FuzzerSecurityIssueLow" in text and "Regular Expression Injection" in text, text[-3000:]
    save(tmp_path / "control.json", {"source": metadata, "source_sha256": digest(original),
        "image": image, "compiler": compiler, "input_sha256": digest(tmp_path / "input"),
        "classfile_version": major, "exit_code": code, "ordinary_exit_code": ordinary_code,
        "ordinary_log_sha256": digest(tmp_path / "ordinary.log"),
        "log_sha256": digest(tmp_path / "jazzer.log")})
