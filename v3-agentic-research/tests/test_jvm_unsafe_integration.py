"""Retain Jazzer's real Unsafe checks for legacy dependency class files."""
import os
import re
import shutil
import struct
from pathlib import Path

import pytest

from fbv3.core.jvm.evidence import digest, save, vm_options
from fbv3.common.sandbox import docker
from fbv3.common.source import git_metadata
from fbv3.harness.build.jvm.toolchain import IMAGE

pytestmark = pytest.mark.docker


def test_real_upstream_unsafe_cases_keep_checks_on_java6_bytecode(tmp_path):
    source_path = os.environ.get("FBV3_TEST_JAZZER_SOURCE")
    dependencies_path = os.environ.get("FBV3_TEST_JAZZER_JUNIT_DEPS")
    compiler = os.environ.get("FBV3_TEST_UNSAFE_COMPILER", IMAGE + "-jdk8")
    image = os.environ.get("FBV3_TEST_UNSAFE_IMAGE", compiler)
    if not source_path or not dependencies_path or not docker.image_exists(image) or not docker.image_exists(compiler):
        pytest.skip("set pinned Jazzer source, genuine JUnit dependencies, and the candidate engine")
    source, dependencies = Path(source_path).resolve(), Path(dependencies_path).resolve()
    metadata = git_metadata(source)
    assert metadata["source_commit"] == "dd9416b74d263b56fc848cd782b061baf5f962a6" and not metadata["source_dirty"]
    sources = source / "sanitizers/src/test/java/com/example"
    (tmp_path / "classes").mkdir()
    for name in ("UnsafeArrayValid.java", "UnsafeArrayOutOfBounds.java"):
        shutil.copyfile(sources / name, tmp_path / name)
        assert digest(sources / name) == digest(tmp_path / name)
    (tmp_path / "UnsafeCases.java").write_text('''import java.lang.reflect.InvocationTargetException;
import java.nio.charset.StandardCharsets;
import com.example.UnsafeArrayOutOfBounds;
public class UnsafeCases {
 public static void fuzzerTestOneInput(byte[] input) throws Throwable {
  String method=new String(input,StandardCharsets.UTF_8);
  if(method.length()==0)return;
  try { UnsafeArrayOutOfBounds.class.getMethod(method,Boolean.class).invoke(new UnsafeArrayOutOfBounds(),Boolean.FALSE); }
  catch(InvocationTargetException failure){throw failure.getCause();}
 }
}''')
    def invoke(selected, command, name, timeout=30):
        result = docker.run_container(["docker", "run", "--rm", "--network", "none",
            *docker.resource_args(2048, 1, 128), "--user", docker.uid_gid(), "-w", "/control",
            *docker.bind_mount(tmp_path, "/control"), *docker.bind_mount(dependencies, "/deps", "ro"),
            "--entrypoint", command[0], selected, *command[1:]], timeout=timeout)
        (tmp_path / (name + ".log")).write_bytes(result.stdout + result.stderr)
        return result.returncode, (result.stdout + result.stderr).decode(errors="replace")
    code, text = invoke(compiler, ["javac", "-source", "6", "-target", "6", "-g", "-cp",
        "/opt/jazzer/jazzer_standalone.jar:/deps/*", "-d", "/control/classes",
        "/control/UnsafeArrayValid.java", "/control/UnsafeArrayOutOfBounds.java", "/control/UnsafeCases.java"], "compile", 90)
    assert code == 0, text
    for name in ("UnsafeArrayValid", "UnsafeArrayOutOfBounds"):
        assert struct.unpack(">H", (tmp_path / "classes/com/example" / (name + ".class")).read_bytes()[6:8])[0] == 50
    (tmp_path / "valid-input").write_bytes(b"valid")
    common = ["/opt/jazzer/jazzer", "--cp=/control/classes:/deps/*", "--instrumentation_includes=com.example.**:UnsafeCases",
              "--jvm_args=" + vm_options(512, 1), "--keep_going=1", "-runs=1"]
    code, text = invoke(image, [*common, "--target_class=com.example.UnsafeArrayValid", "/control/valid-input"], "valid")
    assert code == 0 and "UnsafeSanitizer" in text, text[-3000:]
    cases = re.findall(r"public void (\w+_end)\(Boolean ignored\)", (tmp_path / "UnsafeArrayOutOfBounds.java").read_text())
    assert len(cases) == 50
    results = []
    for method in cases:
        (tmp_path / "input").write_text(method)
        code, text = invoke(image, [*common, "--target_class=UnsafeCases", "/control/input"], method)
        assert code == 77 and "FuzzerSecurityIssueCritical" in text and "exceeds end offset" in text, text[-3000:]
        assert 'because "method" is null' not in text
        results.append({"method": method, "exit_code": code, "log_sha256": digest(tmp_path / (method + ".log"))})
    save(tmp_path / "control.json", {"source": metadata, "image": image, "compiler": compiler,
        "classfile_version": 50, "upstream_sources": {name: digest(tmp_path / name)
        for name in ("UnsafeArrayValid.java", "UnsafeArrayOutOfBounds.java")},
        "valid_exit_code": 0, "invalid_accesses": results})
