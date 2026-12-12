"""Exercise non-ASCII source, class and filesystem names on the actual JDKs."""
import os
import shlex

import pytest

from fbv3.config import JvmConfig
from fbv3.jvm.evidence import coverage_xml, recipe_sources, vm_options
from fbv3.jvm.java_tools import command as analysis_java
from fbv3.sandbox import docker

pytestmark = pytest.mark.docker


@pytest.mark.parametrize("version", (8, 11, 17, 21, 25, 26, 27))
def test_real_packaged_jdks_compile_and_measure_unicode_names(version, tmp_path):
    from fbv3.jvm.toolchain import JAVA27_IMAGE
    base = os.environ.get("FBV3_TEST_JVM_UTF8_IMAGE", JAVA27_IMAGE if version == 27 else JvmConfig().image)
    image = base + ("-jdk" + str(version) if version != 21 else "")
    if not docker.image_exists(image):
        pytest.skip("install the UTF-8 Jazzer image for this target JDK")
    source = tmp_path / "source"
    source.mkdir()
    (source / "样本.java").write_text('''pa\\u0000ckage 例.a\\u200cb;
public final class 样本 {
 public static int read(byte[] input) { return input.length == 42 ? "中文".length() : input.length; }
}
''', encoding="utf-8")
    (tmp_path / "Smoke.java").write_text('''public final class Smoke {
 public static void fuzzerInitialize() {
  if (!java.nio.charset.Charset.defaultCharset().equals(java.nio.charset.StandardCharsets.UTF_8))
   throw new AssertionError("default charset is " + java.nio.charset.Charset.defaultCharset());
 }
 public static void fuzzerTestOneInput(byte[] input) { 例.ab.样本.read(input); }
}
''', encoding="utf-8")
    script = ('set -eu\nmkdir -p /control/project /control/harness\n'
        'javac -g -d /control/project /control/source/*.java\n'
        'javac -g -cp /control/project -d /control/harness /control/Smoke.java\n'
        '/opt/jazzer/jazzer --cp=/control/project:/control/harness --target_class=Smoke '
        '--instrumentation_includes=例.ab.** --jvm_args=' + shlex.quote(vm_options(512, 1)) + ' '
        '--coverage_dump=/control/coverage.exec -runs=1\n')
    container = ["docker", "run", "--rm", "--network", "none", *docker.resource_args(1024, 1, 256),
        "--user", docker.uid_gid(), *docker.bind_mount(tmp_path, "/control")]
    result = docker.run_container([*container, "--entrypoint", "bash", image, "-c", script], timeout=90)
    (tmp_path / "execution.log").write_bytes(result.stdout + result.stderr)
    assert result.returncode == 0, result.stderr.decode(errors="replace")
    assert (tmp_path / "project/例/ab/样本.class").is_file()
    argv = analysis_java(["-jar", "/opt/jazzer/jacococli.jar", "report", "/control/coverage.exec",
                          "--classfiles", "/control/project", "--xml", "/control/coverage.xml"])
    result = docker.run_container([*container, "--entrypoint", argv[0], image, *argv[1:]], timeout=60)
    (tmp_path / "analysis.log").write_bytes(result.stdout + result.stderr)
    assert result.returncode == 0, result.stderr.decode(errors="replace")
    measured = coverage_xml(tmp_path / "coverage.xml", source,
        sources=recipe_sources(source, {"source_mapping": "package-v2"}))
    assert any(row["covered"] and row["name"] == "例.ab.样本.read([B)I" and row["file"] == "样本.java"
               for row in measured["methods"])
    assert not coverage_xml(tmp_path / "coverage.xml", source,
        sources=recipe_sources(source, {"source_mapping": "package-v1"}))["methods"]
