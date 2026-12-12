"""Install the packaged, version-pinned Jazzer toolchain in the selected engine."""
from __future__ import annotations

import os
import shlex
import subprocess
import tempfile
import uuid
from importlib.resources import files
from pathlib import Path

from fbv3.config import ConfigError, JvmConfig
from fbv3.sandbox import docker

BUILDER_IMAGE = "fbv3-java-builder:jdk21-v1"
NATIVE_IMAGE = "fbv3-jazzer-native:0.30.0-clang18-v1"


def _ensure(tag: str, filename: str) -> str:
    if docker.image_exists(tag):
        return tag
    recipe = files("fbv3.jvm").joinpath(filename).read_text(encoding="utf-8")
    result = subprocess.run(["docker", "build", "--platform", "linux/amd64",
        *docker.build_resource_args(), "-t", tag, "-"], input=recipe, text=True, check=False,
        env={**os.environ, "DOCKER_BUILDKIT": "0"})
    if result.returncode:
        raise ConfigError(f"Java toolchain image {tag} build failed with exit code {result.returncode}")
    return tag


def ensure_image() -> str:
    return _ensure(JvmConfig().image, "jazzer.Dockerfile")


def ensure_builder_image() -> str:
    ensure_image()
    return _ensure(BUILDER_IMAGE, "java-builder.Dockerfile")


def ensure_native_image() -> str:
    ensure_builder_image()
    return _ensure(NATIVE_IMAGE, "native-builder.Dockerfile")


def smoke(image: str, *, directory: Path | None = None, timeout_s: int = 180,
          native_sanitizers: tuple[str, ...] = ()) -> str:
    from fbv3.jvm.evidence import coverage_xml, vm_options
    if set(native_sanitizers) - {"address", "undefined"}:
        raise ConfigError("JVM smoke supports address and undefined native sanitizers")
    with tempfile.TemporaryDirectory(prefix=".fbv3-jvm-doctor-", dir=directory or Path.cwd()) as temporary:
        work = Path(temporary).resolve()
        source, output = work / "source", work / "output"
        source.mkdir()
        output.mkdir()
        (source / "Probe.java").write_text("public final class Probe { public static int read(byte[] input) { return input.length; } }\n")
        (source / "Smoke.java").write_text('''public final class Smoke {
 public static void fuzzerInitialize() {
  var args = java.lang.management.ManagementFactory.getRuntimeMXBean().getInputArguments();
  if (!args.contains("-XX:ActiveProcessorCount=1") || !args.contains("-XX:-OmitStackTraceInFastThrow")
      || Runtime.getRuntime().availableProcessors() != 1) throw new AssertionError("JVM limits missing: " + args);
 }
 public static void fuzzerTestOneInput(byte[] input) { Probe.read(input); }
}\n''')
        sanitizers = "".join(" --" + {"address": "asan", "undefined": "ubsan"}[value] for value in native_sanitizers)
        script = ('set -eu\nmkdir -p /probe-output/classes\n'
            'javac -g -d /probe-output/classes /probe-source/*.java\n'
            '/opt/jazzer/jazzer --cp=/probe-output/classes --target_class=Smoke '
            '--instrumentation_includes=Probe --jvm_args=' + shlex.quote(vm_options(512, 1)) + sanitizers + ' '
            '--coverage_dump=/probe-output/coverage.exec -runs=1\n'
            'java -jar /opt/jazzer/jacococli.jar report /probe-output/coverage.exec '
            '--classfiles /probe-output/classes --xml /probe-output/coverage.xml\n')
        result = docker.run_container(["docker", "run", "--rm", "--network", "none", "--entrypoint", "bash",
            *docker.resource_args(1024, 1, 256), *docker.label_args("doctor-" + uuid.uuid4().hex, "doctor"),
            "--user", docker.uid_gid(), "-e", "HOME=/tmp",
            *docker.bind_mount(source, "/probe-source", "ro"), *docker.bind_mount(output, "/probe-output"),
            image, "-lc", script], timeout=timeout_s)
        xml = output / "coverage.xml"
        if result.returncode or not xml.is_file() or not any(m["covered"] and m["name"].startswith("Probe.read(")
                for m in coverage_xml(xml, source)["methods"]):
            logs = (result.stdout + result.stderr).decode(errors="replace")
            raise ConfigError(f"JVM toolchain smoke test failed (exit {result.returncode}): " + logs[-1600:].strip())
    return "compiled and ran a Jazzer target with measured JaCoCo method coverage"
