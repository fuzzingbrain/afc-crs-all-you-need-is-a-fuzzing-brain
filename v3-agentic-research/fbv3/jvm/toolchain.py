"""Install the packaged, version-pinned Jazzer toolchain in the selected engine."""
from __future__ import annotations

import os
import io
import shlex
import subprocess
import tarfile
import tempfile
import uuid
from importlib.resources import files
from pathlib import Path

from fbv3.config import ConfigError, JvmConfig
from fbv3.sandbox import docker

UPSTREAM_IMAGE = "fbv3-jazzer:0.30.0"
COVERAGE_IMAGE = "fbv3-jazzer:0.30.0-fbv3-coverage2"
UTF8_IMAGE = "fbv3-jazzer:0.30.0-fbv3-coverage2-utf8"
FAULT_IMAGE = "fbv3-jazzer:0.30.0-fbv3-coverage2-faults1-utf8"
UNSAFE_IMAGE = "fbv3-jazzer:0.30.0-fbv3-coverage2-faults1-unsafe1-utf8"
JAVA27_BASE_IMAGE = "fbv3-jazzer:0.30.0-fbv3-coverage3-utf8"
JAVA27_FAULT_IMAGE = "fbv3-jazzer:0.30.0-fbv3-coverage3-faults1-utf8"
JAVA27_UNSAFE_IMAGE = "fbv3-jazzer:0.30.0-fbv3-coverage3-faults1-unsafe1-utf8"
JAVA27_IMAGE = "fbv3-jazzer:0.30.0-fbv3-coverage3-faults1-unsafe1-legacy1-utf8"
LEGACY_BUILDER_IMAGE = "fbv3-java-builder:jdk21-v5"
BUILDER_IMAGE = "fbv3-java-builder:jdk21-v6"
LEGACY_NATIVE_IMAGE = "fbv3-jazzer-native:0.30.0-fbv3-coverage2-faults1-unsafe1-clang18-v5"
NATIVE_IMAGE = "fbv3-jazzer-native:0.30.0-fbv3-coverage2-faults1-unsafe1-legacy1-clang18-v6"


def _ensure(tag: str, filename: str, *, context: tuple[str, ...] = (),
            build_args: dict[str, str] | None = None) -> str:
    if docker.image_exists(tag):
        return tag
    resources = files("fbv3.jvm")
    recipe = resources.joinpath(filename).read_text(encoding="utf-8")
    build_input = recipe
    if context:
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode="w") as archive:
            for name, content in [("Dockerfile", recipe.encode()), *(
                    (name, resources.joinpath(name).read_bytes()) for name in context)]:
                entry = tarfile.TarInfo(name)
                entry.size, entry.mode = len(content), 0o644
                archive.addfile(entry, io.BytesIO(content))
        build_input = stream.getvalue()
    result = subprocess.run(["docker", "build", "--platform", "linux/amd64",
        *docker.build_resource_args(),
        *(arg for name, value in (build_args or {}).items() for arg in ("--build-arg", name + "=" + value)),
        "-t", tag, "-"], input=build_input, text=not context, check=False,
        env={**os.environ, "DOCKER_BUILDKIT": "0"})
    if result.returncode:
        raise ConfigError(f"Java toolchain image {tag} build failed with exit code {result.returncode}")
    return tag


def ensure_image() -> str:
    target = JvmConfig().image
    if docker.image_exists(target):
        return target
    if docker.effective_limits(4096, 2.0)[0] < 4096:
        raise ConfigError("building the pinned Jazzer legacy-hook toolchain requires a 4096 MiB container limit; "
                          "run 'fbv3 --profile standard setup --language jvm' or select an existing compatible jvm.image")
    _ensure(UPSTREAM_IMAGE, "jazzer.Dockerfile")
    _ensure_unsafe_image()
    return _ensure(target, "legacy-hooks.Dockerfile",
                   context=("coverage-counters.patch", "legacy-hooks.patch"),
                   build_args={"BASE_IMAGE": UNSAFE_IMAGE})


def _ensure_unsafe_image() -> str:
    if docker.image_exists(UNSAFE_IMAGE):
        return UNSAFE_IMAGE
    if not docker.image_exists(FAULT_IMAGE) and not docker.image_exists(UTF8_IMAGE):
        if not docker.image_exists(COVERAGE_IMAGE):
            if docker.effective_limits(4096, 2.0)[0] < 4096:
                raise ConfigError("building the pinned Jazzer coverage toolchain requires a 4096 MiB container limit; "
                                  "run 'fbv3 --profile standard setup --language jvm' or select an existing compatible jvm.image")
            _ensure(COVERAGE_IMAGE, "coverage-fix.Dockerfile", context=("coverage-counters.patch",))
        _ensure(UTF8_IMAGE, "utf8.Dockerfile", build_args={"BASE_IMAGE": COVERAGE_IMAGE})
    _ensure(FAULT_IMAGE, "fault-types.Dockerfile", context=("fault-types.patch",), build_args={"BASE_IMAGE": UTF8_IMAGE})
    return _ensure(UNSAFE_IMAGE, "unsafe-widths.Dockerfile", context=("unsafe-widths.patch",),
                   build_args={"BASE_IMAGE": FAULT_IMAGE})


def ensure_builder_image() -> str:
    ensure_image()
    engine = JvmConfig().image
    for previous in (LEGACY_BUILDER_IMAGE, "fbv3-java-builder:jdk21-v4"):
        if docker.image_exists(previous):
            return _ensure(BUILDER_IMAGE, "runtime-engine.Dockerfile",
                           build_args={"BASE_IMAGE": previous, "ENGINE_IMAGE": engine})
    return _ensure(BUILDER_IMAGE, "java-builder.Dockerfile", build_args={"BASE_IMAGE": engine})


def ensure_java27_image() -> str:
    """Keep the established engine for older JDKs and opt into newer bytecode."""
    if docker.image_exists(JAVA27_IMAGE):
        return JAVA27_IMAGE
    ensure_image()
    if not docker.image_exists(JAVA27_UNSAFE_IMAGE):
        if not docker.image_exists(JAVA27_FAULT_IMAGE) and not docker.image_exists(JAVA27_BASE_IMAGE):
            if docker.effective_limits(4096, 2.0)[0] < 4096:
                raise ConfigError("building the Java 27 coverage engine requires a 4096 MiB container limit; "
                                  "run 'fbv3 --profile standard setup --language jvm --jdk 27'")
            _ensure(JAVA27_BASE_IMAGE, "coverage-java27.Dockerfile",
                    context=("coverage-counters.patch", "java27-dependencies.patch"))
        _ensure(JAVA27_FAULT_IMAGE, "fault-types.Dockerfile", context=("fault-types.patch",),
                build_args={"BASE_IMAGE": JAVA27_BASE_IMAGE})
        _ensure(JAVA27_UNSAFE_IMAGE, "unsafe-widths.Dockerfile", context=("unsafe-widths.patch",),
                build_args={"BASE_IMAGE": JAVA27_FAULT_IMAGE})
    return _ensure(JAVA27_IMAGE, "legacy-hook-overlay.Dockerfile", build_args={
        "BASE_IMAGE": JAVA27_UNSAFE_IMAGE, "HOOKS_IMAGE": JvmConfig().image})


def ensure_native_image() -> str:
    ensure_builder_image()
    for previous in (LEGACY_NATIVE_IMAGE, "fbv3-jazzer-native:0.30.0-fbv3-coverage2-faults1-clang18-v4"):
        if docker.image_exists(previous):
            return _ensure(NATIVE_IMAGE, "runtime-engine.Dockerfile",
                           build_args={"BASE_IMAGE": previous, "ENGINE_IMAGE": JvmConfig().image})
    return _ensure(NATIVE_IMAGE, "native-builder.Dockerfile", build_args={"BASE_IMAGE": BUILDER_IMAGE})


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
  java.util.List<String> args = java.lang.management.ManagementFactory.getRuntimeMXBean().getInputArguments();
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
