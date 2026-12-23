"""Build the packaged, version-pinned Jazzer images when a project first needs them."""
from __future__ import annotations

import os
import shlex
import subprocess
import tempfile
import uuid
from importlib.resources import files
from pathlib import Path

from fbv3.common.time_limit import remaining_timeout, run_process
from fbv3.common.config import ConfigError
from fbv3.common.sandbox import docker

IMAGE = "fbv3-jazzer:0.30.0-fbv3-coverage2-faults1-unsafe1-legacy1-utf8"  # Jazzer on JDK 21
UPSTREAM_IMAGE = "fbv3-jazzer:0.30.0"
COVERAGE_IMAGE = "fbv3-jazzer:0.30.0-fbv3-coverage2"
UTF8_IMAGE = "fbv3-jazzer:0.30.0-fbv3-coverage2-utf8"
FAULT_IMAGE = "fbv3-jazzer:0.30.0-fbv3-coverage2-faults1-utf8"
UNSAFE_IMAGE = "fbv3-jazzer:0.30.0-fbv3-coverage2-faults1-unsafe1-utf8"
JAVA27_BASE_IMAGE = "fbv3-jazzer:0.30.0-fbv3-coverage3-utf8"
JAVA27_FAULT_IMAGE = "fbv3-jazzer:0.30.0-fbv3-coverage3-faults1-utf8"
JAVA27_UNSAFE_IMAGE = "fbv3-jazzer:0.30.0-fbv3-coverage3-faults1-unsafe1-utf8"
JAVA27_IMAGE = "fbv3-jazzer:0.30.0-fbv3-coverage3-faults1-unsafe1-legacy1-utf8"
MEMORY = ("building Jazzer requires a 4096 MiB container limit; use --profile standard on a machine with enough memory")


def _ensure(tag: str, filename: str, *, context: tuple[str, ...] = (), build_args: dict[str, str] | None = None,
            deadline=None, stopped=None) -> str:
    if docker.image_exists(tag):
        return tag
    resources = files("fbv3.harness.build.jvm")
    with tempfile.TemporaryDirectory(prefix="fbv3-image-") as directory:
        for name, source in (("Dockerfile", filename), *((name, name) for name in context)):
            (Path(directory) / name).write_bytes(resources.joinpath(source).read_bytes())
        try:
            result = run_process(["docker", "build", "--platform", "linux/amd64", *docker.build_resource_args(),
                *(arg for name, value in (build_args or {}).items() for arg in ("--build-arg", name + "=" + value)),
                "-t", tag, directory], timeout=remaining_timeout(7200, deadline, stopped), stopped=stopped,
                env={**os.environ, "DOCKER_BUILDKIT": "0"})
        except subprocess.TimeoutExpired:
            raise ConfigError(f"Java image {tag} was not built in time") from None
    if result.returncode:
        raise ConfigError(f"Java image {tag} could not be built (exit {result.returncode}): "
                          + (result.stdout + result.stderr).decode(errors="replace")[-2000:])
    return tag


def can_install() -> bool:
    """The image is present, or the container limit is large enough to build it."""
    return docker.image_exists(IMAGE) or docker.effective_limits(4096, 2.0)[0] >= 4096


def _require_memory() -> None:
    if docker.effective_limits(4096, 2.0)[0] < 4096:
        raise ConfigError(MEMORY)


def ensure_image(**limits) -> str:
    """Jazzer on JDK 21. ``limits``: the deadline and stop flag of the run that needs it."""
    if docker.image_exists(IMAGE):
        return IMAGE
    _require_memory()
    _ensure(UPSTREAM_IMAGE, "jazzer.Dockerfile", **limits)
    _ensure_unsafe_image(**limits)
    return _ensure(IMAGE, "legacy-hooks.Dockerfile", context=("coverage-counters.patch", "legacy-hooks.patch"),
                   build_args={"BASE_IMAGE": UNSAFE_IMAGE}, **limits)


def _ensure_unsafe_image(**limits) -> str:
    if docker.image_exists(UNSAFE_IMAGE):
        return UNSAFE_IMAGE
    if not docker.image_exists(FAULT_IMAGE) and not docker.image_exists(UTF8_IMAGE):
        if not docker.image_exists(COVERAGE_IMAGE):
            _require_memory()
            _ensure(COVERAGE_IMAGE, "coverage-fix.Dockerfile", context=("coverage-counters.patch",), **limits)
        _ensure(UTF8_IMAGE, "utf8.Dockerfile", build_args={"BASE_IMAGE": COVERAGE_IMAGE}, **limits)
    _ensure(FAULT_IMAGE, "fault-types.Dockerfile", context=("fault-types.patch",), build_args={"BASE_IMAGE": UTF8_IMAGE}, **limits)
    return _ensure(UNSAFE_IMAGE, "unsafe-widths.Dockerfile", context=("unsafe-widths.patch",),
                   build_args={"BASE_IMAGE": FAULT_IMAGE}, **limits)


def ensure_java27_image(**limits) -> str:
    """Keep the established engine for older JDKs and opt into newer bytecode."""
    if docker.image_exists(JAVA27_IMAGE):
        return JAVA27_IMAGE
    ensure_image(**limits)
    if not docker.image_exists(JAVA27_UNSAFE_IMAGE):
        if not docker.image_exists(JAVA27_FAULT_IMAGE) and not docker.image_exists(JAVA27_BASE_IMAGE):
            _require_memory()
            _ensure(JAVA27_BASE_IMAGE, "coverage-java27.Dockerfile",
                    context=("coverage-counters.patch", "java27-dependencies.patch"), **limits)
        _ensure(JAVA27_FAULT_IMAGE, "fault-types.Dockerfile", context=("fault-types.patch",),
                build_args={"BASE_IMAGE": JAVA27_BASE_IMAGE}, **limits)
        _ensure(JAVA27_UNSAFE_IMAGE, "unsafe-widths.Dockerfile", context=("unsafe-widths.patch",),
                build_args={"BASE_IMAGE": JAVA27_FAULT_IMAGE}, **limits)
    return _ensure(JAVA27_IMAGE, "legacy-hook-overlay.Dockerfile", build_args={
        "BASE_IMAGE": JAVA27_UNSAFE_IMAGE, "HOOKS_IMAGE": IMAGE}, **limits)


def smoke(image: str, *, directory: Path | None = None, timeout_s: int = 180,
          native_sanitizers: tuple[str, ...] = ()) -> str:
    from fbv3.core.jvm.evidence import coverage_xml, vm_options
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
