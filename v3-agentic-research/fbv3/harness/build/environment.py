"""The project image: what a project is built in, fuzzed in and reproduced in.

The build agent chooses a base and submits the ``install`` commands it tried out in
a throwaway container; the system runs them once more on the clean base. Nothing
here exists before that agent has seen the project: until then all work happens in
the workspace image.
"""

from __future__ import annotations

import hashlib
import os
import subprocess
import uuid
from contextlib import contextmanager
from pathlib import Path

from fbv3.common.time_limit import remaining_timeout, run_process
from fbv3.common.config import ConfigError
from fbv3.common.provenance import PROJECT_IMAGES
from fbv3.common.sandbox import docker

CLANG_IMAGE = "gcr.io/oss-fuzz-base/base-builder:ubuntu-24-04"
GIVEN = "given"  # the base of a task that names its own image

# What sessions and measurements use in the project image. A base that lacks one gets it
# when its packages can be reached; the work goes on without it otherwise.
TOOLS = {"rg": "ripgrep", "python3": "python3", "file": "file", "xxd": "xxd", "less": "less"}
NATIVE_TOOLS = {**TOOLS, "gdb": "gdb libc6-dbg"}
ADD_TOOLS = """\
RUN missing=""; {checks} \\
    if [ -n "$missing" ]; then apt-get update; for package in $missing; do \\
      DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends $package || true; done; fi
"""
# A Java image of the project's own gets the pinned Jazzer, and a JDK for the bytecode analysis.
JAZZER = """\
COPY --from=engine /opt/jazzer /opt/jazzer
COPY --from=engine /usr/lib/jvm/java-21-openjdk-amd64 /opt/fbv3-jdks/tools
COPY --from=engine /etc/java-21-openjdk /etc/java-21-openjdk
ENV JAZZER_HOME=/opt/jazzer FBV3_JAVA_TOOLS_HOME=/opt/fbv3-jdks/tools
"""


class EnvironmentUnavailable(RuntimeError):
    """Docker could not provide the container or the image; no command is to blame."""


class InstallFailed(RuntimeError):
    """The install commands did not run through; the message is their output."""


# -- the base -----------------------------------------------------------------------------------


def is_java(task) -> bool:
    return task.language in ("java", "jvm")


def bases(task) -> dict[str, str]:
    """What the build agent can choose from, with what it says about each."""
    if task.builder_image:
        return {GIVEN: f"the image the user gave for this project ({task.builder_image})"}
    if is_java(task):
        from fbv3.harness.build.jvm.jdks import SUPPORTED
        return {f"jdk{version}": f"Jazzer with JDK {version}, Maven, git and curl; the harnesses also run on this JDK"
                for version in SUPPORTED}
    return {"clang": "OSS-Fuzz base-builder: Ubuntu 24.04 with Clang, libFuzzer, AFL++, make, CMake, git and curl"}


def check_bases(task) -> str:
    """Raise early when this machine can provide none of the bases."""
    if is_java(task) and not task.builder_image:
        from fbv3.harness.build.jvm.toolchain import can_install
        if not can_install():
            raise ConfigError("Java needs a 4096 MiB container limit once, to build Jazzer; use --profile standard "
                              "on a machine with enough memory")
    return "chosen by the build agent and prepared during the run"


def prepare_base(task, base: str, *, directory: Path, deadline=None, stopped=None) -> str:
    """The id of ``base`` with the tools FBv3 works with in it."""
    limits = {"deadline": deadline, "stopped": stopped}
    try:
        if base == GIVEN:
            image = task.builder_image
        elif is_java(task):
            from fbv3.harness.build.jvm.jdks import ensure
            image = ensure(int(base.removeprefix("jdk")), **limits)
        else:
            image = pull(CLANG_IMAGE, **limits)
        return add_tools(task, image, directory=directory, **limits)
    except ConfigError as exc:  # an image that could not be built or downloaded
        raise EnvironmentUnavailable(str(exc)) from exc


def default_image(task, *, deadline=None, stopped=None) -> str:
    """Where a fuzz target runs that the user built and named no image for."""
    if is_java(task):
        from fbv3.harness.build.jvm.toolchain import ensure_image
        return ensure_image(deadline=deadline, stopped=stopped)
    return pull(CLANG_IMAGE, deadline=deadline, stopped=stopped)


def pull(image: str, *, deadline=None, stopped=None) -> str:
    if not docker.image_exists(image):
        pulled = run_process(["docker", "pull", "--platform", "linux/amd64", image],
                             timeout=remaining_timeout(7200, deadline, stopped), stopped=stopped)
        if pulled.returncode:
            raise EnvironmentUnavailable(f"could not download {image}: {pulled.stderr.decode(errors='replace')[-500:]}")
    return image


def add_tools(task, image: str, *, directory: Path, deadline=None, stopped=None) -> str:
    java = is_java(task)
    checks = " ".join(f'command -v {name} >/dev/null || missing="$missing {packages}";'
                      for name, packages in (TOOLS if java else NATIVE_TOOLS).items())
    engine = ""
    if java and docker.run(["docker", "run", "--rm", "--network", "none", "--entrypoint", "test",
                            *docker.resource_args(256, 1.0, 64), image, "-f", "/opt/jazzer/jacococli.jar"], timeout=120).returncode:
        from fbv3.harness.build.jvm.toolchain import ensure_image
        engine = ensure_image(deadline=deadline, stopped=stopped)
    dockerfile = ((f"FROM {engine} AS engine\n" if engine else "") + f"FROM {image}\nUSER root\n"
                  + (JAZZER if engine else "") + ADD_TOOLS.format(checks=checks))
    return _derive(dockerfile, {}, (image, engine), directory=directory, deadline=deadline, stopped=stopped,
                   timeout_s=3600, failure=EnvironmentUnavailable)


# -- the image of one project --------------------------------------------------------------------


def project_image(install: str, base: str, *, directory: Path, timeout_s: float, deadline=None, stopped=None) -> str:
    """The id of ``base`` with ``install`` run on it; ``base`` itself when nothing has to be installed."""
    if not install.strip():
        return base
    dockerfile = (f"FROM {base}\nUSER root\nCOPY install.sh /fbv3-install.sh\n"
                  "RUN DEBIAN_FRONTEND=noninteractive bash -e /fbv3-install.sh\n")
    return _derive(dockerfile, {"install.sh": install + "\n"}, (base,), directory=directory, deadline=deadline,
                   stopped=stopped, timeout_s=timeout_s, failure=InstallFailed)


def image_id(image: str) -> str:
    found = docker.run(["docker", "image", "inspect", "--format", "{{.Id}}", image], timeout=60)
    if found.returncode:
        raise EnvironmentUnavailable(f"image {image} is not available: {found.stderr.decode(errors='replace')[-300:]}")
    return found.stdout.decode().strip()


def _derive(dockerfile: str, files: dict[str, str], parents, *, directory: Path, deadline, stopped, timeout_s, failure) -> str:
    """Build ``dockerfile`` once; the same content on the same parents is reused."""
    identity = "\0".join([dockerfile, *files.values(), *(image_id(parent) for parent in parents if parent)])
    tag = PROJECT_IMAGES + ":" + hashlib.sha256(identity.encode()).hexdigest()[:16]
    if docker.image_exists(tag):
        return image_id(tag)
    context = Path(directory) / uuid.uuid4().hex
    context.mkdir(parents=True)
    for name, text in {"Dockerfile": dockerfile, **files}.items():
        (context / name).write_text(text)
    try:
        built = run_process(["docker", "build", *docker.build_resource_args(), "-t", tag, str(context)],
                            timeout=remaining_timeout(timeout_s, deadline, stopped), stopped=stopped,
                            env={**os.environ, "DOCKER_BUILDKIT": "0"})
    except subprocess.TimeoutExpired:
        remaining_timeout(1, deadline, stopped)  # the end of the run is no failure of the commands
        raise failure(f"the commands did not finish within {int(timeout_s)} seconds") from None
    log = (built.stdout + built.stderr).decode(errors="replace")
    (context / "build.log").write_text(log)
    if built.returncode:
        raise failure(log[-8000:])
    return image_id(tag)


# -- where the build agent finds out what is missing ----------------------------------------------


@contextmanager
def trial_container(items, *, source: Path, image: str, directory: Path, environment: dict, limits,
                    run_id: str, deadline=None, stopped=None):
    """A container with network and root that holds copies of the source and of the harnesses, and nothing else."""
    staged = Path(directory) / uuid.uuid4().hex
    for item in items:
        for path, text in {item.path: item.code, **item.part_paths}.items():
            (staged / path).parent.mkdir(parents=True, exist_ok=True)
            (staged / path).write_text(text)
    name = "fbv3-env-" + uuid.uuid4().hex[:10]
    variables = {"DEBIAN_FRONTEND": "noninteractive", **environment}
    try:
        started = docker.run(
            ["docker", "run", "-d", "--name", name, *docker.label_args(run_id, "environment"), "--user", "root",
             *docker.resource_args(limits.ws_memory_mb, limits.ws_cpus, limits.ws_pids),
             *docker.build_environment(limits.ws_memory_mb, limits.ws_cpus),
             *[arg for key, value in variables.items() for arg in ("-e", f"{key}={value}")],
             *docker.bind_mount(source, "/src_ro", "ro"), *docker.bind_mount(staged, "/harness_ro", "ro"),
             "--entrypoint", "sleep", image, "infinity"], timeout=remaining_timeout(300, deadline, stopped))
        if started.returncode:
            raise EnvironmentUnavailable(f"the environment container failed to start: {started.stderr.decode(errors='replace')[-800:]}")
        copied = docker.run(["docker", "exec", "--user", "root", name, "sh", "-c",
                             "mkdir -p /src /out /work && cp -a /src_ro/. /src/ && cp -r /harness_ro/. /src/"],
                            timeout=remaining_timeout(600, deadline, stopped))
        if copied.returncode:
            raise EnvironmentUnavailable(f"cannot copy the source into the environment container: {copied.stderr.decode(errors='replace')[-800:]}")
        yield name
    finally:
        docker.run(["docker", "rm", "-f", "-v", name], timeout=120)
