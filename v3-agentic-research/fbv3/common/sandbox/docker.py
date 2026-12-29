"""Docker plumbing shared by every container FBv3 starts.

Every container gets cgroup caps (memory == memory-swap, so an over-budget
container is OOM-killed instead of pushing this swapless host into reclaim)
and two labels: ``fbv3.run=<run id>`` (so a run can kill exactly its own
containers, even after a hard crash) and ``fbv3.kind`` (workspace / fuzzer /
build / repro). Nothing here ever touches a container it did not label.
"""

from __future__ import annotations

import logging
import csv
import functools
import io
import json
import math
import os
import subprocess
import uuid
from pathlib import Path

logger = logging.getLogger(__name__)


def sanitizer_args() -> list[str]:
    """Keep Moby's syscall allowlist while permitting sanitizer ASLR setup.

    The bundled Apache-2.0 profile is Moby seccomp v0.3.0, commit
    4b8214fc4971e06172938a1f1554ccff6647ee80, with four additional
    personality argument values (ADDR_NO_RANDOMIZE on supported Linux modes).
    Docker reads this file on the client, including with a remote daemon.
    """
    return ["--security-opt", "seccomp=" + str(Path(__file__).with_name("msan-seccomp.json"))]


def portable_sanitizer_args(directory: Path) -> str:
    """Preserve the same syscall profile beside a standalone replay script."""
    import shutil
    shutil.copyfile(Path(__file__).with_name("msan-seccomp.json"), directory / "sanitizer-seccomp.json")
    shutil.copyfile(Path(__file__).with_name("MOBY-LICENSE"), directory / "MOBY-LICENSE")
    return ' --security-opt "seccomp=$here/sanitizer-seccomp.json" '

RUN_LABEL = "fbv3.run"
KIND_LABEL = "fbv3.kind"
SESSION_LABEL = "fbv3.session"
BASH_BIND_MOUNT = r'''fbv3_mount() {
    local source=${1//\"/\"\"}
    printf 'type=bind,"source=%s",target=%s%s' "$source" "$2" "${3:+,readonly}"
}
'''


BUILD_PREFIX = r'''fbv3_build_tools=$(mktemp -d /tmp/fbv3-build-tools.XXXXXX) || exit 1
cat > "$fbv3_build_tools/nproc" <<'FBV3_NPROC'
#!/bin/sh
if [ "$#" -eq 0 ] || [ "$1" = --all ]; then
    printf '%s\n' "$FBV3_BUILD_JOBS"
else
    exec /usr/bin/nproc "$@"
fi
FBV3_NPROC
chmod 755 "$fbv3_build_tools/nproc" || exit 1
export FBV3_REAL_NINJA="$(command -v ninja || true)"
if [ -n "$FBV3_REAL_NINJA" ]; then
    cat > "$fbv3_build_tools/ninja" <<'FBV3_NINJA'
#!/bin/sh
# Only cap parallelism for real builds. Tool mode (ninja -t <tool>, e.g. the
# `-t restat` CMake runs during compiler probing) rejects -j, so pass it through
# untouched; otherwise CMake's TryCompile fails and every Ninja-generator build
# (libheif, poppler, ...) dies before linking.
for fbv3_a in "$@"; do
    case "$fbv3_a" in
        -t) exec "$FBV3_REAL_NINJA" "$@" ;;
    esac
done
exec "$FBV3_REAL_NINJA" "$@" -j "$FBV3_BUILD_JOBS"
FBV3_NINJA
    chmod 755 "$fbv3_build_tools/ninja" || exit 1
fi
export PATH="$fbv3_build_tools:$PATH"
'''


def uid_gid() -> str:
    return f"{os.getuid()}:{os.getgid()}"


def effective_limits(memory_mb: int, cpus: float) -> tuple[int, float]:
    """Environment settings are ceilings, including for already smaller jobs."""
    from fbv3.common.config import ConfigError
    try:
        memory_cap = int(os.environ.get("FBV3_DOCKER_MEMORY_MB", memory_mb))
        cpu_cap = float(os.environ.get("FBV3_DOCKER_CPUS", cpus))
    except ValueError as exc:
        raise ConfigError("FBV3_DOCKER_MEMORY_MB and FBV3_DOCKER_CPUS must be numeric") from exc
    from fbv3.common.resources import selected
    if selected() == "small":
        memory_cap, cpu_cap = min(memory_cap, 1024), min(cpu_cap, 1.0)
    if min(memory_mb, memory_cap) < 6 or not all(math.isfinite(v) and v >= 0.01 for v in (cpus, cpu_cap)):
        raise ConfigError("Docker limits require at least 6 MiB of memory and 0.01 CPU")
    return min(memory_mb, memory_cap), min(cpus, cpu_cap, float(os.cpu_count() or 1))


def build_environment(memory_mb: int, cpus: float) -> list[str]:
    """Keep common compiler drivers within the container's actual limits."""
    memory_mb, cpus = effective_limits(memory_mb, cpus)
    jobs = max(1, min(int(cpus), memory_mb // 512))
    values = {"FBV3_BUILD_JOBS": str(jobs), "NPROC": str(jobs), "MAKEFLAGS": f"-j{jobs}",
              "CMAKE_BUILD_PARALLEL_LEVEL": str(jobs), "CARGO_BUILD_JOBS": str(jobs), "OMP_NUM_THREADS": str(jobs)}
    return [arg for key, value in values.items() for arg in ("-e", f"{key}={value}")]


def rss_limit(memory_mb: int, requested: int) -> int:
    return min(requested, max(1, effective_limits(memory_mb, 1.0)[0] * 3 // 4))


def fuzzer_rss_limit(memory_mb: int, requested: int, fork: int) -> int:
    """Share the container budget between libFuzzer's coordinator and workers."""
    processes = max(1, int(fork) + 1)
    return min(requested, max(1, effective_limits(memory_mb, 1.0)[0] * 3 // (4 * processes)))


def resource_args(memory_mb: int, cpus: float, pids: int = 1024) -> list[str]:
    """The cgroup caps for one container, clamped to a machine that has less, and
    an init process: without one nothing reaps the symbolizers a crashing target
    leaves behind, and they fill the process cap until no command can start.

    The defaults were chosen on a 32-core host. ``--cpus`` is the one cap
    docker validates against the hardware -- "Range of CPUs is from 0.01 to
    2.00, as there are only 2 CPUs available" -- so a build asking for 4 on a
    two-core laptop does not run slowly, it fails to create the container at
    all, and every stage that builds anything dies with it. The cap is a
    ceiling on what one container may take, so lowering it to what exists is
    what the caller meant. Memory ceilings come from the selected profile and
    explicit environment settings. The Docker daemon may be remote, so the
    client's physical RAM is not a reliable memory limit for that daemon.
    These limits do not reserve memory or guarantee that a job will fit.
    """
    memory_mb, cpus = effective_limits(memory_mb, cpus)
    return [f"--memory={memory_mb}m", f"--memory-swap={memory_mb}m", f"--cpus={cpus:g}",
            f"--pids-limit={pids}", "--init"]


def build_resource_args(memory_mb: int = 4096, cpus: float = 2.0) -> list[str]:
    """Equivalent limits accepted by Docker's classic image builder."""
    memory_mb, cpus = effective_limits(memory_mb, cpus)
    return [f"--memory={memory_mb}m", f"--memory-swap={memory_mb}m", "--cpu-period=100000",
            f"--cpu-quota={math.ceil(cpus * 100000)}"]


def label_args(run_id: str, kind: str, session_id: str = "") -> list[str]:
    args = ["--label", f"{KIND_LABEL}={kind}"]
    if run_id:
        args += ["--label", f"{RUN_LABEL}={run_id}"]
    if session_id:
        args += ["--label", f"{SESSION_LABEL}={session_id}"]
    return args


def bind_mount(source, destination: str, mode: str = "rw") -> list[str]:
    """One bind mount, with Docker's CSV quoting for arbitrary host paths."""
    from pathlib import Path
    if mode not in ("ro", "rw") or not destination.startswith("/") or "\0" in destination:
        raise ValueError("a bind mount needs an absolute target and ro/rw mode")
    fields = ["type=bind", "source=" + str(Path(source).resolve()), "target=" + destination]
    if mode == "ro":
        fields.append("readonly")
    output = io.StringIO(newline="")
    csv.writer(output, lineterminator="\r\n").writerow(fields)
    return ["--mount", output.getvalue().removesuffix("\r\n")]


def run(argv: list[str], *, timeout: float, input: bytes | None = None) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(argv, input=input, capture_output=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired as exc:
        return subprocess.CompletedProcess(argv, 124, exc.stdout or b"", (exc.stderr or b"") + b"\n[timeout]")


def run_container(argv: list[str], *, timeout: float, input: bytes | None = None, stopped=None) -> subprocess.CompletedProcess:
    """Run one foreground container and remove it immediately if the client is interrupted."""
    if argv[:2] != ["docker", "run"]:
        raise ValueError("run_container expects docker run")
    name = f"fbv3-once-{uuid.uuid4().hex}"
    command = [*argv[:2], "--name", name, *argv[2:]]
    result = None
    try:
        if stopped is not None and input is None:
            from fbv3.common.time_limit import TimeLimitReached, run_process
            try:
                result = run_process(command, timeout=timeout, stopped=stopped)
            except (TimeLimitReached, subprocess.TimeoutExpired) as exc:
                result = subprocess.CompletedProcess(command, 124, getattr(exc, "stdout", None) or b"",
                    (getattr(exc, "stderr", None) or b"") + b"\n[stopped or timed out]")
        else:
            result = run(command, timeout=timeout, **({"input": input} if input is not None else {}))
        return result
    finally:
        # A timed-out docker client does not stop the daemon's container.
        # Only remove the unique container created by this invocation.
        if result is None or result.returncode == 124:
            try:
                cleanup = run(["docker", "rm", "-f", "-v", name], timeout=60)
                gone = (b"No such container", b"already in progress")
                if cleanup.returncode and not any(text in cleanup.stderr for text in gone):
                    logger.warning("could not remove %s: %s", name, cleanup.stderr.decode(errors="replace")[-400:])
            except Exception as exc:  # noqa: BLE001 -- preserve the original failure
                logger.warning("could not remove %s: %s", name, exc)


def image_exists(tag: str, *, timeout: int = 60) -> bool:
    return run(["docker", "image", "inspect", tag], timeout=timeout).returncode == 0


def engine_info(*, timeout: int = 30) -> dict:
    template = '{"os":{{json .OSType}},"architecture":{{json .Architecture}},"cpus":{{.NCPU}},"memory_bytes":{{.MemTotal}},"storage_driver":{{json .Driver}}}'
    result = run(["docker", "info", "--format", template], timeout=timeout)
    if result.returncode:
        raise RuntimeError(result.stderr.decode(errors="replace").strip()[-300:] or "Docker Engine is unavailable")
    value = json.loads(result.stdout)
    if not isinstance(value, dict):
        raise RuntimeError("Docker Engine returned invalid system information")
    return value


@functools.lru_cache(maxsize=1)
def local_engine_id() -> str:
    """The id of this machine's own Docker Engine, the same after a restart; "" when it is unknown or the engine is remote."""
    try:
        host = run(["docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"], timeout=30)
        if host.returncode or not host.stdout.startswith(b"unix://"):
            return ""
        engine = run(["docker", "info", "--format", "{{.ID}}"], timeout=30)
    except OSError:
        return ""
    return "" if engine.returncode else engine.stdout.decode(errors="replace").strip()


def kill_run_containers(run_id: str) -> int:
    """Remove every container labelled with this run; returns how many."""
    if not run_id:
        return 0
    listed = run(["docker", "ps", "-aq", "--filter", f"label={RUN_LABEL}={run_id}"], timeout=60)
    ids = listed.stdout.decode().split()
    if ids:
        run(["docker", "rm", "-f", "-v", *ids], timeout=120)
        logger.info("removed %d container(s) of run %s", len(ids), run_id)
    return len(ids)


def kill_session_containers(run_id: str, session_id: str) -> int:
    """Remove only containers carrying both this run and session identity."""
    if not run_id or not session_id:
        return 0
    listed = run(["docker", "ps", "-aq", "--filter", f"label={RUN_LABEL}={run_id}",
                  "--filter", f"label={SESSION_LABEL}={session_id}"], timeout=30)
    ids = listed.stdout.decode().split() if listed.returncode == 0 else []
    if ids:
        run(["docker", "rm", "-f", "-v", *ids], timeout=60)
        logger.info("removed %d container(s) of session %s", len(ids), session_id)
    return len(ids)
