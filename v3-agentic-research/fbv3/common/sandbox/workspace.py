"""A workspace: one directory per harness, and the
long-lived container the agents' commands run in.

Host layout (mounted at ``/ws`` in the container):

    src/            the project's /src exactly as its builder image has it
                    (also mounted read-only at /src, so debug paths resolve)
    harness/        harness source(s) the directed stage works on
    builds/         harness-stage builds, one dir per round and sanitizer
    out/address/    the ASan fuzz target + runtime sidecars       (read-only)
    out/coverage/   the coverage-instrumented fuzz target          (read-only)
    fuzz/<name>/    corpus/, crashes/, fuzzer.log per fuzzer
    coverage/       coverage snapshots and the timeline
    functions/      the function index (llvm-cov export)
    state/          orchestrator-owned records                     (read-only)
    sessions/<id>/  prompt, command, trajectory, tool calls, result; work/ is
                    the session's cwd and scratch space
    logs/

Everything a run produces lives here; the container is disposable.
"""

from __future__ import annotations

import json
import logging
import shutil
import subprocess
import threading
import time
import uuid
from dataclasses import dataclass, field, replace
from pathlib import Path

from fbv3.common.sandbox import docker
from fbv3.common.time_limit import TimeLimitReached, remaining_timeout

logger = logging.getLogger(__name__)

TOOLS_DIR = Path(__file__).resolve().parents[2] / "agent" / "tools" / "container"
CONTAINER_TOOLS = "/opt/fbv3"

# Fuzzing-engine sources OSS-Fuzz builder images carry under /src; not the project.
ENGINE_DIRS = ("aflplusplus", "honggfuzz", "libfuzzer", "fuzztest", "centipede", "llvm-project",
               "LPM", "libprotobuf-mutator")

LAYOUT = ("src", "harness", "builds", "out/address", "out/coverage", "fuzz", "coverage",
          "functions", "state", "sessions", "logs", "crashes")


def container_to_host(root: Path, container_path: str) -> Path:
    """Resolve one of the workspace mounts without escaping it on the host."""
    root = Path(root).resolve()
    value = str(container_path)
    if value == "/ws" or value.startswith("/ws/"):
        base, relative = root, value[3:].lstrip("/")
    elif value == "/src" or value.startswith("/src/"):
        base, relative = root / "src", value[4:].lstrip("/")
    else:
        raise ValueError(f"{container_path!r} is not under /ws or /src")
    resolved_base = base.resolve()
    path = (base / relative).resolve()
    if not resolved_base.is_relative_to(root) or not path.is_relative_to(resolved_base):
        raise ValueError(f"{container_path!r} leaves its workspace mount")
    return path


@dataclass
class Workspace:
    root: Path
    run_id: str = ""
    container: str = ""
    image: str = ""
    extra_mounts: list[tuple[str, str, str]] = field(default_factory=list)  # (host, container, mode)
    deadline: float | None = None
    limits: dict = field(default_factory=dict)  # of the container that was started
    _others: dict[str, "Workspace"] = field(default_factory=dict, repr=False)  # image -> the same files in that image
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def __post_init__(self):
        self.root = Path(self.root).resolve()

    def layout(self) -> "Workspace":
        for name in LAYOUT:
            (self.root / name).mkdir(parents=True, exist_ok=True)
        return self

    def path(self, rel: str) -> Path:
        return self.root / rel

    def to_container(self, host: Path) -> str:
        return "/ws/" + str(Path(host).resolve().relative_to(self.root))

    def to_host(self, container_path: str) -> Path:
        return container_to_host(self.root, container_path)

    # -- inputs -----------------------------------------------------------------------

    def extract_source(self, builder_image: str) -> Path:
        """Copy the builder image's /src (minus fuzzing-engine trees) into src/.

        Line numbers in the binaries' debug info refer to that tree, so agents
        must read it, not some host checkout at another commit.
        """
        dest = self.root / "src"
        if any(dest.iterdir()) if dest.is_dir() else False:
            return dest
        staging = self.root / (".source-image-" + uuid.uuid4().hex)
        staging.mkdir(parents=True)
        try:
            created = docker.run(["docker", "create", *docker.label_args(self.run_id, "source"),
                                  *docker.resource_args(4096, 2.0), builder_image, "true"],
                                 timeout=remaining_timeout(300, self.deadline))
            if created.returncode != 0:
                raise RuntimeError(f"docker create {builder_image}: {created.stderr.decode()[-500:]}")
            cid = created.stdout.decode().strip()
            try:
                cp = docker.run(["docker", "cp", f"{cid}:/src/.", str(staging)], timeout=remaining_timeout(1800, self.deadline))
                if cp.returncode != 0:
                    raise RuntimeError(f"docker cp /src from {builder_image}: {cp.stderr.decode()[-500:]}")
            finally:
                docker.run(["docker", "rm", "-f", "-v", cid], timeout=120)
            for name in ENGINE_DIRS:
                shutil.rmtree(staging / name, ignore_errors=True)
            subprocess.run(["chmod", "-R", "u+rwX", str(staging)], check=False,
                           timeout=remaining_timeout(300, self.deadline))
            from fbv3.common.source import adapt_copied_git_file_modes
            adapted = adapt_copied_git_file_modes(staging, deadline=self.deadline)
            if adapted:
                logger.info("source filesystem cannot retain executable bits; adapted Git metadata for %s", ", ".join(adapted))
            remaining_timeout(1, self.deadline)
            if dest.exists():
                dest.rmdir()
            staging.rename(dest)
            return dest
        finally:
            if staging.exists():
                shutil.rmtree(staging)

    # -- container ---------------------------------------------------------------------

    def start(self, image: str, *, memory_mb: int, cpus: float, pids: int) -> str:
        """Start the container the agents' commands run in. It has no network."""
        self.image, self.limits = image, dict(memory_mb=memory_mb, cpus=cpus, pids=pids)
        name = f"fbv3-ws-{uuid.uuid4().hex[:10]}"
        r = self.root
        argv = [
            "docker", "run", "-d", "--name", name,
            *docker.label_args(self.run_id, "workspace"),
            "--user", docker.uid_gid(), "-e", "HOME=/tmp",
            *docker.resource_args(memory_mb, cpus, pids),
            *docker.build_environment(memory_mb, cpus),
            "--cap-add", "SYS_PTRACE", "--security-opt", "seccomp=unconfined",  # gdb
            "--network", "none",
            *docker.bind_mount(r, "/ws"),
            *docker.bind_mount(r / "src", "/ws/src", "ro"), *docker.bind_mount(r / "src", "/src", "ro"),
            *docker.bind_mount(r / "out", "/ws/out", "ro"),
            *docker.bind_mount(r / "harness", "/ws/harness", "ro"),
            *docker.bind_mount(r / "state", "/ws/state", "ro"),
            *docker.bind_mount(r / "crashes", "/ws/crashes", "ro"),
            *docker.bind_mount(TOOLS_DIR, CONTAINER_TOOLS, "ro"),
        ]
        for host, cpath, mode in self.extra_mounts:
            argv += docker.bind_mount(host, cpath, mode)
        argv += ["-w", "/ws", image, "sleep", "infinity"]
        proc = docker.run(argv, timeout=remaining_timeout(300, self.deadline))
        if proc.returncode != 0:
            if self.deadline is not None and self.deadline - time.monotonic() < 1:
                raise TimeLimitReached("the time ended while the workspace container was starting")
            raise RuntimeError(f"workspace container failed to start: {proc.stderr.decode()[-800:]}")
        self.container = name
        (self.root / "logs" / "container.json").write_text(json.dumps({"name": name, "argv": argv}, indent=2))
        return name

    def in_image(self, image: str) -> "Workspace":
        """The same files in a container of ``image``, started when it is first needed."""
        if not image or image == self.image:
            return self
        with self._lock:
            if image not in self._others:
                other = replace(self, container="", _others={}, _lock=threading.Lock(), extra_mounts=list(self.extra_mounts))
                other.start(image, **self.limits)
                self._others[image] = other
            return self._others[image]

    def exec(self, argv: list[str], *, timeout: int = 600, env: dict | None = None,
             workdir: str = "/ws", stdin: bytes | None = None) -> subprocess.CompletedProcess:
        try:
            timeout = remaining_timeout(timeout, self.deadline)
        except TimeLimitReached:
            return subprocess.CompletedProcess(argv, 124, b"", b"[timeout: no time left]")
        cmd = ["docker", "exec", "-i", "-u", docker.uid_gid(), "-w", workdir]
        for k, v in (env or {}).items():
            cmd += ["-e", f"{k}={v}"]
        cmd += [self.container, "timeout", "--kill-after=2s", f"{max(1, timeout - 3)}s", *argv]
        return docker.run(cmd, timeout=timeout, input=stdin)

    def stop(self) -> None:
        """Remove the container. Keeping its log is best-effort: the workspace
        directory may be gone (moved aside, or on a filesystem that filled up),
        and losing a log must not turn a clean shutdown into a failed run."""
        while self._others:
            self._others.popitem()[1].stop()
        if not self.container:
            return
        try:
            logs = docker.run(["docker", "logs", self.container], timeout=60)
            (self.root / "logs" / "container.log").write_bytes(logs.stdout + logs.stderr)
        except OSError as exc:
            logger.warning("could not keep the container log for %s: %s", self.container, exc)
        docker.run(["docker", "rm", "-f", "-v", self.container], timeout=120)
        self.container = ""


def _in_out(src_out: Path, p: Path) -> Path | None:
    """``p`` as a real file on the host. Build scripts often symlink sidecars to
    an absolute ``/out/...`` path, which only resolves inside the container."""
    if p.is_symlink():
        target = Path(p.readlink())
        if target.is_absolute() and str(target).startswith("/out/"):
            target = src_out / str(target)[len("/out/"):]
        elif not target.is_absolute():
            target = p.parent / target
        return target if target.is_file() else None
    return p if p.is_file() else None


def copy_runtime_bundle(src_out: Path, dst: Path, binary: str) -> Path:
    """Copy one fuzz target and what it needs at run time out of a build's /out.

    OSS-Fuzz targets find shared libs via $ORIGIN (``lib/`` next to the
    binary) and read ``<name>.options`` / ``<name>.dict``. AFL builds need the
    whole /out for the forkserver handshake, so those are copied whole.
    """
    dst.mkdir(parents=True, exist_ok=True)
    source = src_out / binary
    if not source.is_file():
        raise FileNotFoundError(f"fuzz target {source} does not exist")
    if (src_out / "afl-fuzz").is_file():
        shutil.copytree(src_out, dst, dirs_exist_ok=True, symlinks=True)
        from fbv3.harness.build.evidence import copy as copy_build_evidence
        copy_build_evidence(src_out,dst,binary)
        return dst / binary
    shutil.copy2(source, dst / binary)
    # A prebuilt target handed to us (a benchmark case, an archive) can arrive
    # without its exec bit; the fuzzer would then fail to start.
    (dst / binary).chmod((dst / binary).stat().st_mode | 0o111)
    for suffix in (".options", ".dict", "_seed_corpus.zip"):
        side = _in_out(src_out, src_out / f"{binary}{suffix}")
        if side is not None:
            shutil.copy2(side, dst / f"{binary}{suffix}")
    for entry in src_out.iterdir():
        if entry.is_dir() and entry.name in ("lib", "libs", "lib64"):
            shutil.copytree(entry, dst / entry.name, dirs_exist_ok=True, symlinks=True)
        elif entry.is_file() and ".so" in entry.name:
            shutil.copy2(entry, dst / entry.name)
    _copy_declared_runtime_files(src_out, dst, binary)
    from fbv3.harness.build.evidence import copy as copy_build_evidence
    copy_build_evidence(src_out,dst,binary)
    return dst / binary


def declared_runtime_files(src_out: Path, binary: str) -> list[str]:
    """The data files a build lists for its fuzz target, relative to its /out; ValueError says what is wrong with the list."""
    manifest = src_out / f"{binary}.runtime.json"
    if not manifest.exists():
        return []
    root = src_out.resolve()
    if not manifest.is_file() or not manifest.resolve().is_relative_to(root) or manifest.stat().st_size > 1048576:
        raise ValueError(f"invalid runtime manifest: {manifest.name}")
    try:
        data = json.loads(manifest.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"invalid runtime manifest: {manifest.name}") from exc
    paths = data.get("files") if isinstance(data, dict) and data.get("format") == "fbv3-runtime-v1" else None
    if not isinstance(paths, list) or len(paths) > 1024:
        raise ValueError(f"runtime manifest needs format fbv3-runtime-v1 and a files list: {manifest.name}")
    names = [name.removeprefix("/out/") if isinstance(name, str) else name for name in paths]
    for name in names:
        if (not isinstance(name, str) or any(part in ("", ".", "..") for part in name.split("/"))
                or any(ord(char) < 32 or ord(char) == 127 or char in '\\:*?"<>|' for char in name)):
            raise ValueError(f"invalid runtime asset path: {name!r}")
        source = src_out / name
        if not source.resolve().is_relative_to(root) or not source.exists():
            raise ValueError(f"runtime asset leaves the build output or is missing: {name}")
    return names


def _copy_declared_runtime_files(src_out: Path, dst: Path, binary: str) -> None:
    """Retain explicitly declared data assets without copying build scratch."""
    names, root = declared_runtime_files(src_out, binary), src_out.resolve()
    for name in names:
        source, target = src_out / name, dst / name
        if not target.resolve().is_relative_to(dst.resolve()):
            raise ValueError(f"runtime asset leaves the runtime directory: {name}")
        if source.is_dir():
            if source.is_symlink():
                raise ValueError(f"runtime asset directories must not be symbolic links: {name}")
            for entry in source.rglob("*"):
                destination = target / entry.relative_to(source)
                if (not entry.resolve().is_relative_to(root) or not (entry.is_file() or entry.is_dir())
                        or (entry.is_symlink() and entry.is_dir())
                        or not destination.resolve().is_relative_to(dst.resolve())):
                    raise ValueError(f"runtime asset contains an external or unsupported entry: {name}")
            shutil.copytree(source, target, dirs_exist_ok=True, symlinks=False)
        elif source.is_file():
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, target)
        else:
            raise ValueError(f"runtime asset is not a regular file or directory: {name}")
    if names:
        shutil.copy2(src_out / f"{binary}.runtime.json", dst / f"{binary}.runtime.json")
