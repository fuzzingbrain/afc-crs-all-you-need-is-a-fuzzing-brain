"""A workspace: one directory per harness target / logic group, and the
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
import tempfile
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from fbv3.sandbox import docker
from fbv3.budget import BudgetExpired, remaining_timeout

logger = logging.getLogger(__name__)

TOOLS_DIR = Path(__file__).resolve().parents[1] / "tools" / "container"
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
            from fbv3.source import adapt_copied_git_file_modes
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

    def extract_llvm_tools(self, builder_image: str) -> Path:
        """llvm-cov / llvm-profdata / llvm-symbolizer from the image that built
        the targets, into out/llvm (they must match its clang)."""
        from fbv3.sandbox.image import LLVM_TOOLS

        dest = self.root / "out" / "llvm"
        dest.mkdir(parents=True, exist_ok=True)
        if all((dest / t).is_file() and (dest / t).stat().st_size for t in LLVM_TOOLS):
            return dest
        created = docker.run(["docker", "create", *docker.label_args(self.run_id, "tools"),
                              *docker.resource_args(4096, 2.0), builder_image, "true"],
                             timeout=remaining_timeout(300, self.deadline))
        if created.returncode != 0:
            raise RuntimeError(f"docker create {builder_image}: {created.stderr.decode()[-500:]}")
        cid = created.stdout.decode().strip()
        try:
            with tempfile.TemporaryDirectory(prefix=".llvm-", dir=dest.parent) as temporary:
                staging = Path(temporary)
                for tool in LLVM_TOOLS:
                    result = docker.run(["docker", "cp", f"{cid}:/usr/local/bin/{tool}", str(staging / tool)],
                                        timeout=remaining_timeout(300, self.deadline))
                    remaining_timeout(1, self.deadline)
                    if result.returncode or not (staging / tool).is_file() or not (staging / tool).stat().st_size:
                        raise RuntimeError(f"cannot extract {tool} from {builder_image}: "
                            f"{result.stderr.decode(errors='replace')[-500:]}. "
                            "Select the image that built the target with --image or --base-image.")
                for tool in LLVM_TOOLS:
                    (staging / tool).replace(dest / tool)
        finally:
            docker.run(["docker", "rm", "-f", "-v", cid], timeout=120)
        return dest

    def copy_source(self, source_dir: Path, project: str) -> Path:
        dest = self.root / "src" / project
        if not dest.exists():
            shutil.copytree(source_dir, dest, symlinks=True, ignore_dangling_symlinks=True)
        return dest

    # -- container ---------------------------------------------------------------------

    def start(self, image: str, *, memory_mb: int, cpus: float, pids: int,
              network: bool = False) -> str:
        """Start the container the agents' commands run in.

        ``network`` exists for one case: when the build is allowed to fetch
        dependencies, the container the agent *explores* in must be able to as
        well, or it tries the build steps offline, concludes they fail, and
        writes a build.sh around a problem that does not exist. Fuzzers and
        crash reproduction never get it.
        """
        self.image = image
        name = f"fbv3-ws-{uuid.uuid4().hex[:10]}"
        r = self.root
        argv = [
            "docker", "run", "-d", "--name", name,
            *docker.label_args(self.run_id, "workspace"),
            "--user", docker.uid_gid(), "-e", "HOME=/tmp",
            *docker.resource_args(memory_mb, cpus, pids),
            *docker.build_environment(memory_mb, cpus),
            "--cap-add", "SYS_PTRACE", "--security-opt", "seccomp=unconfined",  # gdb
            *([] if network else ["--network", "none"]),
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
            raise RuntimeError(f"workspace container failed to start: {proc.stderr.decode()[-800:]}")
        self.container = name
        (self.root / "logs" / "container.json").write_text(json.dumps({"name": name, "argv": argv}, indent=2))
        return name

    def exec(self, argv: list[str], *, timeout: int = 600, env: dict | None = None,
             workdir: str = "/ws", stdin: bytes | None = None) -> subprocess.CompletedProcess:
        try:
            timeout = remaining_timeout(timeout, self.deadline)
        except BudgetExpired:
            return subprocess.CompletedProcess(argv, 124, b"", b"[timeout: workspace budget exhausted]")
        cmd = ["docker", "exec", "-i", "-u", docker.uid_gid(), "-w", workdir]
        for k, v in (env or {}).items():
            cmd += ["-e", f"{k}={v}"]
        cmd += [self.container, "timeout", "--kill-after=2s", f"{max(1, timeout - 3)}s", *argv]
        return docker.run(cmd, timeout=timeout, input=stdin)

    def stop(self) -> None:
        """Remove the container. Keeping its log is best-effort: the workspace
        directory may be gone (moved aside, or on a filesystem that filled up),
        and losing a log must not turn a clean shutdown into a failed run."""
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
        from fbv3.build.evidence import copy as copy_build_evidence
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
    from fbv3.build.evidence import copy as copy_build_evidence
    copy_build_evidence(src_out,dst,binary)
    return dst / binary


def _copy_declared_runtime_files(src_out: Path, dst: Path, binary: str) -> None:
    """Retain explicitly declared data assets without copying build scratch."""
    manifest = src_out / f"{binary}.runtime.json"
    if not manifest.exists():
        return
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
    for name in paths:
        if (not isinstance(name, str) or any(part in ("", ".", "..") for part in name.split("/"))
                or any(ord(char) < 32 or ord(char) == 127 or char in '\\:*?"<>|' for char in name)):
            raise ValueError(f"invalid runtime asset path: {name!r}")
        source, target = src_out / name, dst / name
        if (not source.resolve().is_relative_to(root) or not source.exists()
                or not target.resolve().is_relative_to(dst.resolve())):
            raise ValueError(f"runtime asset leaves the build output or is missing: {name}")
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
    shutil.copy2(manifest, dst / manifest.name)
