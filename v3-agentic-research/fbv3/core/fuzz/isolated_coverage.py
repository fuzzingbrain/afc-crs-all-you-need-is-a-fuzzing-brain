"""Bounded exact-input replay outside the busy corpus-analysis container."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from fbv3.common.sandbox import docker


@dataclass(frozen=True)
class IsolatedCoverage:
    root: Path
    image: str
    run_id: str
    memory_mb: int
    cpus: float
    pids: int
    session_id: str = ""
    coverage_lock_name = ".fbv3-seed-export.lock"

    def __post_init__(self):
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", self.image):
            raise ValueError("single-input replay requires the running workspace image identity")
        object.__setattr__(self, "root", Path(self.root).resolve())

    @classmethod
    def from_workspace(cls, workspace, *, memory_mb, cpus, pids):
        result = docker.run(["docker", "inspect", "--format", "{{.Image}}", workspace.container], timeout=15)
        if result.returncode:
            raise RuntimeError("could not identify the coverage workspace image: " +
                               result.stderr.decode(errors="replace")[-500:])
        return cls(workspace.root, result.stdout.decode().strip(), workspace.run_id, memory_mb, cpus, pids)

    def exec(self, argv, *, timeout=30):
        command = ["docker", "run", "--rm", "--pull", "never", "--network", "none",
            "--entrypoint", argv[0], *docker.label_args(self.run_id, "seed-coverage", self.session_id),
            "--user", docker.uid_gid(), "-e", "HOME=/tmp", "-w", "/ws",
            *docker.resource_args(self.memory_mb, self.cpus, self.pids),
            *docker.bind_mount(self.root, "/ws", "ro"),
            *docker.bind_mount(self.root / "src", "/src", "ro"), self.image, *argv[1:]]
        return docker.run_container(command, timeout=timeout)

    @property
    def coverage_runner(self):
        memory_mb, cpus = docker.effective_limits(self.memory_mb, self.cpus)
        return {"image": self.image, "isolation": "container", "memory_mb": memory_mb,
                "cpus": cpus, "pids": self.pids}
