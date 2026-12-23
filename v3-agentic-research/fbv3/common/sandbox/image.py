"""The workspace image: where agents read a project and write code before it is built.

The agent CLIs run on the host with their own login; everything they *run* runs
in a container, which sees only the workspace directory. This image is the same
for every project. From the build on, a project has its own image
(``harness.environment``) with the compiler or JDK, the libraries and the tools
that match it. No credentials and no agent CLI are in either.

gcc and g++ are here so that a writer can check the syntax of its source.
"""

from __future__ import annotations

import hashlib
import os
import subprocess
import threading
import time
from pathlib import Path

from fbv3.common.sandbox.docker import build_resource_args, image_exists
from fbv3.common.time_limit import remaining_timeout

DOCKERFILE = """\
FROM ubuntu:24.04@sha256:fe81560990fae86dc4743202b2cb4d3df98d0bcf949173cecef15ce1127ef852
ENV DEBIAN_FRONTEND=noninteractive LANG=C.UTF-8
RUN apt-get update && apt-get install -y --no-install-recommends \\
      gcc g++ gdb libc6-dbg python3 ripgrep file xxd binutils ca-certificates \\
      less procps coreutils findutils grep sed gawk bsdextrautils zlib1g \\
    && rm -rf /var/lib/apt/lists/*
"""

TAG = "fbv3-ws:" + hashlib.sha256(DOCKERFILE.encode()).hexdigest()[:12]
_LOCK = threading.Lock()


def ensure_image(log_path: Path | None = None, *, timeout_s: int = 3600) -> str:
    deadline = time.monotonic() + timeout_s
    with _LOCK:
        if image_exists(TAG, timeout=remaining_timeout(60, deadline)):
            return TAG
        proc = subprocess.run(["docker", "build", *build_resource_args(), "-t", TAG, "-"], input=DOCKERFILE, capture_output=True,
                              text=True, timeout=remaining_timeout(3600, deadline), check=False,
                              env={**os.environ, "DOCKER_BUILDKIT": "0"})
        if log_path is not None:
            log_path.parent.mkdir(parents=True, exist_ok=True)
            log_path.write_text(DOCKERFILE + "\n" + proc.stdout + proc.stderr)
        if proc.returncode != 0:
            raise RuntimeError(f"workspace image build failed: {(proc.stderr or proc.stdout)[-2000:]}")
        return TAG
