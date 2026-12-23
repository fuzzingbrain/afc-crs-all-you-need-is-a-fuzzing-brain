"""Small executable checks for a newly installed fuzzing toolchain."""

from __future__ import annotations

import tempfile
import uuid
from pathlib import Path

from fbv3.common.config import ConfigError
from fbv3.common.sandbox import docker


def smoke_toolchain(image: str, *, directory: Path | None = None, timeout_s: int = 120) -> str:
    if not docker.image_exists(image):
        raise ConfigError(f"missing image {image}")
    root = (directory or Path.cwd()).resolve()
    run_id = "doctor-" + uuid.uuid4().hex
    with tempfile.TemporaryDirectory(prefix=".fbv3-doctor-", dir=root) as temporary:
        work = Path(temporary)
        source, output = work / "source", work / "output"
        source.mkdir()
        output.mkdir()
        (source / "smoke.cc").write_text(
            '#include <stddef.h>\n#include <stdint.h>\n'
            'extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {\n'
            '  volatile uint8_t value = size ? data[0] : 0; (void)value; return 0;\n}\n', encoding="utf-8")
        command = ["docker", "run", "--rm", "--network", "none", "--entrypoint", "bash",
            *docker.resource_args(1024, 1, 128), *docker.label_args(run_id, "doctor"),
            "--user", docker.uid_gid(), "-e", "HOME=/tmp",
            *docker.bind_mount(source, "/probe-source", "ro"), *docker.bind_mount(output, "/probe-output"),
            image, "-lc", "set -eu; clang++ -O1 -g -fsanitize=fuzzer,address /probe-source/smoke.cc "
            "-o /probe-output/smoke; /probe-output/smoke -runs=1"]
        result = docker.run_container(command, timeout=timeout_s)
        logs = (result.stdout + result.stderr).decode(errors="replace")
        if result.returncode or not (output / "smoke").is_file() or "DONE" not in logs:
            raise ConfigError(f"toolchain smoke test failed (exit {result.returncode}): " + logs[-1200:].strip())
    return "compiled and ran an AddressSanitizer/libFuzzer target inside the selected toolchain"
