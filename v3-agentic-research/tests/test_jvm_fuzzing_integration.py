"""Real Jazzer input-limit growth on unchanged JsonSanitizer bytecode."""
import json
import os
import re
import threading
from pathlib import Path

import pytest

from fbv3.jvm.evidence import bundle_manifest, digest, save
from fbv3.jvm.fuzzing import run
from fbv3.sandbox import docker

pytestmark = pytest.mark.docker


def test_real_later_large_seed_restarts_jazzer_without_truncating_it(tmp_path):
    selected = os.environ.get("FBV3_TEST_JVM_INPUT_LIMIT_RUN")
    if not selected:
        pytest.skip("set the retained JsonSanitizer Java 21 control")
    root = Path(selected).resolve()
    source = json.loads((root / "results/source.json").read_text())
    assert source["source_commit"] == "3c41873bb623d04f103c4c689c4efd44fa1eb03f" and not source["source_dirty"]
    runtime = json.loads((root / "lg/jvm/jvm-runtime.json").read_text())
    build = root / "lg/jvm/out/address"
    assert bundle_manifest(build) == runtime["files"]
    for name in ("corpus", "crashes", "reproducers"):
        (tmp_path / name).mkdir()
    (tmp_path / "corpus/ordinary").write_bytes(b"{}")
    late = b" " * 6000 + b"[0]"
    inserted = threading.Timer(2, lambda: (tmp_path / "corpus/late").write_bytes(late))
    def execute(args, name, timeout, stopped):
        result = docker.run_container(["docker", "run", "--rm", "--network", "none",
            *docker.resource_args(1024, 1, 128), "--user", docker.uid_gid(), "-w", "/campaign",
            *docker.bind_mount(build, "/out", "ro"), *docker.bind_mount(tmp_path, "/campaign"),
            "--entrypoint", "/out/fbv3-jvm", runtime["image"], *args], timeout=timeout, stopped=stopped)
        (tmp_path / name).write_bytes(result.stdout + result.stderr)
        return result
    inserted.start()
    try:
        result = run(tmp_path, execute, ["--keep_going=20", "--reproducer_path=/campaign/reproducers",
            "-reload=1", "-timeout=3", "-rss_limit_mb=512", "-artifact_prefix=/campaign/crashes/", "/campaign/corpus"],
            duration=30, configured_max_len=0, max_crashes=20)
    finally:
        inserted.cancel()
        inserted.join()
    receipt = json.loads((tmp_path / "fuzzer-segments.json").read_text())
    assert len(receipt["segments"]) >= 2 and receipt["segments"][0]["exit_code"] == 124
    assert receipt["segments"][0]["restart_reason"] == "larger corpus input"
    final = receipt["segments"][-1]
    assert final["input_limit"] >= len(late) and result.returncode in (0, 77)
    output = (tmp_path / final["log"]).read_text(errors="replace")
    assert any(int(size) >= len(late) for size in re.findall(r"seed corpus:.*?max: (\d+)b", output)), output[-3000:]
    assert (tmp_path / "corpus/late").read_bytes() == late and bundle_manifest(build) == runtime["files"]
    save(tmp_path / "control.json", {"source": source, "image": runtime["image"],
        "late_input_sha256": digest(tmp_path / "corpus/late"), "late_input_bytes": len(late),
        "engine_exit_code": result.returncode, "receipt": receipt})
