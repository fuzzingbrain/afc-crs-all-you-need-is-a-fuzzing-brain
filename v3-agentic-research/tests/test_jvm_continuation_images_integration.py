"""Resume an unchanged JVM build whose compiler and target JDK differ."""
import hashlib
import json
import os
from pathlib import Path

import pytest

from fbv3 import cli
from fbv3.bundles import export_bundle, verify_bundle
from fbv3.jvm.evidence import bundle_manifest, save

pytestmark = pytest.mark.docker


def test_real_split_jdk_resume_preserves_runtime_and_portable_evidence(tmp_path):
    location = os.environ.get("FBV3_TEST_SPLIT_JDK_RUN")
    if not location:
        pytest.skip("set a completed real JVM run with different compiler and target images")
    previous = Path(location).resolve()
    environment = json.loads((previous / "results/runtime-environment.json").read_text())
    assert environment["complete"] and environment["toolchain"]["id"] != environment["runner"]["id"]
    runtime = json.loads((previous / "lg/jvm/jvm-runtime.json").read_text())
    assert runtime["image"] == environment["runner"]["id"]
    assert bundle_manifest(previous / "lg/jvm/out/address") == runtime["files"]
    root = tmp_path / "continued"
    assert cli.main(["resume", str(previous), "--mode", "baseline", "--no-triage", "--sessions", "1",
        "--budget", "20", "--duration", "1", "--set", "harness.review=false",
        "--set", "directed.context_guidance=false", "-o", str(root)]) == 0
    current = json.loads((root / "lg/jvm/jvm-runtime.json").read_text())
    result = json.loads((root / "result.json").read_text())
    selected = json.loads((root / "results/runtime-environment.json").read_text())
    assert current == runtime and result["status"] == "completed"
    assert selected["toolchain"]["id"] == environment["toolchain"]["id"]
    assert selected["runner"]["id"] == environment["runner"]["id"]
    archive = export_bundle(root, tmp_path / "continued.tar.gz")
    verified = verify_bundle(archive)
    assert verified["ok"]
    save(tmp_path / "result.json", {"source_run": str(previous), "tool": result["tool"],
        "runtime_sha256": hashlib.sha256(json.dumps(runtime, sort_keys=True).encode()).hexdigest(),
        "compiler_image": selected["toolchain"]["id"], "target_image": selected["runner"]["id"],
        "status": result["status"], "coverage": json.loads((root / "results/jvm.json").read_text())["after"]["counters"],
        "archive_sha256": hashlib.sha256(archive.read_bytes()).hexdigest(), "archive_verification": verified})
