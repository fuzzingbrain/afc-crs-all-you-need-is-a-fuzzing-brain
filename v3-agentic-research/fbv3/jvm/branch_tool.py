"""Compile and verify a private per-run cache for precise JVM edge analysis."""
from __future__ import annotations

import hashlib
import json
import re
import tempfile
import time
import uuid
from pathlib import Path

from fbv3.jvm.branch_details import SOURCE, VALIDATED_SOURCES, compile_command
from fbv3.jvm.evidence import bundle_manifest, save
from fbv3.locks import file_lock

# This exact engine was checked against ordinary Java + JaCoCo on real Lucene.
# Custom images built on this runtime retain the same toolchain bytes.
VALIDATED_FILES = {
    "/opt/jazzer/jazzer": "584a6c2f0104166883c60737c89c25372b117ae0680969b5e55f2a11a59f066c",
    "/opt/jazzer/jazzer_standalone.jar": "e1dc3690c951238c7a6391b25d7255598149fba5d8e1a608785c55901705fc59",
    "/opt/jazzer/jacococli.jar": "1f2a806225623fbd9f53d1ee0e42a6975323de0adebe01c12fc464ed147d756a",
}
VALIDATED_ENGINES = (VALIDATED_FILES, {
    **VALIDATED_FILES,
    "/opt/jazzer/jazzer_standalone.jar": "e0105f77815c52535a86329c26d34941f4e95001ddf06ac858269bf52c93fbb1",
}, {
    **VALIDATED_FILES,
    "/opt/jazzer/jazzer_standalone.jar": "401a2af5d6e01a7640e520cdd180cd8ca9b72831efa40017c49a28bb6d50d1d9",
}, {
    **VALIDATED_FILES,
    "/opt/jazzer/jazzer_standalone.jar": "8ceda9ec54140fd4946653ac557510e82dd891b3118abe7e79413141b65305b7",
}, {
    **VALIDATED_FILES,
    "/opt/jazzer/jazzer_standalone.jar": "f916ee379245ca183c4388b4a3fbf3650f5c62a985cc4b7b07454795f0088cda",
}, {
    **VALIDATED_FILES,
    "/opt/jazzer/jazzer_standalone.jar": "cf72596cd0d0ea550097bfe27b42e55aba554b6268166cbc7e489491afa0ee52",
}, {
    **VALIDATED_FILES,
    "/opt/jazzer/jazzer_standalone.jar": "d134cc9bfdbbf92489ab81390ead6d672fc4cb80822c08686b989bbe5d0672d5",
})


def validated_engine(files) -> bool:
    """Each complete byte set has an independent ordinary-JaCoCo control."""
    return isinstance(files, dict) and any(files == expected for expected in VALIDATED_ENGINES)


def ensure(cfg: dict, run, deadline: float) -> tuple[Path | None, dict]:
    image = cfg["image"]
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", image):
        return None, {"status": "unavailable", "reason": "precise branch analysis requires an immutable runtime image"}
    source_sha = hashlib.sha256(SOURCE.encode()).hexdigest()
    if source_sha not in VALIDATED_SOURCES:
        raise ValueError("JVM branch decoder needs an independent execution control before deployment")
    identity = hashlib.sha256(json.dumps([1, image, source_sha]).encode()).hexdigest()
    parent = Path(cfg["source"]).parent / "jvm-analysis-tools"
    destination = parent / identity
    expected = {"format": "fbv3-jvm-branch-tool-v1", "image": image, "source_sha256": source_sha}
    with file_lock(parent / (identity + ".lock"), "compile JVM branch analysis", wait_s=max(0, min(90, deadline - time.monotonic()))):
        try:
            saved = json.loads((destination / "manifest.json").read_text())
            if all(saved.get(k) == v for k, v in expected.items()):
                if saved.get("status") == "unavailable" and not validated_engine(saved.get("engine_files")):
                    return None, saved
                if (not destination.is_symlink() and validated_engine(saved.get("engine_files")) and saved.get("classes")
                        and hashlib.sha256((destination / "Fbv3BranchDetails.java").read_bytes()).hexdigest() == source_sha
                        and bundle_manifest(destination / "classes") == saved["classes"]):
                    return destination, saved
        except (OSError, ValueError):
            pass
        result = run(["sha256sum", *VALIDATED_FILES])
        files = {}
        for line in result.stdout.decode(errors="replace").splitlines():
            fields = line.split(None, 1)
            if len(fields) == 2 and re.fullmatch(r"[0-9a-f]{64}", fields[0]):
                files[fields[1].lstrip("*")] = fields[0]
        with tempfile.TemporaryDirectory(prefix=".compile-", dir=parent) as temporary:
            staging = Path(temporary) / "tool"
            staging.mkdir()
            value = {**expected, "engine_files": files}
            if result.returncode or not validated_engine(files):
                value.update(status="unavailable", reason="runtime coverage engine has no matching independent integrity validation")
            else:
                compiled = run(compile_command(staging, "/branch-tools"), [(staging, "/branch-tools", "rw")])
                (staging / "compile.log").write_bytes(compiled.stdout + compiled.stderr)
                if compiled.returncode:
                    raise RuntimeError("precise JVM branch helper compilation failed: " +
                                       (compiled.stdout + compiled.stderr).decode(errors="replace")[-2000:])
                classes = bundle_manifest(staging / "classes")
                if not classes:
                    raise RuntimeError("precise JVM branch helper produced no classes")
                value.update(status="available", classes=classes)
            save(staging / "manifest.json", value)
            if destination.exists():
                destination.replace(parent / (identity + ".replaced-" + uuid.uuid4().hex))
            staging.replace(destination)
        return (destination if value["status"] == "available" else None), value
