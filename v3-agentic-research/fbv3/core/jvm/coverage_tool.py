"""Retain a checked compiled copy of the ordinary multi-release coverage reporter."""
from __future__ import annotations

import hashlib
import json
import re
import tempfile
import time
import uuid
from pathlib import Path

from fbv3.core.jvm.coverage_report import REPORT_SOURCE, command, needs_runtime_view
from fbv3.core.jvm.evidence import bundle_manifest, save
from fbv3.core.jvm.java_tools import command as analysis_java
from fbv3.common.locks import file_lock

JACOCO = "/opt/jazzer/jacococli.jar"
GUEST = "/coverage-tools"


def ensure(cfg: dict, run, deadline: float) -> tuple[Path | None, dict]:
    image = cfg["image"]
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", image):
        return None, {"status": "unavailable", "reason": "compiled coverage helper requires an immutable runtime image"}
    source_sha = hashlib.sha256(REPORT_SOURCE.encode()).hexdigest()
    identity = hashlib.sha256(json.dumps([1, image, source_sha]).encode()).hexdigest()
    parent = Path(cfg["source"]).parent / "jvm-coverage-tools"
    destination = parent / identity
    expected = {"format": "fbv3-jvm-coverage-tool-v1", "image": image, "source_sha256": source_sha}
    with file_lock(parent / (identity + ".lock"), "compile JVM coverage reporter",
                   wait_s=max(0, min(30, deadline - time.monotonic()))):
        try:
            saved = json.loads((destination / "manifest.json").read_text())
            if (not destination.is_symlink() and all(saved.get(k) == v for k, v in expected.items())
                    and re.fullmatch(r"[0-9a-f]{64}", saved.get("jacoco_sha256", ""))
                    and saved.get("classes")
                    and hashlib.sha256((destination / "Fbv3CoverageReport.java").read_bytes()).hexdigest() == source_sha
                    and bundle_manifest(destination / "classes") == saved["classes"]):
                return destination, saved
        except (OSError, ValueError, TypeError):
            pass
        hashed = run(["sha256sum", JACOCO])
        fields = hashed.stdout.decode(errors="replace").split()
        if hashed.returncode or len(fields) != 2 or fields[1] != JACOCO or not re.fullmatch(r"[0-9a-f]{64}", fields[0]):
            return None, {"status": "unavailable", "reason": "could not identify the runtime JaCoCo tool"}
        with tempfile.TemporaryDirectory(prefix=".compile-", dir=parent) as temporary:
            staging = Path(temporary) / "tool"
            (staging / "classes").mkdir(parents=True)
            (staging / "Fbv3CoverageReport.java").write_text(REPORT_SOURCE, encoding="utf-8")
            compiled = run(analysis_java(["-J-Xmx512m", "--release", "17", "-cp", JACOCO,
                "-d", GUEST + "/classes", GUEST + "/Fbv3CoverageReport.java"], tool="javac"),
                [(staging, GUEST, "rw")])
            (staging / "compile.log").write_bytes(compiled.stdout + compiled.stderr)
            classes = bundle_manifest(staging / "classes")
            if compiled.returncode or "Fbv3CoverageReport.class" not in classes:
                return None, {"status": "unavailable", "reason": "coverage reporter compilation failed",
                    "exit_code": compiled.returncode}
            value = {**expected, "status": "available", "jacoco_sha256": fields[0], "classes": classes}
            save(staging / "manifest.json", value)
            if destination.exists():
                destination.replace(parent / (identity + ".replaced-" + uuid.uuid4().hex))
            staging.replace(destination)
        return destination, value


def execute(cfg: dict, run, build: Path, output: Path, guest_output: str, label: str, deadline: float):
    """Use the same report implementation; only its repeated compilation is cached."""
    recipe = cfg["recipe"]
    if needs_runtime_view([build / name for name in recipe["project_classes"]]):
        tool, manifest = ensure(cfg, run, deadline)
        save(output / (label + "-report-tool.json"), manifest)
        if tool is not None:
            result = run(command(recipe, build, output, guest_output, label, compiled_tools=GUEST),
                         [(tool, GUEST, "ro")])
            return result
    return run(command(recipe, build, output, guest_output, label))
