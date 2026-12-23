import json
import subprocess
import time

from fbv3.core.jvm import coverage_tool
from fbv3.core.jvm.coverage_report import REPORT_SOURCE
from fbv3.core.jvm.evidence import bundle_manifest


def test_compiled_report_cache_rechecks_source_and_class_bytes(tmp_path):
    cfg = {"image": "sha256:" + "a" * 64, "source": str(tmp_path / "source")}
    calls = []
    def run(argv, mounts=()):
        calls.append(argv)
        if argv[0] == "sha256sum":
            return subprocess.CompletedProcess(argv, 0, ("b" * 64 + "  " + coverage_tool.JACOCO + "\n").encode(), b"")
        root = mounts[0][0]
        assert (root / "Fbv3CoverageReport.java").read_text() == REPORT_SOURCE
        (root / "classes/Fbv3CoverageReport.class").write_bytes(b"checked compiler output")
        return subprocess.CompletedProcess(argv, 0, b"compiled", b"")
    first, manifest = coverage_tool.ensure(cfg, run, time.monotonic() + 30)
    assert first and manifest["classes"] == bundle_manifest(first / "classes") and len(calls) == 2
    assert coverage_tool.ensure(cfg, run, time.monotonic() + 30) == (first, manifest)
    assert len(calls) == 2
    (first / "classes/Fbv3CoverageReport.class").write_bytes(b"changed")
    repaired, saved = coverage_tool.ensure(cfg, run, time.monotonic() + 30)
    assert repaired == first and saved == manifest and len(calls) == 4
    assert (first / "classes/Fbv3CoverageReport.class").read_bytes() == b"checked compiler output"
    assert coverage_tool.ensure({**cfg, "image": "mutable:latest"}, run, time.monotonic() + 30)[0] is None
    assert len(calls) == 4


def test_compile_failure_falls_back_to_the_original_source_report(tmp_path, monkeypatch):
    import zipfile
    build, output = tmp_path / "build", tmp_path / "output"
    build.mkdir()
    output.mkdir()
    with zipfile.ZipFile(build / "project.jar", "w") as archive:
        archive.writestr("META-INF/versions/11/p/Api.class", b"versioned")
    monkeypatch.setattr(coverage_tool, "ensure", lambda *args: (None, {"status": "unavailable", "reason": "compiler unavailable"}))
    calls = []
    def run(argv, mounts=()):
        calls.append((argv, mounts))
        return subprocess.CompletedProcess(argv, 0, b"", b"")
    cfg = {"recipe": {"project_classes": ["project.jar"]}}
    coverage_tool.execute(cfg, run, build, output, "/probe", "coverage", time.monotonic() + 30)
    assert len(calls) == 1 and "/probe/Fbv3CoverageReport.java" in calls[0][0] and not calls[0][1]
    assert json.loads((output / "coverage-report-tool.json").read_text())["status"] == "unavailable"
