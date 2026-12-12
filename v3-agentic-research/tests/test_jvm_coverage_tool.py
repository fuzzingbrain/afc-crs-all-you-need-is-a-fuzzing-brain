import hashlib
import json
import os
import shutil
import subprocess
import time
from pathlib import Path

import pytest

from fbv3.jvm import coverage_tool
from fbv3.jvm.coverage_report import REPORT_SOURCE, error, selection
from fbv3.jvm.evidence import bundle_manifest, digest, save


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
    build.mkdir(); output.mkdir()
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


@pytest.mark.docker
def test_real_retained_netty_coverage_uses_checked_compiled_reporter(tmp_path):
    selected = os.environ.get("FBV3_TEST_JVM_COVERAGE_TOOL_RUN")
    if not selected:
        pytest.skip("set a retained real Netty multi-release coverage run")
    from fbv3.sandbox import docker
    original = Path(selected).resolve()
    source = json.loads((original / "results/source.json").read_text())
    assert source["source_commit"] == "6416031822ea659beb0a684b16f15680b9282c78" and not source["source_dirty"]
    runtime = json.loads((original / "builds/1/runtime.json").read_text())
    build = original / "builds/1/out"
    assert bundle_manifest(build) == runtime["files"]
    (tmp_path / "source").symlink_to(original / "source", target_is_directory=True)
    cfg = {**runtime, "source": str(tmp_path / "source")}
    retained = original / "shared/fuzz/jvm/1"
    calls = []
    def run(argv, mounts=()):
        calls.append(argv)
        return docker.run_container(["docker", "run", "--rm", "--network", "none", "--entrypoint", argv[0],
            "--user", docker.uid_gid(), "-e", "HOME=/tmp", *docker.resource_args(1024, 1, 128),
            *docker.bind_mount(build, "/out", "ro"), *docker.bind_mount(tmp_path, "/control"),
            *(arg for host, guest, mode in mounts for arg in docker.bind_mount(host, guest, mode)),
            runtime["image"], *argv[1:]], timeout=90)
    measured = []
    for label in ("first", "cached"):
        shutil.copyfile(retained / "coverage-before.exec", tmp_path / (label + ".exec"))
        started = time.monotonic()
        result = coverage_tool.execute(cfg, run, build, tmp_path, "/control", label, started + 90)
        assert not error(result), error(result)
        assert digest(tmp_path / (label + ".xml")) == digest(retained / "coverage-before.xml")
        assert selection(tmp_path / (label + "-classfiles.tsv")) == selection(retained / "coverage-before-classfiles.tsv")
        measured.append({"label": label, "seconds": round(time.monotonic() - started, 6),
            "xml_sha256": digest(tmp_path / (label + ".xml")), "classfile_selection": selection(tmp_path / (label + "-classfiles.tsv"))})
    assert sum(argv[0] == "sha256sum" for argv in calls) == 1
    assert sum(coverage_tool.GUEST + "/Fbv3CoverageReport.java" in argv for argv in calls) == 1
    manifest = json.loads((tmp_path / "cached-report-tool.json").read_text())
    assert manifest["source_sha256"] == hashlib.sha256(REPORT_SOURCE.encode()).hexdigest()
    assert bundle_manifest(build) == runtime["files"]
    save(tmp_path / "control.json", {"source": source, "original_run": str(original),
        "runtime_unchanged": True, "execution_sha256": digest(retained / "coverage-before.exec"),
        "reporter": manifest, "measurements": measured, "compiler_invocations": 1})
