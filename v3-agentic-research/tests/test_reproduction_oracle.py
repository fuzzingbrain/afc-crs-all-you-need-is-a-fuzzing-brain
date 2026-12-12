import hashlib
import os
import subprocess
from pathlib import Path

import pytest

from fbv3 import triage
from fbv3.config import ConfigError
from fbv3.fuzz.signature import compute_signature
from fbv3 import reproduction_oracle as oracle

CONTENT = b"controlled archive entry\n"
TRACE = ("== Java Exception: com.code_intelligence.jazzer.api.FuzzerSecurityIssueCritical: "
         "File path traversal: /tmp/escaped\n"
         "\tat org.example.Archive.unpack(Archive.java:42)\n"
         "\tat fuzz.Target.fuzzerTestOneInput(Target.java:12)\n")


def setup(tmp_path):
    bundle, artifact = tmp_path / "bundle", tmp_path / "input"
    artifact.write_bytes(b"original input")
    triage.write_reproducer_sources(bundle, "exit 0", "exit 0")
    sig = compute_signature(TRACE)
    expected = {"crash_class": sig.crash_class, "top_frames": list(sig.frames), "output_tail": TRACE}
    spec = {"kind": "file_created", "path": "escaped", "allowed_directory": "destination",
            "sha256": hashlib.sha256(CONTENT).hexdigest()}
    return bundle, artifact, expected, spec


def test_oracle_binds_exact_input_and_original_located_detector(tmp_path):
    bundle, artifact, expected, spec = setup(tmp_path)
    data = oracle.configure(bundle, artifact, expected, spec)
    assert oracle.read(bundle, artifact, expected) == data
    for changed in ({**expected, "crash_class": "java.lang.RuntimeException"},
                    {**expected, "top_frames": [["other", "Archive.java", 42]]},
                    {**expected, "output_tail": TRACE.replace("File path traversal", "Command injection")}):
        with pytest.raises(ConfigError):
            oracle.read(bundle, artifact, changed)
    artifact.write_bytes(b"different input")
    with pytest.raises(ConfigError, match="saved input"):
        oracle.read(bundle, artifact, expected)


@pytest.mark.parametrize("change", [
    {"path": "../escape"}, {"path": "/tmp/escape"}, {"path": "destination/inside"},
    {"path": "destination"}, {"allowed_directory": "escaped/child"},
    {"path": ".fbv3-phase"}, {"path": "input.bin"}, {"sha256": "bad"}, {"kind": "stdout"}])
def test_invalid_or_inside_directory_witness_is_rejected(tmp_path, change):
    bundle, artifact, expected, spec = setup(tmp_path)
    with pytest.raises(ConfigError):
        oracle.configure(bundle, artifact, expected, {**spec, **change})


def test_shell_guard_blocks_a_witness_created_during_build(tmp_path):
    bundle, artifact, expected, spec = setup(tmp_path)
    oracle.configure(bundle, artifact, expected, spec)
    (bundle / "build.sh").write_text('printf premature > "$FBV3_OUTPUT/escaped"')
    (bundle / "run.sh").write_text('printf ran > "$FBV3_OUTPUT/ran"')
    triage.prepare_reproducer_bundle(bundle, artifact)
    work = tmp_path / "work"
    work.mkdir()
    env = {**os.environ, "FBV3_SOURCE": str(tmp_path), "FBV3_INPUT": str(artifact),
           "FBV3_BUNDLE": str(bundle), "FBV3_OUTPUT": str(work)}
    result = subprocess.run(["bash", str(bundle / "reproduce.sh")], env=env, capture_output=True)
    assert result.returncode == 125
    assert not (work / "ran").exists() and not (work / oracle.READY).exists()
    assert (work / ".fbv3-phase").read_text().strip() == "build"


def test_file_read_fallback_keeps_windows_link_checks(tmp_path, monkeypatch):
    (tmp_path / "regular").write_bytes(CONTENT)
    (tmp_path / "link").symlink_to(tmp_path / "regular")
    monkeypatch.setattr(oracle.os, "supports_dir_fd", set())
    assert oracle._read_regular(tmp_path, "regular", len(CONTENT)) == CONTENT
    with pytest.raises(ValueError, match="link"):
        oracle._read_regular(tmp_path, "link", len(CONTENT))
    with pytest.raises(ValueError, match="bounded"):
        oracle._read_regular(tmp_path, "regular", 1)


@pytest.mark.parametrize("case,matched", [("success", True), ("missing", False), ("wrong", False),
    ("symlink", False), ("ancestor_symlink", False), ("directory_symlink", False), ("premature", False),
    ("missing_guard", False), ("killed", False), ("build", False)])
def test_observation_requires_fresh_bounded_regular_file_and_completed_run(tmp_path, monkeypatch, case, matched):
    bundle, artifact, expected, spec = setup(tmp_path)
    if case == "ancestor_symlink":
        spec["path"] = "link/escaped"
    data = oracle.configure(bundle, artifact, expected, spec)
    triage.prepare_reproducer_bundle(bundle, artifact)
    out = tmp_path / "attempt"
    work = out / "build"
    if case == "premature":
        work.mkdir(parents=True)
        (work / "escaped").write_bytes(CONTENT)
    def run(argv, **kw):
        (work / "destination").mkdir()
        if case != "missing_guard":
            (work / oracle.READY).write_text(oracle.token(data) + "\n")
        (work / ".fbv3-phase").write_text("build" if case == "build" else "run")
        if case == "ancestor_symlink":
            outside = tmp_path / "outside"
            outside.mkdir()
            (outside / "escaped").write_bytes(CONTENT)
            (work / "link").symlink_to(outside, target_is_directory=True)
        elif case == "symlink":
            other = tmp_path / "other"
            other.write_bytes(CONTENT)
            (work / "escaped").symlink_to(other)
        elif case != "missing":
            (work / "escaped").write_bytes(b"wrong" if case == "wrong" else CONTENT)
        if case == "directory_symlink":
            (work / "destination").rmdir()
            (work / "destination").symlink_to(tmp_path, target_is_directory=True)
        return subprocess.CompletedProcess(argv, 137 if case == "killed" else 0, b"", b"")
    monkeypatch.setattr(triage.docker, "run_container", run)
    if case == "premature":
        with pytest.raises(ConfigError, match="fresh"):
            triage.run_reproducer(image="jdk", source=tmp_path, artifact=artifact, bundle=bundle,
                                  out=out, expected=expected)
        return
    result = triage.run_reproducer(image="jdk", source=tmp_path, artifact=artifact, bundle=bundle,
                                  out=out, expected=expected)
    assert result["matched"] is matched
    assert result["production_oracle"]["matched"] is matched
    assert result["production_oracle"]["requires_source_review"]
    assert result["production_oracle"]["fault_signature"] == compute_signature(TRACE).key
