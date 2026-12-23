"""The builder's pure parts: the marker, log excerpts, target detection."""

from __future__ import annotations

import struct

import pytest

from fbv3.harness.build import builder
from fbv3.common.sandbox import docker


def test_the_marker_keeps_the_agents_line_numbers():
    out = builder.inject_marker("int LLVMFuzzerTestOneInput(void) { return 0; }\n", "FBV3MARK-abc")
    lines = out.splitlines()
    assert "FBV3MARK-abc" in lines[0]
    assert lines[1] == "#line 1"  # a compiler error still names the agent's own line
    assert lines[2].startswith("int LLVMFuzzerTestOneInput")


def test_the_excerpt_keeps_diagnostics_not_flags():
    log = "\n".join([
        "+ clang -Wno-error=deprecated -o /out/fuzz fuzz.c",
        "fuzz.c:12:5: error: use of undeclared identifier 'nope'",
        "  nope(1);",
        "fuzz.c:20:9: warning: unused variable 'x'",
        "/usr/bin/ld: error: undefined reference to `deflate2'",
    ])
    text = builder.excerpt(log)
    assert "error: use of undeclared identifier" in text
    assert "undefined reference" in text
    # The diagnostics section holds only diagnostics; the raw tail follows it.
    diagnostics = text.split("\n...\n")[0]
    assert "-Wno-error=deprecated" not in diagnostics
    assert "unused variable" not in diagnostics


def test_the_excerpt_is_bounded():
    assert len(builder.excerpt("x: error: boom\n" * 10000, budget=800)) <= 1200


def test_infrastructure_failures_are_classified():
    assert builder.classify_infra("Cannot connect to the Docker daemon", 1) == "docker_daemon"
    assert builder.classify_infra("No space left on device", 1) == "disk_full"
    assert builder.classify_infra("Could not resolve host: github.com", 1) == "network"
    assert builder.classify_infra("fuzz.c:1:1: error: boom", 1) == ""
    for log in ("c++: fatal error: Killed signal terminated program cc1plus",
                "clang++: error: unable to execute command: Killed",
                "LLVM ERROR: out of memory", "virtual memory exhausted: Cannot allocate memory",
                "collect2: fatal error: ld terminated with signal 9 [Killed]"):
        assert builder.classify_infra(log, 2) == "oom_killed"
    assert builder.classify_infra("", -9) == "oom_killed"


def elf(tmp_path, name: str, body: bytes, kind: int = 2):
    """A minimal ELF file: e_type 2 is an executable, 1 a relocatable object."""
    path = tmp_path / name
    header = bytearray(b"\x7fELF\x02\x01\x01" + b"\x00" * 9)
    header += struct.pack("<HH", kind, 0x3E)
    path.write_bytes(bytes(header) + body)
    path.chmod(0o755)
    return path


def test_fuzz_targets_finds_executables_with_the_entry_point(tmp_path):
    elf(tmp_path, "fuzz_a", b"....LLVMFuzzerTestOneInput....")
    elf(tmp_path, "fuzz_b", b"....LLVMFuzzerTestOneInput....")
    elf(tmp_path, "helper", b"....main....")
    elf(tmp_path, "obj.o", b"....LLVMFuzzerTestOneInput....", kind=1)
    (tmp_path / "fuzz_a.dict").write_text("\"x\"\n")
    (tmp_path / "script.sh").write_text("#!/bin/sh\nLLVMFuzzerTestOneInput\n")
    assert builder.fuzz_targets(tmp_path) == ["fuzz_a", "fuzz_b"]


def test_a_build_result_reports_its_failure_to_the_agent():
    res = builder.BuildResult(False, "address", "/out", error="compile exited 1",
                              log_excerpt="fuzz.c:3:1: error: boom")
    text = res.feedback()
    assert "compile exited 1" in text and "error: boom" in text
    assert builder.BuildResult(True, "address", "/out", binary="fuzz").feedback() == "build ok (address): fuzz"


def test_the_targets_this_run_will_never_fuzz_are_pruned(tmp_path):
    """ImageMagick's build.sh builds 154 fuzz targets at 110 MB each. A run that
    fuzzes four binaries kept 96 GB; nothing reads the other 150."""
    for name in ("profile_fuzzer", "encoder_aai_fuzzer", "encoder_png_fuzzer"):
        elf(tmp_path, name, b"..LLVMFuzzerTestOneInput.." + b"\x00" * 500)
    (tmp_path / "profile_fuzzer.dict").write_text('"x"\n')
    (tmp_path / "encoder_png_fuzzer_seed_corpus.zip").write_bytes(b"PK\x03\x04")
    elf(tmp_path, "llvm-symbolizer", b"....main....")

    freed = builder.prune_out(tmp_path, "profile_fuzzer")

    assert freed > 500  # the two other targets' bytes
    assert (tmp_path / "profile_fuzzer").is_file()
    assert not (tmp_path / "encoder_aai_fuzzer").exists()
    assert not (tmp_path / "encoder_png_fuzzer").exists()
    # everything that is not a fuzz target weighs 7 MB in total: it stays
    assert (tmp_path / "profile_fuzzer.dict").is_file()
    assert (tmp_path / "encoder_png_fuzzer_seed_corpus.zip").is_file()
    assert (tmp_path / "llvm-symbolizer").is_file()


def test_pruning_what_is_already_gone_is_not_an_error(tmp_path, monkeypatch):
    elf(tmp_path, "keep", b"..LLVMFuzzerTestOneInput..")
    monkeypatch.setattr(builder, "fuzz_targets", lambda out: ["keep", "vanished"])
    assert builder.prune_out(tmp_path, "keep") == 0
    assert (tmp_path / "keep").is_file()


# -- the cgroup caps ---------------------------------------------------------------------------


def test_the_cpu_cap_never_asks_for_more_cores_than_the_machine_has(monkeypatch):
    # docker refuses the container outright -- "Range of CPUs is from 0.01 to
    # 2.00, as there are only 2 CPUs available" -- so a default chosen on a
    # 32-core host would stop every build on a laptop, not slow it down.
    monkeypatch.setattr(docker.os, "cpu_count", lambda: 2)
    assert "--cpus=2" in docker.resource_args(8192, 4.0)
    monkeypatch.setattr(docker.os, "cpu_count", lambda: 32)
    assert "--cpus=4" in docker.resource_args(8192, 4.0)


def test_a_machine_that_reports_no_cores_still_gets_a_container(monkeypatch):
    # An unknown core count is treated as one, not as a reason to fail.
    monkeypatch.setattr(docker.os, "cpu_count", lambda: None)
    assert "--cpus=1" in docker.resource_args(8192, 4.0)


def test_the_environment_override_is_clamped_too(monkeypatch):
    monkeypatch.setattr(docker.os, "cpu_count", lambda: 4)
    monkeypatch.setenv("FBV3_DOCKER_CPUS", "64")
    assert "--cpus=2" in docker.resource_args(8192, 2.0)


def test_environment_limits_never_increase_smaller_jobs(monkeypatch):
    monkeypatch.setenv("FBV3_DOCKER_MEMORY_MB", "4096")
    monkeypatch.setenv("FBV3_DOCKER_CPUS", "2")
    args = docker.resource_args(128, 0.25)
    assert "--memory=128m" in args and "--memory-swap=128m" in args
    assert "--cpus=0.25" in args
    assert "--cpu-quota=25000" in docker.build_resource_args(128, 0.25)


def test_workspace_image_build_keeps_resource_limits_on_modern_docker(monkeypatch):
    import subprocess
    from fbv3.common.sandbox import image
    calls = []
    monkeypatch.setenv("DOCKER_BUILDKIT", "1")
    monkeypatch.setenv("FBV3_DOCKER_MEMORY_MB", "4096")
    monkeypatch.setenv("FBV3_DOCKER_CPUS", "2")
    monkeypatch.setattr(docker.os, "cpu_count", lambda: 4)
    monkeypatch.setattr(image, "image_exists", lambda *a, **k: False)
    monkeypatch.setattr(image.subprocess, "run", lambda args, **kw:
        calls.append((args, kw)) or subprocess.CompletedProcess(args, 0, "", ""))
    assert image.ensure_image() == image.TAG
    args, kw = calls[0]
    assert "--memory=4096m" in args and "--cpu-quota=200000" in args
    assert kw["env"]["DOCKER_BUILDKIT"] == "0"


@pytest.mark.parametrize("name,value", [("FBV3_DOCKER_MEMORY_MB", "0"),
    ("FBV3_DOCKER_MEMORY_MB", "bad"), ("FBV3_DOCKER_CPUS", "nan"), ("FBV3_DOCKER_CPUS", "-1")])
def test_invalid_environment_resource_limits_fail_clearly(monkeypatch, name, value):
    from fbv3.common.config import ConfigError
    monkeypatch.setenv(name, value)
    with pytest.raises(ConfigError, match="Docker|FBV3_DOCKER"):
        docker.resource_args(4096, 2)


def test_explicit_memory_ceiling_is_preserved_without_a_lower_profile_or_environment_cap(monkeypatch):
    monkeypatch.setenv("FBV3_RESOURCE_PROFILE", "standard")
    monkeypatch.delenv("FBV3_DOCKER_MEMORY_MB", raising=False)
    monkeypatch.setattr(docker.os, "cpu_count", lambda: 1)
    args = docker.resource_args(8192, 1.0)
    assert "--memory=8192m" in args and "--memory-swap=8192m" in args
