"""Preserve and independently check a smaller input for a saved crash."""

from __future__ import annotations

import json
import shutil
import time
import uuid
from pathlib import Path

from fbv3 import replay, triage
from fbv3.budget import remaining_timeout
from fbv3.bundles import verify_bundle
from fbv3.config import ConfigError
from fbv3.fuzz.fuzzer import ASAN_OPTIONS, UBSAN_OPTIONS, is_afl_target, reproduce
from fbv3.fuzz.signature import compute_signature, replay_identity
from fbv3.provenance import runtime_info
from fbv3.sandbox import docker


def minimize_report(report_path: Path, *, finding_id: str = "", timeout_s: int = 120,
                    output: Path | None = None, budget: float = 20) -> dict:
    from fbv3.cli import _budget_seconds
    deadline = time.monotonic() + _budget_seconds(budget)
    if timeout_s <= 0:
        raise ConfigError("--timeout must be positive")
    path = report_path.resolve()
    if not path.exists():
        raise ConfigError(f"report does not exist: {path}")
    root = (output or Path("minimizations") / (time.strftime("%Y%m%d-%H%M%S", time.gmtime()) + "-" + uuid.uuid4().hex[:8])).resolve()
    if root.exists():
        raise ConfigError(f"minimization output already exists: {root}")
    if path.is_dir() and root.is_relative_to(path):
        raise ConfigError("write minimization output outside the original report directory")
    if path.is_file():
        verify_bundle(path, deadline=deadline)
        root.mkdir(parents=True)
        selected = root / "report"
        replay._extract(path, selected, deadline=deadline)
    else:
        selected = path
    finding = replay._select(selected, finding_id)
    record = replay._read(finding / "triage.json")
    recipe = replay._read(finding / "build_recipe.json")
    environment = record.get("verification_environment") or replay._read(finding.parent.parent / "environment/manifest.json")
    artifact, runtime = finding / "crash_input.bin", finding / "runtime"
    if not artifact.is_file() or not record.get("input_sha256") or triage.sha256(artifact, deadline=deadline) != record["input_sha256"]:
        raise ConfigError("the saved crash input is missing or its SHA-256 does not match")
    binary = recipe.get("binary", "")
    if not binary or Path(binary).name != binary or not (runtime / binary).is_file():
        raise ConfigError("the saved fuzzer binary is missing or invalid")
    if recipe.get("runtime_sha256") and triage.bundle_fingerprint(runtime, deadline=deadline) != recipe["runtime_sha256"]:
        raise ConfigError("the saved fuzzer runtime changed after triage")
    if is_afl_target(runtime, binary):
        raise ConfigError("minimize currently requires a libFuzzer target")
    expected = replay.saved_fault(finding)
    saved = environment["runner"]
    image = triage.resolve_image(saved, saved.get("requested", ""), deadline=deadline)
    root.mkdir(parents=True, exist_ok=True)
    work = root / "work"
    work.mkdir()
    shutil.copy2(artifact, root / "original.bin")
    run_id = "minimize-" + uuid.uuid4().hex
    result = {"finding_id": record.get("id", finding.name), "image": image, "fbv3": runtime_info(),
              "original_sha256": triage.sha256(artifact), "original_size": artifact.stat().st_size,
              "matched": False, "reduced": False, "production_verified": False, "output": str(root)}
    try:
        text, code = reproduce(image=image["reference"], build_out=runtime, binary=binary,
                               artifact=artifact, run_id=run_id, timeout_s=remaining_timeout(min(120, timeout_s), deadline))
        (root / "original-replay.log").write_text(text)
        if not triage.same_fault(expected, text, code):
            result["incomplete_reason"] = triage.failure_reason(text, code)
            result["reason"] = ("The original replay did not complete: " + result["incomplete_reason"] + "."
                                if result["incomplete_reason"] else "The original input no longer reproduces the saved fault.")
            return result
        minimizer_seconds = remaining_timeout(timeout_s, deadline)
        argv = ["docker", "run", "--rm", "--entrypoint", "", *docker.label_args(run_id, "minimize"),
                "--user", docker.uid_gid(), "-e", "HOME=/tmp", "--network", "none", *docker.resource_args(4096, 1.0),
                *docker.sanitizer_args(),
                "-e", f"ASAN_OPTIONS={ASAN_OPTIONS}", "-e", f"UBSAN_OPTIONS={UBSAN_OPTIONS}",
                *docker.bind_mount(runtime, "/out", "ro"), *docker.bind_mount(artifact, "/input", "ro"),
                *docker.bind_mount(work, "/minimized"), "-w", "/minimized", image["reference"], f"/out/{binary}",
                "-minimize_crash=1", f"-max_total_time={minimizer_seconds}", "-timeout=10", f"-rss_limit_mb={docker.rss_limit(4096, 2048)}",
                "-exact_artifact_path=/minimized/candidate.bin", "/input"]
        process_timeout = remaining_timeout(minimizer_seconds + 15, deadline)
        triage._json(root / "command.json", {"argv": argv, "timeout_s": process_timeout})
        proc = docker.run_container(argv, timeout=process_timeout)
        (root / "minimizer.log").write_bytes(proc.stderr + proc.stdout)
        result["minimizer_exit_code"] = proc.returncode
        candidate = work / "candidate.bin"
        if candidate.is_symlink():
            raise ConfigError("the minimizer produced a symbolic link instead of an input")
        if not candidate.is_file() or candidate.stat().st_size >= result["original_size"]:
            result["reason"] = "No smaller candidate was produced within the minimization budget."
            return result
        shutil.copy2(candidate, root / "candidate.bin")
        candidate = root / "candidate.bin"
        result.update(candidate_sha256=triage.sha256(candidate), candidate_size=candidate.stat().st_size)
        attempts, baseline = [], None
        result["attempts"] = attempts
        for number in range(1, 4):
            text, code = reproduce(image=image["reference"], build_out=runtime, binary=binary,
                                   artifact=candidate, run_id=run_id, timeout_s=remaining_timeout(min(120, timeout_s), deadline))
            (root / f"candidate-replay-{number}.log").write_text(text)
            signature = compute_signature(text, exit_code=code,
                jvm_fault_format=expected.get("jvm_fault_format", "fbv3-jvm-fault-v1"))
            identity = replay_identity(text, exit_code=code,
                jvm_fault_format=expected.get("jvm_fault_format", "fbv3-jvm-fault-v1"))
            if baseline is None:
                baseline = identity
            attempts.append({"exit_code": code, "matched": triage.same_fault(expected, text, code) and identity == baseline,
                             "signature": signature.key, "top_frames": list(signature.frames)})
            if not attempts[-1]["matched"]:
                attempts[-1]["incomplete_reason"] = triage.failure_reason(text, code)
                break
        result["attempts"] = attempts
        result["matched"] = len(attempts) == 3 and all(item["matched"] for item in attempts)
        if result["matched"]:
            shutil.copy2(candidate, root / "minimized.bin")
            result.update(reduced=True, reason="Three independent harness replays matched the saved fault. Production verification remains specific to the original input.")
        else:
            result["incomplete_reason"] = attempts[-1].get("incomplete_reason", "")
            result["reason"] = ("The candidate replay did not complete: " + result["incomplete_reason"] + "."
                                if result["incomplete_reason"] else "The smaller candidate did not stably reproduce the same located fault.")
    except Exception as exc:
        result["error"] = str(exc)
        raise
    finally:
        docker.kill_run_containers(run_id)
        triage._json(root / "minimization.json", result)
    return result


def command(args) -> int:
    from fbv3.display import absolute_path
    result = minimize_report(Path(args.report_path), finding_id=args.finding or "", timeout_s=args.timeout,
                             output=Path(args.output) if args.output else None, budget=args.budget)
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        print(f"{'minimized' if result['reduced'] else 'not reduced'} {result['finding_id']}: {result['reason']}\n{absolute_path(result['output'])}")
    return 0 if result["reduced"] else 1
