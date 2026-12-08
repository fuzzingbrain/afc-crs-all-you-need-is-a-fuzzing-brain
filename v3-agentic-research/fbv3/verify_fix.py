"""Check a proposed source patch against an independently reviewed report."""

from __future__ import annotations

import json
import os
import shutil
import time
import uuid
from pathlib import Path

from fbv3 import replay, triage
from fbv3.budget import remaining_timeout, run_process
from fbv3.config import ConfigError
from fbv3.sandbox import docker


def verify_fix(report_path: Path, patch: Path, *, finding_id: str = "", budget: float = 20,
               timeout_s: int = 600, attempts: int = 3, expected_exit_codes: tuple[int, ...] = (0,),
               output: Path | None = None) -> dict:
    from fbv3.cli import _budget_seconds
    from fbv3.provenance import runtime_info
    from fbv3.source import git_environment, snapshot_source

    deadline = time.monotonic() + _budget_seconds(budget)
    if timeout_s <= 0 or not 1 <= attempts <= 10:
        raise ConfigError("fix verification needs a positive timeout and 1 to 10 attempts")
    if not expected_exit_codes or any(type(code) is not int or not 0 <= code <= 125 for code in expected_exit_codes):
        raise ConfigError("expected exit codes must be between 0 and 125")
    path, patch = report_path.resolve(), patch.absolute()
    if not patch.is_file() or patch.is_symlink():
        raise ConfigError("--patch needs an existing regular patch file")
    root = (output or Path("fix-verifications") / (time.strftime("%Y%m%d-%H%M%S", time.gmtime()) + "-" + uuid.uuid4().hex[:8])).resolve()
    if root.exists() or root.is_symlink():
        raise ConfigError(f"fix verification output already exists: {root}")
    if path.is_dir() and root.is_relative_to(path):
        raise ConfigError("write fix verification outside the saved report directory")
    root.mkdir(parents=True)
    shutil.copyfile(patch, root / "patch.diff")
    run_id = "verify-fix-" + uuid.uuid4().hex
    result = {"finding_id": finding_id, "patch_sha256": triage.sha256(root / "patch.diff"),
              "output": str(root), "candidate_passes": False, "attempts": [],
              "expected_exit_codes": sorted(set(expected_exit_codes)), "fbv3": runtime_info()}
    try:
        # replay_report also checks the input, source archive, runtime image,
        # and reviewed reproducer hashes before executing the original source.
        baseline = replay.replay_report(path, finding_id=finding_id,
            timeout_s=remaining_timeout(timeout_s, deadline), output=root / "baseline", deadline=deadline)
        result.update(finding_id=baseline["finding_id"], baseline=baseline, image=baseline["image"])
        selected = root / "baseline/report" if path.is_file() else path
        finding = replay._select(selected, baseline["finding_id"])
        record = replay._read(finding / "triage.json")
        if not record.get("production_verified") or not triage.production_review_passed(record.get("production_review") or {}):
            raise ConfigError("fix verification requires an independently reviewed production reproducer; retriage this finding first")
        if not baseline["matched"]:
            result["reason"] = "The original source did not reproduce the saved fault."
            return result
        source = snapshot_source(root / "baseline/source/src", root / "patched-source", deadline=deadline)
        command = ["git", "-C", str(source), "-c", "core.hooksPath=" + os.devnull, "-c", "core.fsmonitor=false", "apply"]
        for flags in (["--check"], []):
            applied = run_process([*command, *flags, "--", str(root / "patch.diff")],
                                  timeout=remaining_timeout(60, deadline), text=True, env=git_environment())
            with (root / "patch-apply.log").open("a", encoding="utf-8") as stream:
                stream.write(applied.stdout + applied.stderr)
            if applied.returncode:
                raise ConfigError("the patch does not apply to the saved source: " + applied.stderr.strip()[-600:])
        result["patched_source_sha256"] = triage.bundle_fingerprint(source)
        expected = replay.saved_fault(finding)
        for number in range(1, attempts + 1):
            attempt = triage.run_reproducer(image=baseline["image"]["reference"], source=source,
                artifact=finding / "crash_input.bin", bundle=finding / "reproducer",
                out=root / f"patched-{number}", expected=expected, run_id=run_id,
                timeout_s=remaining_timeout(timeout_s, deadline))
            attempt["clean"] = attempt["exit_code"] in expected_exit_codes and not attempt["crash_class"]
            result["attempts"].append(attempt)
            if not attempt["clean"]:
                break
        result["candidate_passes"] = len(result["attempts"]) == attempts and all(item["clean"] for item in result["attempts"])
        result["reason"] = ("The original fault reproduced; every fresh patched production run completed cleanly."
                            if result["candidate_passes"] else "The proposed patch did not produce clean repeated production runs.")
        return result
    except Exception as exc:
        result["error"] = str(exc)
        raise
    finally:
        docker.kill_run_containers(run_id)
        triage._json(root / "fix-verification.json", result)


def command(args) -> int:
    result = verify_fix(Path(args.report_path), Path(args.patch), finding_id=args.finding or "",
        budget=args.budget, timeout_s=args.timeout, attempts=args.attempts,
        expected_exit_codes=tuple(args.expected_exit_code or [0]),
        output=Path(args.output) if args.output else None)
    print(json.dumps(result, indent=2) if args.json else
          f"{'candidate passed' if result['candidate_passes'] else 'candidate did not pass'}: {result['reason']}\n{result['output']}")
    return 0 if result["candidate_passes"] else 1


def add_command(sub) -> None:
    p = sub.add_parser("verify-fix", help="test a source patch against the saved production reproducer")
    p.add_argument("report_path", help="finding, run, or exported report archive")
    p.add_argument("--finding", help="finding ID when the report has multiple findings")
    p.add_argument("--patch", required=True, help="Git-format source patch")
    p.add_argument("--budget", type=float, default=20, metavar="MINUTES")
    p.add_argument("--timeout", type=int, default=600, metavar="SECONDS", help="maximum time for each fresh build and run")
    p.add_argument("--attempts", type=int, default=3, help="clean patched runs required (default 3)")
    p.add_argument("--expected-exit-code", type=int, action="append", help="documented successful or rejected-input exit code; repeatable (default 0)")
    p.add_argument("-o", "--output", help="new directory for source, patch, builds, and logs")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=command)
