"""Independent crash triage and durable, relocatable reproduction packages."""

from __future__ import annotations

import hashlib
import json
import logging
import posixpath
import re
import shlex
import shutil
import tarfile
import time
import uuid
from pathlib import Path, PurePosixPath

from fbv3 import prompts
from fbv3.security_impact import bound_to as security_impact_bound, record_narrative as security_impact_narrative, passed as security_impact_passed
from fbv3 import policy as upstream
from fbv3.budget import BudgetExpired, ProviderRefusal, remaining_timeout
from fbv3.config import ConfigError
from fbv3.files import atomic_text
from fbv3.fuzz.fuzzer import ASAN_OPTIONS, UBSAN_OPTIONS, is_afl_target, reproduce
from fbv3.fuzz.signature import compute_signature, cycles_overlap, recursion_cycle, recursion_locations, replay_identity, source_frames
from fbv3.fuzz.replay_status import failure_reason
from fbv3.sandbox import docker
from fbv3.sandbox.workspace import Workspace, copy_runtime_bundle

logger = logging.getLogger(__name__)


class _BudgetExpired(Exception):
    pass


def _json(path: Path, value) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_text(path, json.dumps(value, indent=2, ensure_ascii=False) + "\n")


def _model_evidence(ws, finding: str, phase: str, value: dict, *, compact_fields=False) -> dict:
    """Keep the complete evidence readable without repeating long crash logs."""
    if compact_fields:
        from fbv3.triage_context import publish
        return publish(ws, value)
    saved = ws.path("state") / f"{finding}-{phase}-evidence-{uuid.uuid4().hex[:8]}.json"
    _json(saved, value)
    def shorten(item, key=""):
        if isinstance(item, dict):
            return {k: shorten(v, k) for k, v in item.items()}
        if isinstance(item, list):
            return [shorten(v) for v in item]
        if key in ("output_tail", "replay_output") and isinstance(item, str) and len(item) > 4000:
            return item[:3000] + "\n[Middle omitted; read complete_evidence_path for the full log.]\n" + item[-1000:]
        return item
    return {**shorten(value), "complete_evidence_path": ws.to_container(saved),
            "complete_evidence_sha256": hashlib.sha256(saved.read_bytes()).hexdigest()}


def _review_model_evidence(ws, finding: str, phase: str, value: dict, destination: Path) -> tuple[dict, dict]:
    """Keep the exact review input available for checked citations and export."""
    from fbv3.files import atomic_bytes
    evidence = _model_evidence(ws, finding, phase, value)
    raw = ws.to_host(evidence["complete_evidence_path"]).read_bytes()
    identity = hashlib.sha256(raw).hexdigest()
    if identity != evidence["complete_evidence_sha256"]:
        raise ValueError("review evidence changed before publication")
    relative = "review-evidence/" + phase + "-" + identity + ".json"
    atomic_bytes(destination / relative, raw)
    return evidence, {"path": relative, "sha256": identity, "workspace_path": evidence["complete_evidence_path"]}


def _review_evidence_unchanged(ws, receipt: dict) -> bool:
    try:
        path = ws.to_host(receipt["workspace_path"])
        return (not path.is_symlink() and path.resolve().is_relative_to(ws.path("state").resolve())
                and hashlib.sha256(path.read_bytes()).hexdigest() == receipt["sha256"])
    except (OSError, ValueError, KeyError):
        return False


def _read(path: Path) -> dict:
    try:
        value = json.loads(path.read_text())
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError):
        return {}


def _slug(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", value).strip("._")[:100] or "finding"


def sha256(path: Path, *, deadline: float | None = None) -> str:
    remaining_timeout(1, deadline)
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            remaining_timeout(1, deadline)
            h.update(block)
    return h.hexdigest()


_STACK_BOUNDS_CLASSES = {"stack-buffer-overflow", "stack-buffer-underflow"}
_MEMORY_ACCESS = re.compile(r"^(READ|WRITE) of size ([1-9][0-9]*) at ", re.MULTILINE)
_STACK_OBJECT = re.compile(
    r"^\s*\[([0-9]+),\s*([0-9]+)\) '([^'\n]+)' \(line ([1-9][0-9]*)\)"
    r" <== Memory access at offset (-?[0-9]+) (underflows|overflows) this variable\b", re.MULTILINE)


def _stack_bounds_identity(output: str) -> tuple | None:
    """ASan's left/mid redzone label can change with the stack layout."""
    access, objects = _MEMORY_ACCESS.search(output), list(_STACK_OBJECT.finditer(output))
    if access is None or len(objects) != 1:
        return None
    item = objects[0]
    start, end, offset = int(item[1]), int(item[2]), int(item[5])
    if end <= start or (item[6] == "underflows" and offset >= start) or (item[6] == "overflows" and offset < end):
        return None
    return access[1], int(access[2]), item[3], int(item[4]), end - start, offset - start, item[6]


def _exact_source_location(frame) -> tuple | None:
    if (not isinstance(frame, (list, tuple)) or len(frame) < 3
            or not isinstance(frame[0], str) or not isinstance(frame[1], str)
            or type(frame[2]) is not int):
        return None
    path = posixpath.normpath(str(frame[1]).replace("\\", "/"))
    for prefix in ("/src/", "/source/"):
        if path.startswith(prefix):
            path = path[len(prefix):]
            break
    return frame[0], path, int(frame[2])


def same_fault(expected: dict, output: str, exit_code: int, harness_names=(), *, allow_unlocated=False) -> bool:
    """A different crash in the reproducer does not verify the submitted defect."""
    actual = compute_signature(output, harness_names=harness_names, exit_code=exit_code,
                               jvm_fault_format=expected.get("jvm_fault_format", "fbv3-jvm-fault-v1"))
    if not actual.crash_class:
        return False
    frames = expected.get("top_frames") or []
    if actual.crash_class != expected.get("crash_class"):
        wanted_class = expected.get("crash_class")
        if (not isinstance(wanted_class, str) or {actual.crash_class, wanted_class} != _STACK_BOUNDS_CLASSES
                or not isinstance(frames, (list, tuple)) or not frames or not actual.frames):
            return False
        original = expected.get("output_tail") or ""
        if not isinstance(original, str):
            return False
        original_sig = compute_signature(original, harness_names=harness_names)
        original_locations = source_frames(original, harness_names)
        actual_locations = source_frames(output, harness_names)
        identity = _stack_bounds_identity(original)
        want = _exact_source_location(frames[0])
        return bool(want is not None and identity is not None and identity == _stack_bounds_identity(output)
                    and want[1] and want[2] > 0 and original_sig.crash_class == expected["crash_class"]
                    and original_sig.frames and _exact_source_location(original_sig.frames[0]) == want
                    and _exact_source_location(actual.frames[0]) == want
                    and original_locations and actual_locations
                    and _exact_source_location(original_locations[0]) == _exact_source_location(actual_locations[0]))
    if not frames:
        return allow_unlocated
    if not actual.frames:
        return False
    if actual.crash_class == "java.lang.StackOverflowError" and (actual.exact_locations or expected.get("jvm_recursion_cycle")):
        # A rotated exhaustion point is equivalent only when the full measured
        # recursive call cycle, including every source callsite, is identical.
        return actual.exact_locations and actual.frames == tuple(tuple(frame) for frame in
            (expected.get("jvm_recursion_cycle") or frames))
    if actual.crash_class == "stack-overflow":
        cycle = set(expected.get("cycle") or expected.get("recursion_cycle") or [])
        if not cycle:
            cycle = {f[0] for f in frames if sum(other[0] == f[0] for other in frames) > 1}
        # Stack exhaustion can occur in an allocator or token helper before
        # the recursive frames appear in the short fault signature. Use the
        # saved, source-located cycle from the full diagnostic when present.
        original = {**expected, "cycle": sorted(cycle)}
        located = recursion_locations(original)
        if located:
            replay = {"crash_class": actual.crash_class,
                      "cycle": recursion_cycle(output, harness_names), "output_tail": output}
            replay_locations = recursion_locations(replay)
            return bool(replay_locations and cycles_overlap(
                {**original, "recursion_locations": sorted(located)},
                {**replay, "recursion_locations": sorted(replay_locations)}))
    got, want = actual.frames[0], frames[0]
    if got[0] != want[0] or Path(got[1]).name != Path(want[1]).name:
        return False
    return not (int(got[2]) > 0 and int(want[2]) > 0 and int(got[2]) != int(want[2]))


def fault_locations(signatures) -> set[str]:
    """The same faulting instruction reached through another caller is one defect."""
    locations = set()
    for signature in signatures:
        parts = signature.split("|")
        if len(parts) > 1 and re.search(r":[1-9][0-9]*$", parts[1]):
            locations.add("|".join(parts[:2]))
    return locations


def _review_item_passed(item) -> bool:
    if not isinstance(item, dict) or item.get("verdict") != "pass":
        return False
    evidence, citations = item.get("evidence"), item.get("citations")
    return (isinstance(evidence, str) and bool(evidence.strip())
            and isinstance(citations, list) and bool(citations)
            and all(isinstance(value, str) and bool(value.strip()) for value in citations))


def audit_passed(audit: dict) -> bool:
    principles = audit.get("principles") if isinstance(audit, dict) else None
    return (isinstance(principles, dict) and set(principles) == {"P1", "P2", "P3", "P4"}
            and all(_review_item_passed(item) for item in principles.values()))


def current_verification(record: dict) -> bool:
    """Whether a finding carries all evidence required by today's policy."""
    return all(verification_checks(record).values())


def evidence_packaged(record: dict) -> bool:
    value = record.get("evidence_packaging")
    return "evidence_packaging" not in record or isinstance(value, dict) and value.get("complete") is True


def verification_checks(record: dict) -> dict[str, bool]:
    """Named gates shared by reportability and the finding inspector."""
    def object_field(key):
        value = record.get(key)
        return value if isinstance(value, dict) else {}

    analysis = object_field("analysis")
    lookup = object_field("upstream_lookup")
    feedback_ok = not bool(record.get("feedback_pending"))
    statements = record.get("upstream_feedback") or []
    responses = analysis.get("feedback_responses") or []
    if statements or responses or record.get("feedback_resolution") is not None:
        resolution = upstream.evaluate_feedback(statements, responses)
        feedback_ok = (feedback_ok and resolution == record.get("feedback_resolution")
                       and not (resolution["unanswered"] or resolution["errors"]))
    return {"current_policy": record.get("verification_version") == upstream.VERIFICATION_VERSION,
            "evidence_packaging": evidence_packaged(record),
            "harness_replay": record.get("basic_verified") is True,
            "production_reproduction": record.get("production_verified") is True,
            "crash_path_audit": audit_passed(record.get("path_audit") or {}),
            "stable_replay": object_field("stable_replay").get("passed") is True,
            "production_review": production_review_passed(record.get("production_review") or {}),
            "security_impact": security_impact_passed(record.get("security_impact") or {}) and
                security_impact_bound(record.get("security_impact"), input_sha256=record.get("input_sha256"),
                                      bundle_sha256=object_field("production_review").get("bundle_sha256")),
            "security_scope": object_field("security_gate").get("decision") == "in_scope",
            "upstream_lookup": upstream.existing_issue_lookup_completed(lookup),
            "upstream_comparisons": not bool(upstream.evaluate_existing_issues(lookup,
                analysis.get("existing_issues") or [])["unresolved"]),
            "maintainer_feedback": feedback_ok}


def production_review_passed(review: dict) -> bool:
    checks = review.get("checks") if isinstance(review, dict) else None
    return (isinstance(checks, dict) and set(checks) == upstream.PRODUCTION_CHECKS
            and all(_review_item_passed(item) for item in checks.values()))


def bundle_fingerprint(directory: Path, *, deadline: float | None = None,
                       file_digests: dict[str, str] | None = None) -> str:
    """Hash the complete tree, optionally retaining regular-file hashes from this pass."""
    manifest = []
    for p in sorted(directory.rglob("*")):
        remaining_timeout(1, deadline)
        name = p.relative_to(directory).as_posix()
        if p.is_symlink():
            manifest.append((name, "symlink", str(p.readlink())))
        elif p.is_file():
            value = sha256(p, deadline=deadline)
            manifest.append((name, "file", value))
            if file_digests is not None:
                file_digests[name] = value
        elif p.is_dir():
            manifest.append((name, "directory"))
        else:
            manifest.append((name, "unsupported"))
    return hashlib.sha256(json.dumps(manifest, separators=(",", ":")).encode()).hexdigest()


def same_defect(left: dict, right: dict) -> bool:
    if left.get("jvm_recursion_cycle") or right.get("jvm_recursion_cycle"):
        return bool(left.get("jvm_recursion_cycle") == right.get("jvm_recursion_cycle")
                    and left.get("crash_class") == right.get("crash_class") == "java.lang.StackOverflowError")
    if left.get("recursion_cycle") and right.get("recursion_cycle"):
        return cycles_overlap(left, right)
    shared = set(left.get("signatures", [])) & set(right.get("signatures", []))
    return bool(fault_locations(shared) or
                fault_locations(left.get("signatures", [])) & fault_locations(right.get("signatures", [])))


def record_drop(run_dir: Path, record: dict, crash: dict) -> None:
    if record.get("status") not in ("harness_issue", "unstable", "harness_only", "out_of_scope", "not_reproduced"):
        return
    gate = record.get("security_gate") or {}
    rules = gate.get("rules") or []
    data = {"finding_id": record["id"], "status": record["status"], "reason": record.get("reason", ""),
            "trust_boundary_id": [r["id"] for r in rules],
            "source_doc_line": [r["source"] for r in rules],
            "sanitizer_top_frames": crash.get("top_frames", []),
            "path_audit": record.get("path_audit", {}), "stable_replay": record.get("stable_replay", {}),
            "report": record["report"]}
    path = run_dir / "results/dropped_crashes" / (record["id"] + ".yaml")
    path.parent.mkdir(parents=True, exist_ok=True)
    # JSON is a YAML subset and also easy for downstream automation to consume.
    _json(path, data)


def reconcile_duplicates(store, run_dir: Path) -> None:
    """Reconcile previously confirmed reports after additional evidence arrives."""
    canonical = []
    crashes = {c["id"]: c for c in store.crashes()}
    environment = _read(Path(run_dir) / "results/environment/manifest.json")
    candidates = [r for r in store.triages() if r.get("status") == "confirmed" or
                  (r.get("status") == "duplicate" and r.get("basic_verified") and r.get("production_verified"))]
    candidates.sort(key=lambda r: (not current_verification(r), r.get("status") != "confirmed"))
    for rec in candidates:
        for prior in canonical:
            if same_defect(rec, prior):
                crash = crashes.get((rec.get("crash_ids") or [None])[0])
                if crash is None:
                    break
                rec["status"], rec["duplicate_of"] = "duplicate", prior["id"]
                rec["reason"] = f"Independently reproduced; the same fault is recorded as {prior['id']}."
                write_finding(Path(run_dir) / "results/findings" / rec["id"], rec, crash, environment)
                store.set_triage(rec["id"], rec["lg"], rec["status"], rec)
                break
        else:
            if rec["status"] == "duplicate":
                crash = crashes.get((rec.get("crash_ids") or [None])[0])
                if crash is not None:
                    rec["status"] = "confirmed"
                    rec.pop("duplicate_of", None)
                    rec["reason"] = "Independently reproduced; no confirmed canonical report remains."
                    write_finding(Path(run_dir) / "results/findings" / rec["id"], rec, crash, environment)
                    store.set_triage(rec["id"], rec["lg"], rec["status"], rec)
            canonical.append(rec)


def snapshot_bundle(source: Path, destination: Path) -> None:
    """Preserve submitted source files without importing files outside the bundle."""
    source = source.resolve(strict=True)
    script = source / "reproduce.sh"
    if not script.is_file() and not all((source / name).is_file() for name in ("build.sh", "run.sh")):
        raise ValueError("bundle_dir must contain build.sh and run.sh, or a legacy reproduce.sh")
    for path in source.rglob("*"):
        if path.is_symlink() and not path.resolve().is_relative_to(source):
            raise ValueError(f"reproducer symlink leaves bundle: {path.name}")
    shutil.copytree(source, destination, symlinks=False)


def write_reproducer_sources(destination: Path, build_sh: str, run_sh: str,
                             files: dict[str, str] | None = None) -> None:
    """Create a fresh reproduction package from explicitly submitted source text."""
    if not build_sh.strip() or not run_sh.strip():
        raise ValueError("provide both build_sh and run_sh")
    reserved = {"build.sh", "run.sh", "reproduce.sh", "poc.bin", "generate_poc.py",
                ".fbv3-default-generator.py", ".fbv3-reproducer.json", ".fbv3-runtime-dependencies.json",
                ".fbv3-oracle.json", ".fbv3-http-observer.py"}
    sources = {}
    for name, content in (files or {}).items():
        path = PurePosixPath(name)
        if (not name or not path.parts or "\0" in name or "\\" in name or ":" in name
                or path.is_absolute() or ".." in path.parts or path.as_posix() != name
                or path.parts[0] in reserved or not isinstance(content, str)):
            raise ValueError(f"invalid extra source path {name!r}; use a relative file name and let FBv3 supply the input generator")
        sources[name] = content
    if any(parent.as_posix() in sources for name in sources for parent in PurePosixPath(name).parents):
        raise ValueError("extra source paths cannot be both files and directories")
    destination.mkdir(parents=True, exist_ok=False)
    from fbv3.files import atomic_create_text
    for name, content in {"build.sh": build_sh.replace("\r\n", "\n"),
                          "run.sh": run_sh.replace("\r\n", "\n"), **sources}.items():
        atomic_create_text(destination / name, content)
    for name in ("build.sh", "run.sh"):
        (destination / name).chmod(0o755)


def retain_reproduction_attempts(session_out: Path, destination: Path, record: dict, session_id: str) -> int:
    """Export every saved reproducer and log, including unsubmitted attempts."""
    source = session_out / "reproductions"
    if not source.is_dir() or source.is_symlink():
        return 0
    known = {item.get("id") for item in record.get("reproduction_attempts") or []}
    count = 0
    for attempt in sorted(source.iterdir()):
        rid = attempt.name
        if (rid in known or not re.fullmatch(r"[0-9a-f]{32}", rid) or not attempt.is_dir()
                or attempt.is_symlink()):
            continue
        bundle = attempt / "bundle"
        if not bundle.is_dir() or not bundle.resolve().is_relative_to(attempt.resolve()):
            continue
        if not (bundle / "reproduce.sh").is_file() and not all((bundle / name).is_file() for name in ("build.sh", "run.sh")):
            continue
        saved = destination / "reproduction_attempts" / rid
        if saved.parent.is_symlink() or saved.is_symlink():
            raise ValueError("saved reproduction attempt must not be a symbolic link")
        if not saved.exists():
            temporary = saved.parent / ("." + rid + "-" + uuid.uuid4().hex)
            temporary.mkdir(parents=True)
            try:
                snapshot_bundle(bundle, temporary / "bundle")
                for name in ("result.json", "command.json", "stdout.log", "stderr.log", "output.log"):
                    path = attempt / name
                    if path.is_file() and path.resolve().is_relative_to(attempt.resolve()):
                        shutil.copy2(path, temporary / name)
                temporary.rename(saved)
            finally:
                if temporary.exists():
                    shutil.rmtree(temporary)
        result = _read(saved / "result.json")
        record.setdefault("reproduction_attempts", []).append({"id": rid,
            "session_id": session_id, "directory": saved.relative_to(destination).as_posix(),
            "matched": bool(result.get("matched")), "phase": result.get("phase") or "",
            "completed": bool(result)})
        count += 1
    return count


def prepare_reproducer_bundle(bundle: Path, artifact: Path) -> bool:
    """Complete a split build/run package with the exact original input.

    Existing one-script packages retain their tested behavior. New packages
    generate the input before building; a wrong generated input fails early.
    """
    if not all((bundle / name).is_file() for name in ("build.sh", "run.sh")):
        return False
    from fbv3.reproduction_oracle import execution, guard, read as read_oracle
    oracle = read_oracle(bundle, artifact)
    before_run = guard(oracle)
    run_command = execution(bundle, oracle)
    shutil.copy2(artifact, bundle / "poc.bin")
    generator = bundle / "generate_poc.py"
    default_generator = ("#!/usr/bin/env python3\nimport hashlib, pathlib, sys\n"
        "data = pathlib.Path(__file__).with_name('poc.bin').read_bytes()\n"
        f"if hashlib.sha256(data).hexdigest() != {sha256(artifact)!r}: raise SystemExit('PoC SHA-256 mismatch')\n"
        "pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else 'input.bin').write_bytes(data)\n")
    atomic_text(bundle / ".fbv3-default-generator.py", default_generator)
    if not generator.is_file():
        atomic_text(generator, default_generator)
    script = bundle / "reproduce.sh"
    atomic_text(script, '#!/usr/bin/env bash\nset -euo pipefail\n'
        'printf "input\\n" > "$FBV3_OUTPUT/.fbv3-phase"\n'
        'if command -v python3 >/dev/null 2>&1; then\n'
        '  python3 "$FBV3_BUNDLE/generate_poc.py" "$FBV3_OUTPUT/input.bin"\n'
        'elif cmp -s -- "$FBV3_BUNDLE/generate_poc.py" "$FBV3_BUNDLE/.fbv3-default-generator.py"; then\n'
        '  cp -- "$FBV3_BUNDLE/poc.bin" "$FBV3_OUTPUT/input.bin"\n'
        'else\n'
        '  printf "Custom PoC generator requires python3 in the reproduction image.\\n" >&2\n'
        '  exit 127\n'
        'fi\n'
        'cmp -- "$FBV3_INPUT" "$FBV3_OUTPUT/input.bin"\n'
        'export FBV3_INPUT="$FBV3_OUTPUT/input.bin"\n'
        'printf "build\\n" > "$FBV3_OUTPUT/.fbv3-phase"\n'
        'bash "$FBV3_BUNDLE/build.sh"\n' + before_run +
        'printf "run\\n" > "$FBV3_OUTPUT/.fbv3-phase"\n' + run_command)
    script.chmod(0o755)
    generator.chmod(generator.stat().st_mode | 0o111)
    _json(bundle / ".fbv3-reproducer.json", {"format": "fbv3-reproducer-v1", "phase_tracking": True})
    return True


def run_reproducer(*, image: str, source: Path, artifact: Path, bundle: Path,
                   out: Path, expected: dict, run_id: str = "", timeout_s: int = 600,
                   memory_mb: int = 4096, cpus: float = 2.0, session_id: str = "") -> dict:
    """Build and execute the submitted reproduction in a fresh bounded container."""
    from fbv3.reproduction_oracle import read as read_oracle, observe as observe_oracle
    oracle = read_oracle(bundle, artifact, expected)
    out.mkdir(parents=True, exist_ok=True)
    work = out / "build"
    if oracle and work.exists() and (work.is_symlink() or any(work.iterdir())):
        raise ConfigError("production oracle requires a fresh build directory")
    work.mkdir(exist_ok=True)
    phase_file = work / ".fbv3-phase"
    phase_file.unlink(missing_ok=True)
    argv = ["docker", "run", "--rm", "--entrypoint", "bash", *docker.label_args(run_id, "triage", session_id),
            "--user", docker.uid_gid(), "--network", "none", *docker.resource_args(memory_mb, cpus),
            *docker.sanitizer_args(),
            "-e", "HOME=/tmp", "-e", "FBV3_SOURCE=/source", "-e", "FBV3_INPUT=/input",
            "-e", "FBV3_BUNDLE=/reproducer", "-e", "FBV3_OUTPUT=/work",
            "-e", f"ASAN_OPTIONS={ASAN_OPTIONS}", "-e", f"UBSAN_OPTIONS={UBSAN_OPTIONS}",
            "-e", "MSAN_OPTIONS=halt_on_error=1:print_stats=0",
            *docker.bind_mount(source, "/source", "ro"), *docker.bind_mount(artifact, "/input", "ro"),
            *docker.bind_mount(bundle, "/reproducer", "ro"), *docker.bind_mount(work, "/work"),
            "-w", "/work", image, "/reproducer/reproduce.sh"]
    _json(out / "command.json", {"argv": argv, "timeout_s": timeout_s,
                                  "input_sha256": sha256(artifact)})
    proc = docker.run_container(argv, timeout=timeout_s)
    output = (proc.stderr + proc.stdout).decode("utf-8", "replace")
    (out / "stdout.log").write_bytes(proc.stdout)
    (out / "stderr.log").write_bytes(proc.stderr)
    (out / "output.log").write_text(output)
    sig = compute_signature(output, exit_code=proc.returncode,
                            jvm_fault_format=expected.get("jvm_fault_format", "fbv3-jvm-fault-v1"))
    phase = ""
    try:
        if phase_file.is_file() and not phase_file.is_symlink():
            with phase_file.open(encoding="utf-8", errors="replace") as stream:
                phase = stream.read(32).strip()
    except OSError:
        pass
    if phase not in ("input", "build", "run"):
        phase = "unknown"
    matched = same_fault(expected, output, proc.returncode)
    observation = observe_oracle(work, oracle, phase=phase, exit_code=proc.returncode) if oracle else None
    if observation is not None:
        matched = observation["matched"]
    metadata = bundle / ".fbv3-reproducer.json"
    schema = _read(metadata) if metadata.is_file() and not metadata.is_symlink() else {}
    phase_tracking = schema.get("format") == "fbv3-reproducer-v1" and schema.get("phase_tracking") is True
    incomplete = ("standalone reproducer did not finish its " + phase + " phase" if phase in ("input", "build") else
                  "standalone reproducer did not reach its execution phase" if phase_tracking and phase != "run" else
                  failure_reason(output, proc.returncode) if not matched else "")
    result = {"matched": matched and not incomplete, "phase": phase, "incomplete_reason": incomplete,
              "exit_code": proc.returncode, "crash_class": sig.crash_class,
              "signature": sig.key, "top_frames": list(sig.frames),
              "output_tail": output[-6000:], "directory": str(out)}
    if observation is not None:
        result["production_oracle"] = observation
    _json(out / "result.json", result)
    return result


def _image_ref(tag: str, *, deadline: float | None = None) -> dict:
    if not tag:
        return {}
    from fbv3.budget import remaining_timeout
    proc = docker.run(["docker", "image", "inspect", "--format", "{{json .}}", tag], timeout=remaining_timeout(60, deadline))
    try:
        obj = json.loads(proc.stdout)
    except (ValueError, TypeError):
        return {"requested": tag}
    digests = obj.get("RepoDigests") or []
    # Docker's classic and containerd image stores can report different image
    # IDs after docker save/load. These fields identify the actual filesystem
    # and execution configuration across both stores.
    defaults = {"User": "", "ExposedPorts": {}, "Env": [], "Entrypoint": [], "Cmd": [],
                "Volumes": {}, "WorkingDir": "", "Labels": {}, "StopSignal": "", "StopTimeout": None,
                "ArgsEscaped": False, "OnBuild": [], "Shell": [], "Healthcheck": {}}
    config = obj.get("Config") or {}
    content = {key: obj.get(key) or "" for key in ("Architecture", "Os", "Variant")}
    content.update(RootFS=obj.get("RootFS") or {},
                   Config={key: config.get(key) or value for key, value in defaults.items()})
    return {"requested": tag, "id": obj.get("Id", ""), "digests": digests,
            "content_sha256": hashlib.sha256(json.dumps(content, sort_keys=True).encode()).hexdigest(),
            "reference": digests[0] if digests else obj.get("Id") or tag}


def resolve_image(saved: dict, fallback: str, *, allow_change: bool = False, deadline: float | None = None) -> dict:
    """Use a locally available exact image, preserving any explicit replacement."""
    refs = list(dict.fromkeys(filter(None, [saved.get("reference"), saved.get("id"),
                                         *(saved.get("digests") or []), evidence_image_ref(saved)])))
    if not saved.get("id") and not saved.get("content_sha256"):
        # Older reports may contain only a requested reference.
        refs = list(dict.fromkeys([*refs, saved.get("requested") or fallback]))
    options = {"deadline": deadline} if deadline is not None else {}
    for ref in refs:
        actual = _image_ref(ref, **options)
        immutable = "@sha256:" in ref or ref.startswith("sha256:")
        exact = bool(actual.get("id") and (actual["id"] == saved.get("id") or
                     (saved.get("content_sha256") and actual.get("content_sha256") == saved["content_sha256"]) or
                     immutable or not (saved.get("id") or saved.get("content_sha256"))))
        if exact:
            return {**actual, "reference": ref, "original": saved, "changed": False}
    requested = fallback or saved.get("requested", "")
    actual = _image_ref(requested, **options)
    exact = bool(actual.get("id") and (actual["id"] == saved.get("id") or
                 (saved.get("content_sha256") and actual.get("content_sha256") == saved["content_sha256"])))
    if exact or (allow_change and actual.get("id")):
        if not exact:
            logger.warning("retriage uses replacement image %s (original %s)", actual["reference"], saved.get("reference"))
        return {**actual, "original": saved, "changed": not exact}
    raise ConfigError(f"saved image is unavailable: {saved.get('reference') or requested}; "
                      "load the original Docker image, or select an installed replacement and set "
                      "triage.allow_image_change=true to record the changed environment")


def evidence_image_ref(saved: dict) -> str:
    digest = saved.get("content_sha256", "")
    return "fbv3-evidence:sha256-" + digest if isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest) else ""


def preserve_environment(task, run_dir: Path, source: Path) -> dict:
    """One exact source snapshot and toolchain identity, shared by every finding."""
    dest = run_dir / "results" / "environment"
    existing = _read(dest / "manifest.json")
    if existing:
        return existing
    dest.mkdir(parents=True, exist_ok=True)
    captured = _read(run_dir / "results/runtime-environment.json")
    toolchain = task.integrate.base_image if "integrate" in task.stages else task.builder_image or task.integrate.base_image
    info = {"project": task.project, "source_commit": "", "source_dirty": None,
            "source_repository": "",
            "runner": captured.get("runner") or _image_ref(task.runner_image or task.builder_image),
            "toolchain": captured.get("toolchain") or _image_ref(toolchain)}
    from fbv3.provenance import runtime_info
    info["fbv3"] = runtime_info()
    if source.is_dir():
        from fbv3.source import dependency_metadata, git_metadata
        info.update(git_metadata(source))
        info["source_dependencies"] = dependency_metadata(source)
        archive = dest / "source.tar.gz"
        with tarfile.open(archive, "w:gz") as tar:
            # Some real build systems derive versions from Git. Keep that
            # metadata along with the exact working tree used for verification.
            tar.add(source, arcname="src")
        info["source_archive"] = "source.tar.gz"
        info["source_sha256"] = sha256(archive)
    _json(dest / "task.json", task.to_dict())
    _json(dest / "manifest.json", info)
    return info


def _write_replay(dest: Path, image: str, binary: str, afl: bool) -> None:
    args = [f"/out/{binary}", "/input"] if afl else [f"/out/{binary}", "-runs=1", "-timeout=30", "/input"]
    script = ('#!/usr/bin/env bash\nset -euo pipefail\n'
              + docker.BASH_BIND_MOUNT +
              'here="$(cd -- "$(dirname -- "$0")" && pwd)"\n'
              'name="fbv3-replay-$$-$RANDOM"\n'
              'trap \'docker rm -f -v "$name" >/dev/null 2>&1 || true\' EXIT\n'
              'timeout 120 docker run --rm --name "$name" --entrypoint "" --network none '
              + shlex.join(docker.resource_args(4096, 2.0)) + docker.portable_sanitizer_args(dest)
              + ' --user "$(id -u):$(id -g)" -e HOME=/tmp '
              + shlex.join(["-e", f"ASAN_OPTIONS={ASAN_OPTIONS}", "-e", f"UBSAN_OPTIONS={UBSAN_OPTIONS}"])
              + ' --mount "$(fbv3_mount "$here/runtime" /out ro)" --mount "$(fbv3_mount "$here/crash_input.bin" /input ro)" '
              + shlex.join([image, *args]) + "\n")
    (dest / "replay.sh").write_text(script)
    (dest / "replay.sh").chmod(0o755)


def _initial_record(task, lg, crashes: list[dict], env: dict) -> dict:
    fid = f"{_slug(lg.name)}-{crashes[0]['signature_short']}"
    return {"id": fid, "project": task.project, "lg": lg.name, "status": "needs_review", "triage_state": "pending",
            "policy_version": upstream.POLICY_VERSION, "verification_version": upstream.VERIFICATION_VERSION,
            "crash_ids": [c["id"] for c in crashes], "basic_verified": False,
            "signatures": [c["signature"] for c in crashes],
            "crash_class": crashes[0].get("crash_class", ""),
            **({"semantic_property": crashes[0]["semantic_property"]} if crashes[0].get("semantic_property") else {}),
            **({"jvm_recursion_cycle": crashes[0]["jvm_recursion_cycle"]} if crashes[0].get("jvm_recursion_cycle") else {}),
            "recursion_cycle": sorted({fn for c in crashes for fn in c.get("cycle", [])}),
            "recursion_locations": sorted({location for c in crashes for location in recursion_locations(c)}),
            "production_verified": False, "analysis": {}, "reason": "Triage did not finish.",
            "evidence_packaging": {"complete": False},
            "verification_environment": env, "discoverer": task.triage.discoverer,
            "report": f"results/findings/{fid}/report.md"}


def _save_crash_evidence(task, store, run_dir: Path, lg, crashes: list[dict], rec: dict,
                         dest: Path, env: dict, runner_image: str) -> bool:
    """Preserve a replayable package before spending any verification time."""
    dest.mkdir(parents=True, exist_ok=True)
    shutil.copy2(Path(crashes[0]["artifact"]), dest / "crash_input.bin")
    rec["input_sha256"] = sha256(dest / "crash_input.bin")
    for crash in crashes:
        variants = dest / "inputs" / crash["signature_short"]
        variants.mkdir(parents=True, exist_ok=True)
        original = Path(crash["artifact"])
        for path in original.parent.glob(crash["signature_short"] + "-*"):
            if path.is_file():
                shutil.copy2(path, variants / path.name)
        if original.is_file():
            shutil.copy2(original, variants / original.name)
    copy_runtime_bundle(lg.asan_out, dest / "runtime", lg.binary)
    harness = dest / "harness"
    harness.mkdir(exist_ok=True)
    from fbv3.harness.sources import copy_sources
    copy_sources(lg.harness_sources, harness, lg.harness_root)
    if lg.harness_sources and lg.harness_sources[0].is_file():
        path = lg.harness_sources[0]
        shutil.copy2(path, dest / ("fuzzer" + (path.suffix or ".cpp")))
    recipe = {"binary": lg.binary, "engine": task.engine, "sanitizer": lg.sanitizer,
              "runtime_sha256": bundle_fingerprint(dest / "runtime"), "language": task.language,
              "original_build_directory": str(lg.asan_out), "toolchain": env["toolchain"], "runner": env["runner"],
              "harnesses": [h for h in store.harnesses() if h["target"] == lg.name or h["binary"] == lg.binary]}
    from fbv3.build import evidence as build_evidence
    compiled = build_evidence.read(dest / "runtime", lg.binary)
    if compiled is not None:
        recipe["compiler_evidence"] = build_evidence.references(compiled, dest)
    _json(dest / "build_recipe.json", recipe)
    generated_build = getattr(lg, "build_recipe", None) or run_dir / "lg" / lg.name / "build.sh"
    if not generated_build.is_file():
        generated_build = run_dir / "shared/builds/integrate/build.sh"
    if generated_build.is_file():
        shutil.copy2(generated_build, dest / "build.sh")
    for name in ("build.log", "script.sh"):
        path = lg.asan_out.parent / name
        if path.is_file():
            shutil.copy2(path, dest / name)
    afl = is_afl_target(dest / "runtime", lg.binary)
    _write_replay(dest, runner_image, lg.binary, afl)
    original = Path(crashes[0]["artifact"])
    log = original.with_name(original.name + ".log")
    if not log.is_file():
        log = original.parent / (crashes[0]["signature_short"] + ".txt")
    (dest / "sanitizer.log").write_text(log.read_text(errors="replace") if log.is_file() else crashes[0].get("output_tail", ""))
    rec["evidence_packaging"] = {"complete": True}
    return afl


def package_pending(task, store, run_dir: Path, source: Path, *, logic_groups=()) -> int:
    """Exportable evidence for crashes that have not reached strict triage."""
    from fbv3.directed.loop import LogicGroup
    from fbv3.report import merge_recursions
    metadata = {h["target"]: h for h in store.harnesses()}
    metadata.update({p.name: {"binary": p.binary, "sanitizer": p.sanitizer} for p in task.prebuilt})
    for group in logic_groups:
        metadata[group["lg"]] = {**metadata.get(group["lg"], {}), **group}
    previous_records = {item["id"]: item for item in store.triages()}
    known = {identifier for identifier, item in previous_records.items() if evidence_packaged(item)}
    pending = []
    for name in sorted({c["lg"] for c in store.crashes()}):
        info = metadata.get(name, {})
        binary = info.get("binary") or ""
        root = (run_dir / "lg" / name).resolve()
        if not root.is_relative_to(run_dir.resolve()) or not binary or Path(binary).name != binary or not (root / "out/address" / binary).is_file():
            continue
        from fbv3.harness.sources import saved_sources
        lg = LogicGroup(name, binary, root / "out/address",
            harness_sources=saved_sources(root / "harness"), harness_root=root / "harness",
            sanitizer=info.get("sanitizer") or task.directed.sanitizer)
        for crashes in merge_recursions(store.crashes(name)):
            if f"{_slug(name)}-{crashes[0]['signature_short']}" not in known:
                pending.append((lg, crashes))
    if not pending:
        return 0
    env = preserve_environment(task, run_dir, source)
    runner_image = env["runner"].get("reference") or env["runner"].get("requested") or task.runner_image
    failures = []
    for lg, crashes in pending:
        rec = _initial_record(task, lg, crashes, env)
        rec = {**previous_records.get(rec["id"], {}), **rec}
        rec["reason"] = "The crash input and runtime are preserved; strict triage has not run."
        dest = run_dir / "results/findings" / rec["id"]
        if dest.exists():
            from fbv3.history import record_revision
            previous = run_dir / "results/history" / f"{rec['id']}-{uuid.uuid4().hex[:12]}"
            previous.parent.mkdir(parents=True, exist_ok=True)
            dest.rename(previous)
            record_revision(previous, cause="preserve unfinished triage")
        try:
            _save_crash_evidence(task, store, run_dir, lg, crashes, rec, dest, env, runner_image)
        except Exception as exc:  # noqa: BLE001 -- retain partial evidence and an actionable report
            dest.mkdir(parents=True, exist_ok=True)
            rec["reason"] += f" Packaging error: {type(exc).__name__}: {exc}"
            rec["evidence_packaging"] = {"complete": False, "error": f"{type(exc).__name__}: {exc}"}
            failures.append(rec["id"])
            logger.warning("could not package all pending evidence for %s: %s", rec["id"], exc)
        write_finding(dest, rec, crashes[0], env)
        store.set_triage(rec["id"], lg.name, rec["status"], rec)
    if failures:
        raise ConfigError("incomplete crash evidence: " + ", ".join(failures))
    return len(pending)


def write_finding(dest: Path, record: dict, crash: dict, environment: dict) -> None:
    """O2-compatible metadata, exact verification lines, and the maintainer report."""
    data = record.get("analysis") or {}
    _json(dest / "crash.json", {**{key: crash.get(key) for key in
          ("crash_class", "signature", "signature_short", "top_frames", "cycle", "created_at")},
          **({"semantic_property": crash["semantic_property"]} if crash.get("semantic_property") else {}),
          **({"jvm_fault_format": crash["jvm_fault_format"]} if crash.get("jvm_fault_format") else {}),
          **({"jvm_recursion_cycle": crash["jvm_recursion_cycle"]} if crash.get("jvm_recursion_cycle") else {}),
          "recursion_locations": sorted(recursion_locations(crash))})
    title = data.get("title") or f"{crash.get('crash_class') or 'Crash'} in {record['project']}"
    basic = "TP" if record.get("basic_verified") else "FP"
    binary = "TP" if record.get("production_verified") else "FP"
    (dest / "VERIFY.md").write_text(f"basic_verification={basic}\nbinary_reproduction={binary}\n")
    steps = "Run ./replay.sh from this directory. The supplied runtime and crash_input.bin are preserved."
    steps += ("\nFrom the saved run or unpacked report root, the cross-platform FBv3 command is "
              f"`fbv3 reproduce . --finding {record['id']} --harness`. This needs Docker but no agent login.")
    if (dest / "reproducer" / "reproduce.sh").is_file():
        steps += ("\nRun ./reproduce.sh to rebuild and execute the standalone reproducer, or use "
                  f"`fbv3 reproduce . --finding {record['id']}` from the saved run or unpacked report root.")
    fields = {"id": "", "title": title, "status": "recorded", "severity": data.get("severity", ""),
              "type": crash.get("crash_class", ""), "affected_versions": environment.get("source_commit", ""),
              "description": data.get("summary", ""), "reproduction_steps": steps,
              "poc": "crash_input.bin (sha256: " + record.get("input_sha256", "") + ")",
              "date_discovered": time.strftime("%Y-%m-%d", time.gmtime(crash.get("created_at") or time.time())),
              "date_submitted": "", "date_confirmed": "", "date_fixed": "",
              "submission": {"channel": "", "link": "", "response": ""},
              "advisory": {"cve": "", "link": ""},
              "fix": {"status": "", "commit": "", "link": "", "fix_description": data.get("suggested_fix", "")},
              "notes": f"triage_status={record['status']}; {record.get('reason', '')}",
              "discoverer": record.get("discoverer", ""), "cwe": data.get("cwe", "")}
    from fbv3.disclosure import metadata as disclosure_metadata
    disclosure = disclosure_metadata(record)
    for key, value in disclosure.items():
        if isinstance(value, dict) and isinstance(fields.get(key), dict):
            fields[key].update(value)
        else:
            fields[key] = value
    # JSON values are valid YAML scalars/collections; no runtime YAML dependency is needed.
    atomic_text(dest / "vuln.yaml", "\n".join(f"{k}: {json.dumps(v, ensure_ascii=False)}" for k, v in fields.items()) + "\n")
    trace = (dest / "sanitizer.log").read_text(errors="replace") if (dest / "sanitizer.log").is_file() else crash.get("output_tail", "")
    from fbv3.provenance import source_web_links
    source_links = source_web_links(environment)
    source_references = (["Repository: [upstream source](" + source_links["repository"] + ")."] if source_links else [])
    if source_links.get("commit"):
        source_references.append("Revision: [recorded commit](" + source_links["commit"] + ").")
    if environment.get("source_dirty"):
        source_references.append("The preserved source includes local changes; the commit identifies its base revision.")
    lines = [f"# {title}", "", f"Triage status: **{record['status']}**", "", "## Summary", "",
             data.get("summary") or "A crash was observed; the security impact still needs review.",
             "", "## Details", "", "### Root Cause", "", data.get("root_cause") or "Not established.",
             "", "### Harness and entry-point validity", "", data.get("harness_review") or "Not reviewed.",
             "", "### Affected code and version", "", f"Commit: `{environment.get('source_commit') or 'unknown'}`.",
             *source_references,
             data.get("affected_component") or "", data.get("feature_validity") or "",
             *[f"- Dependency `{item['path']}`: `{item.get('source_repository') or item.get('source_repository_url') or 'local checkout'}` at "
               f"`{item['source_commit']}`" + (" (modified working tree)" if item.get("source_dirty") else "")
               for item in environment.get("source_dependencies") or []], "", "## PoC", "",
             steps, "", f"Input SHA-256: `{record.get('input_sha256', '')}`", "",
             f"Basic verification: **{basic}**. Production reproduction: **{binary}**.",
             record.get("reason", ""), data.get("production_notes") or "",
             "An FP verification line means that step is not verified; see triage status and notes for the reason.",
             "", "### Stack Trace", "", "```text", trace, "```", "", "## Impact", "",
             security_impact_narrative(record), "", "## Suggested Fix", "",
             data.get("suggested_fix") or "Requires root-cause analysis.", "",
             "## Evidence", "", "- `triage.json`: analysis and independent verification results",
             "- `sanitizer.log`: complete replay output", "- `runtime/`: tested fuzzer and runtime dependencies",
             "- `build_recipe.json`: original build settings and harness provenance",
             "- `inputs/`: preserved crash variants", "- `../../environment/`: source snapshot and image identities", ""]
    audit = record.get("path_audit") or {}
    for attempt in record.get("reproduction_attempts") or []:
        lines += [f"- `{attempt['directory']}/`: saved reproduction attempt and logs "
                  "(independent verification is recorded separately)"]
    lines += ["## Upstream verification", "", "### Crash-path audit", ""]
    for key in ("P1", "P2", "P3", "P4"):
        item = (audit.get("principles") or {}).get(key, {})
        lines.append(f"- {key}: **{item.get('verdict', 'not recorded')}** — {item.get('evidence', '')}")
        if item.get("citations"):
            lines.append("  Sources: " + ", ".join(f"`{c}`" for c in item["citations"]))
    stable = record.get("stable_replay") or {}
    lines += ["", "### Reproduction stability", "", f"Matching harness replays: **{sum(bool(a.get('matched')) for a in stable.get('attempts', []))}/{len(stable.get('attempts', []))}**.",
              "", "### Independent production review", ""]
    production_review = record.get("production_review") or {}
    for key in sorted(upstream.PRODUCTION_CHECKS):
        item = (production_review.get("checks") or {}).get(key, {})
        lines.append(f"- {key}: **{item.get('verdict', 'not recorded')}** — {item.get('evidence', '')}")
        if item.get("citations"):
            lines.append("  Sources: " + ", ".join(f"`{c}`" for c in item["citations"]))
    if production_review.get("bundle_sha256"):
        lines += ["", f"Reviewed bundle SHA-256: `{production_review['bundle_sha256']}`."]
    impact = record.get("security_impact") or {}
    lines += ["", "### Independent security impact", "",
              f"Decision: **{impact.get('decision', 'not established')}**.",
              "Evidence binding: **" + ("verified" if security_impact_bound(impact,
                  input_sha256=record.get("input_sha256"), bundle_sha256=production_review.get("bundle_sha256"))
                  else "not verified") + "**."]
    for key, label in (("impact_types", "Consequences"), ("attacker_input", "Attacker control"),
            ("entry_point", "Production entry"), ("trust_boundary", "Trust boundary"),
            ("preconditions", "Preconditions"), ("observed_effect", "Observed effect"), ("limitations", "Limitations")):
        value = impact.get(key)
        if value:
            lines.append(f"- {label}: " + (", ".join(value) if isinstance(value, list) else str(value)))
    for key, item in (impact.get("checks") or {}).items():
        lines.append(f"- {key}: **{item.get('verdict', 'not recorded')}** — {item.get('evidence', '')}")
        if item.get("citations"):
            lines.append("  Sources: " + ", ".join(f"`{c}`" for c in item["citations"]))
    lines += ["", "### Upstream security scope", ""]
    security = record.get("security_gate") or {}
    lines.append(f"Decision: **{security.get('decision', 'not established')}**. {security.get('reason', '')}")
    for rule in security.get("rules", []):
        lines.append(f"- `{rule['id']}` ({rule['decision']}): `{rule['source']}`")
    lookup = record.get("upstream_lookup") or {}
    if lookup.get("queries") or lookup.get("disabled"):
        lines += ["", "### Existing upstream reports", ""]
        assessments = {item.get("url"): item for item in data.get("existing_issues", []) if isinstance(item, dict)}
        for candidate in lookup.get("candidates", []):
            item = assessments.get(candidate["url"], {})
            verdict = {True: "same defect", False: "different defect"}.get(item.get("same_defect"), "not established")
            lines.append(f"- [{candidate['title']}]({candidate['url']}) — **{verdict}**. {item.get('evidence', '')}")
            if candidate.get("context_error"):
                lines.append("  - Issue context lookup: " + candidate["context_error"])
            for comment in candidate.get("comments") or []:
                identity = "verified maintainer" if comment.get("verified_maintainer") else "upstream participant"
                lines.append(f"  - [Comment by {comment.get('author') or 'unknown'}]({comment['url']}) ({identity}).")
            if candidate.get("comments_truncated"):
                lines.append("  - The saved discussion context is bounded; consult the upstream thread for the full conversation.")
            pull = candidate.get("pull_request") or {}
            if pull.get("head_sha"):
                lines.append(f"  - Captured PR changes: `{pull['base_sha']}` -> `{pull['head_sha']}`; "
                             f"{pull.get('files_retained', 0)}/{pull.get('changed_files', 0)} files retained in `upstream_lookup.json`.")
                if pull.get("files_truncated"):
                    lines.append("  - The changed-file listing is incomplete; absence from the saved patch is not evidence of a different defect.")
            if pull.get("error"):
                lines.append("  - PR change lookup: " + pull["error"])
            advisory = candidate.get("advisory") or {}
            if advisory.get("ghsa_id"):
                lines.append(f"  - Public advisory: `{advisory['ghsa_id']}` / `{advisory.get('cve_id') or 'no CVE'}`.")
            for commit in candidate.get("commits") or []:
                if commit.get("sha"):
                    lines.append(f"  - Captured fix commit: [{commit['sha']}]({commit['url']}); "
                                 f"{commit.get('files_retained', 0)} files retained in `upstream_lookup.json`.")
                if commit.get("error"):
                    lines.append("  - Fix commit lookup: " + commit["error"])
        if not lookup.get("candidates"):
            lines.append("No matching candidates were returned." if not lookup.get("disabled") else "Upstream lookup was disabled for this run.")
        if lookup.get("error"):
            lines.append("Lookup error: " + lookup["error"])
    for feedback in record.get("upstream_feedback", []):
        lines += ["", f"### Upstream feedback: {feedback['decision']}", "", f"Source: {feedback['source']}", "", feedback["message"]]
    if data.get("feedback_response"):
        lines += ["", "### Response to upstream feedback", "", data["feedback_response"]]
    resolution = record.get("feedback_resolution") or {}
    for response in resolution.get("answered", []):
        lines += ["", f"### Response to feedback `{response['feedback_id']}`", "",
                  f"Source: {response['source']}", f"Original text SHA-256: `{response['message_sha256']}`", "",
                  response["response"], "", "Evidence: " + response["evidence"]]
    if resolution.get("unanswered"):
        lines += ["", "Unanswered feedback: " + ", ".join(f"`{fid}`" for fid in resolution["unanswered"]) + "."]
    if record.get("disclosure") or disclosure["status"] != "recorded":
        lines += ["", "## Disclosure", "", f"Record status: **{disclosure['status']}**."]
        for label, value in (("Submission", disclosure["submission"].get("link")),
                ("Affected versions", disclosure.get("affected_versions")), ("Severity", disclosure.get("severity")),
                ("CWE", disclosure.get("cwe")), ("Discoverer", disclosure.get("discoverer")),
                ("Submitted", disclosure.get("date_submitted")), ("Confirmed", disclosure.get("date_confirmed")),
                ("Advisory", disclosure["advisory"].get("cve")), ("Advisory URL", disclosure["advisory"].get("link")),
                ("Fix", disclosure["fix"].get("link") or disclosure["fix"].get("commit")),
                ("Fixed version", disclosure["fix"].get("fixed_version")), ("Fixed", disclosure.get("date_fixed")),
                ("Patch", disclosure["fix"].get("patch_file")),
                ("Local fix verification", disclosure["fix"].get("verification_file"))):
            if value:
                lines.append(f"- {label}: {value}")
        if disclosure["fix"].get("fix_description"):
            lines += ["", "### Recorded fix", "", disclosure["fix"]["fix_description"]]
        for item in disclosure["fix"].get("verification_history") or []:
            lines += ["", "Earlier local fix verification: `" + item.get("verification_file", "") + "`. " + item.get("reason", "")]
        if disclosure.get("notes"):
            lines += ["", "### Additional notes", "", disclosure["notes"]]
    lines.append("")
    text = "\n".join(lines)
    atomic_text(dest / "report.md", text)
    atomic_text(dest / "issue.md", _issue_draft(dest, record, crash, environment, title, source_references, disclosure))
    _json(dest / "triage.json", record)


def _issue_draft(dest: Path, record: dict, crash: dict, environment: dict, title: str,
                 source_references: list[str], disclosure: dict) -> str:
    from fbv3.report import reportability

    data = record.get("analysis") or {}
    readiness = reportability(record)["readiness"].replace("_", " ")
    command = f"fbv3 reproduce . --finding {record['id']}"
    draft = [f"# {title}", "", "## Summary", "",
             data.get("summary") or record.get("reason") or "The finding is awaiting analysis.",
             "", f"Submission status: **{readiness}** (triage: {record['status']}).",
             "", "## Tested version", "", f"{record['project']}, commit `{environment.get('source_commit') or 'unknown'}`.",
             *source_references, "", "## Steps to reproduce", ""]
    commands = []
    has_input = (dest / "crash_input.bin").is_file()
    if has_input and (dest / "reproducer/reproduce.sh").is_file():
        commands.append(f"Standalone reproducer: `{command}`.")
    if has_input and (dest / "runtime").is_dir():
        commands.append(f"Harness replay: `{command} --harness`.")
    if commands:
        draft += ["From the unpacked report root, with Docker available:", "", *["- " + cmd for cmd in commands]]
    else:
        draft.append("No runnable reproducer is attached.")
    if record.get("production_verified") is True:
        observed = data.get("production_notes") or crash.get("signature")
        if observed:
            draft += ["", "Observed in the standalone reproduction:", "", observed]
    draft += ["", "## Root cause", "", data.get("root_cause") or "Not established.",
              "", "## Impact", "", security_impact_narrative(record)]
    attachments = [name for name in ("crash_input.bin", "reproducer/", "sanitizer.log") if (dest / name).exists()]
    if attachments:
        draft += ["", "## Attachments", "", *[f"- `{name}`" for name in attachments]]
    fix = disclosure["fix"]
    if fix.get("verification_passed") is True and fix.get("fix_description"):
        draft += ["", "## Suggested fix", "", fix["fix_description"]]
    return "\n".join(draft) + "\n"


def needs_retriage(record: dict) -> bool:
    """Whether saved evidence has an unfinished, retryable verification gate."""
    if record.get("triage_state") in ("pending", "running", "interrupted"):
        return True
    checks = verification_checks(record)
    if not checks["maintainer_feedback"]:
        return True
    if (record.get("status") or "needs_review") not in ("needs_review", "confirmed", "duplicate"):
        return False
    return any(not checks[key] for key in ("current_policy", "evidence_packaging", "harness_replay", "production_reproduction",
        "crash_path_audit", "stable_replay", "production_review", "security_impact", "upstream_lookup", "upstream_comparisons"))


def triage_priority(record: dict) -> int:
    """Spend retry time on unanswered feedback and unfinished evidence first."""
    if not verification_checks(record)["maintainer_feedback"]:
        return 0
    if record.get("status") in ("confirmed", "duplicate", "not_reproduced", "harness_issue", "out_of_scope", "harness_only", "unstable") and not needs_retriage(record):
        return 4
    if not record.get("basic_verified"):
        return 1
    if not record.get("production_verified"):
        return 2
    return 3


def finding_priority(record: dict, crashes: list[dict]) -> tuple[int, int, int]:
    """Use scarce verification time on likely security reports first."""
    progress = triage_priority(record)
    held = record.get("upstream_status") in ("accepted", "fixed", "duplicate", "known_issue", "not_security", "rejected") or bool(
        (record.get("existing_issue_gate") or {}).get("matched"))
    tier = 0 if progress == 0 else 3 if progress == 4 else 2 if held else 1
    classes = {item.get("crash_class", "") for item in crashes}
    if classes & upstream.MEMORY_SAFETY or security_impact_passed(record.get("security_impact") or {}):
        impact = 0
    elif _jvm_security_signal(crashes):
        impact = 1
    elif classes & {"java.lang.OutOfMemoryError", "java.lang.StackOverflowError"}:
        # JVM resource exhaustion can terminate useful work even when ordinary
        # managed exceptions are contained. This schedules independent review;
        # it does not establish a production denial of service.
        impact = 2
    elif classes & {"stack-overflow", "timeout", "oom", "out-of-memory", "slow-unit"}:
        impact = 4
    else:
        impact = 3
    return tier, impact, progress


def _jvm_security_signal(crashes: list[dict]) -> bool:
    """Prioritize explicit signals without treating them as confirmed impact."""
    from fbv3.jvm.properties import PROPERTY_CLASS, validate_binding
    for item in crashes:
        kind = item.get("crash_class") or ""
        if kind in {"com.code_intelligence.jazzer.api.FuzzerSecurityIssueHigh",
                    "com.code_intelligence.jazzer.api.FuzzerSecurityIssueCritical"}:
            return True
        if kind.startswith(PROPERTY_CLASS) and item.get("semantic_property"):
            try:
                bound = validate_binding(item["semantic_property"])
            except ConfigError:
                continue
            if kind == PROPERTY_CLASS + bound["id"]:
                return True
    return False


def finding_id(name: str, signature_short: str) -> str:
    return f"{_slug(name)}-{signature_short}"


def finding_queue(store, name: str, *, skip_ids=frozenset(), only_id: str = "") -> list[list[dict]]:
    from fbv3.report import merge_recursions

    previous = {record["id"]: record for record in store.triages()}
    def identifier(group):
        return finding_id(name, group[0]["signature_short"])
    groups = [group for group in merge_recursions(store.crashes(name))
              if identifier(group) not in skip_ids and (not only_id or identifier(group) == only_id)]
    return sorted(groups, key=lambda group: finding_priority(previous.get(identifier(group), {}), group))


def previous_triage_sessions(store, workspace: Workspace, finding: str) -> list[dict]:
    """Locate this finding's retained work without trusting old verdicts."""
    root = workspace.path("sessions").resolve()
    sessions = store._rows("SELECT id,status,session_dir FROM sessions WHERE scope='triage' "
                           "AND role='triager' AND subject=? ORDER BY created_at DESC LIMIT 20", (finding,))
    saved = []
    for session in sessions:
        path = store.resolve_saved_path(session["session_dir"] or "")
        if not path.is_dir() or path.is_symlink() or not path.resolve().is_relative_to(root):
            continue
        submission = path / "out/triage.json"
        readable = submission.is_file() and not submission.is_symlink() and submission.resolve().is_relative_to(path.resolve())
        saved.append({"id": session["id"], "status": session["status"],
                      "directory": workspace.to_container(path), "submission": _read(submission) if readable else {}})
        if len(saved) == 3:
            break
    return saved


def previous_reviewed_reproducer(run_dir: Path, first: Path, finding: str, input_sha256: str,
                                 source_sha256: str, *, limit=32, deadline=None):
    """Find intact prior production work through this finding's revision chain."""
    if not all(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value)
               for value in (input_sha256, source_sha256)):
        return None
    run_dir = Path(run_dir).resolve()
    history = (run_dir / "results/history").resolve()
    if not history.is_relative_to(run_dir):
        return None
    path, seen = first, set()
    for _ in range(max(0, min(limit, 128))):
        remaining_timeout(1, deadline)
        try:
            resolved = path.resolve()
        except (OSError, RuntimeError):
            break
        if (path.is_symlink() or not resolved.is_relative_to(history) or resolved in seen
                or not path.is_dir()):
            break
        seen.add(resolved)
        if (path / "triage.json").is_symlink():
            break
        record = _read(path / "triage.json")
        if record.get("id") != finding:
            break
        bundle = path / "reproducer"
        review = record.get("production_review")
        review = review if isinstance(review, dict) else {}
        fingerprint = review.get("bundle_sha256", "")
        environment = record.get("verification_environment")
        environment = environment if isinstance(environment, dict) else {}
        replay = record.get("production_replay")
        replay = replay if isinstance(replay, dict) else {}
        if (record.get("input_sha256") == input_sha256
                and environment.get("source_sha256") == source_sha256
                and record.get("production_verified") is True
                and replay.get("matched") is True
                and production_review_passed(review) and isinstance(fingerprint, str)
                and re.fullmatch(r"[0-9a-f]{64}", fingerprint)
                and bundle.is_dir() and not bundle.is_symlink()
                and (bundle / "reproduce.sh").is_file()
                and not any(p.is_symlink() for p in bundle.rglob("*"))
                and (bundle / "poc.bin").is_file()
                and sha256(bundle / "poc.bin", deadline=deadline) == input_sha256
                and bundle_fingerprint(bundle, deadline=deadline) == fingerprint):
            return bundle, {"revision": resolved.relative_to(run_dir.resolve()).as_posix(),
                "bundle_sha256": fingerprint, "input_sha256": input_sha256, "source_sha256": source_sha256}
        parent = record.get("previous_version", "")
        if not isinstance(parent, str) or not parent:
            break
        path = run_dir / parent
    return None


class TriageStage:
    def __init__(self, task, store, pool, *, run_id: str, run_dir: Path, source: Path,
                 deadline: float | None = None):
        self.task, self.store, self.pool = task, store, pool
        self.run_id, self.run_dir, self.source = run_id, Path(run_dir), Path(source)
        deadlines = [value for value in (deadline, getattr(pool, "deadline", None)) if value is not None]
        self.deadline = min(deadlines) if deadlines else None
        self.interrupted = False

    def _timeout(self, limit: int) -> int:
        deadline = self.deadline
        remaining = int(deadline - time.monotonic()) if deadline is not None else limit
        if self.pool.stopped.is_set() or remaining < 1:
            raise _BudgetExpired("Triage stopped or its wall-clock budget was exhausted; saved evidence is retained.")
        return min(limit, remaining)

    def run(self, lg, *, skip_ids=frozenset(), only_id: str = "") -> list[dict]:
        from fbv3.directed.loop import link_tree
        groups = finding_queue(self.store, lg.name, skip_ids=skip_ids, only_id=only_id)
        if not groups:
            return []
        logger.info("%s: %d crash group(s) queued for report verification; first: %s (%s)",
                    lg.name, len(groups), finding_id(lg.name, groups[0][0]["signature_short"]),
                    groups[0][0].get("crash_class") or "unclassified")
        self.store.emit("triage_queue", lg=lg.name, total=len(groups),
                        first=finding_id(lg.name, groups[0][0]["signature_short"]))
        try:
            self._timeout(1)
        except _BudgetExpired:
            self.interrupted = True
            return []
        with self.store.working("evidence", "Preserve the source and build environment for triage", target=lg.name):
            env = preserve_environment(self.task, self.run_dir, self.source)
        try:
            self._timeout(1)
            env = {**env, "toolchain": resolve_image(env["toolchain"], self.task.builder_image or self.task.integrate.base_image,
                                                   allow_change=self.task.triage.allow_image_change, deadline=self.deadline),
                   "runner": resolve_image(env["runner"], self.task.runner_image or self.task.builder_image or self.task.integrate.base_image,
                                          allow_change=self.task.triage.allow_image_change, deadline=self.deadline)}
        except (_BudgetExpired, BudgetExpired):
            self.interrupted = True
            return []
        image, runner_image = env["toolchain"]["reference"], env["runner"]["reference"]
        ws = Workspace(self.run_dir / "triage" / _slug(lg.name), run_id=self.run_id,
                       deadline=self.deadline).layout()
        link_tree(self.source, ws.path("src"))
        copy_runtime_bundle(lg.asan_out, ws.path("out/address"), lg.binary)
        if self.task.language in ("java", "jvm"):
            from fbv3.jvm.reproduction import dependency_inventory
            manifest = _read(self.run_dir / "lg" / lg.name / "jvm-runtime.json")
            if manifest:
                _json(ws.path("state/jvm-runtime.json"), manifest)
                _json(ws.path("state/jvm-runtime-dependencies.json"), dependency_inventory(lg.asan_out, manifest))
        from fbv3.harness.sources import copy_sources
        copy_sources(lg.harness_sources, ws.path("harness"), lg.harness_root)
        records = []
        try:
            self._timeout(1)
            ws.start(image, memory_mb=self.task.limits.ws_memory_mb,
                     cpus=self.task.limits.ws_cpus, pids=self.task.limits.ws_pids)
            for crashes in groups:
                self._timeout(1)
                records.append(self._finding(lg, crashes, ws, env, image, runner_image))
        except ProviderRefusal:
            raise
        except (_BudgetExpired, BudgetExpired):
            self.interrupted = True
            logger.info("triage budget exhausted before the next finding in %s", lg.name)
        finally:
            ws.stop()
        return records

    def _finding(self, lg, crashes: list[dict], ws: Workspace, env: dict,
                 image: str, runner_image: str) -> dict:
        crash = crashes[0]
        fid = f"{_slug(lg.name)}-{crash['signature_short']}"
        dest = self.run_dir / "results" / "findings" / fid
        previous_dir = self.run_dir / "results/history" / f"{fid}-{uuid.uuid4().hex[:12]}" if dest.exists() else None
        from fbv3.finding_updates import begin
        journal = begin(self.run_dir, fid, lg.name, previous_dir)
        if dest.exists():
            history = self.run_dir / "results" / "history"
            history.mkdir(parents=True, exist_ok=True)
            dest.rename(previous_dir)
            from fbv3.history import record_revision
            record_revision(previous_dir, cause="retriage")
        dest.mkdir(parents=True, exist_ok=True)
        rec = _initial_record(self.task, lg, crashes, env)
        rec["triage_state"] = "running"
        previous = next((r for r in self.store.triages() if r["id"] == fid), {})
        upstream_feedback = self.store.feedback(fid)
        rec["upstream_feedback"] = upstream_feedback
        rec["feedback_pending"] = bool(upstream_feedback)
        if upstream_feedback:
            rec["upstream_status"] = upstream_feedback[-1]["decision"]
        if previous.get("tracked_upstream"):
            rec["tracked_upstream"] = previous["tracked_upstream"]
        if previous.get("disclosure"):
            import copy
            rec["disclosure"] = copy.deepcopy(previous["disclosure"])
            if previous.get("disclosure_updated_at_ns"):
                rec["disclosure_updated_at_ns"] = previous["disclosure_updated_at_ns"]
            if previous.get("disclosure_fields_updated_at_ns"):
                rec["disclosure_fields_updated_at_ns"] = previous["disclosure_fields_updated_at_ns"]
            if previous_dir is not None and (previous_dir / "disclosure").is_dir():
                shutil.copytree(previous_dir / "disclosure", dest / "disclosure", symlinks=True)
        def checkpoint():
            write_finding(dest, rec, crash, env)
            self.store.set_triage(fid, lg.name, rec["status"], rec)
        try:
            with self.store.working("evidence", "Preserve crash evidence for " + fid, finding=fid):
                afl = _save_crash_evidence(self.task, self.store, self.run_dir, lg, crashes, rec, dest, env, runner_image)
            checkpoint()
            with self.store.working("replay", "Replay the original crash for " + fid, finding=fid):
                output, code = reproduce(image=runner_image, build_out=dest / "runtime", binary=lg.binary,
                                         artifact=dest / "crash_input.bin", afl=afl, run_id=self.run_id,
                                         timeout_s=self._timeout(120), stopped=self.pool.stopped)
            (dest / "sanitizer.log").write_text(output)
            replayed = same_fault(crash, output, code, lg.names(), allow_unlocated=True)
            expected = crash
            if replayed and not crash.get("top_frames"):
                located = compute_signature(output, harness_names=lg.names(), exit_code=code,
                    jvm_fault_format=crash.get("jvm_fault_format", "fbv3-jvm-fault-v1"))
                expected = {**crash, "signature": located.key, "top_frames": list(located.frames)}
                if located.frames and located.key not in rec["signatures"]:
                    rec["signatures"].append(located.key)
            if replayed:
                path = list(dict.fromkeys(tuple(frame) for frame in
                    [*(expected.get("source_frames") or []), *source_frames(output, lg.names(),
                        jvm_fault_format=expected.get("jvm_fault_format", "fbv3-jvm-fault-v1"))]))
                expected = {**expected, "source_frames": [list(frame) for frame in path], "output_tail": output}
                rec["security_call_path"] = expected["source_frames"]
            incomplete = failure_reason(output, code) if not replayed else ""
            rec["replay"] = {"matched": replayed, "exit_code": code, "incomplete_reason": incomplete}
            rec["reason"] = "The original fault did not reproduce." if not replayed else "Production reproduction is not verified."
            if not replayed:
                rec["status"] = "needs_review" if incomplete else "not_reproduced"
                if incomplete:
                    rec["reason"] = "The original replay did not complete: " + incomplete + "."
                return rec
            checkpoint()
            state = ws.path("state") / f"{fid}.bin"
            shutil.copy2(dest / "crash_input.bin", state)
            replay_log = ws.path("state") / f"{fid}-sanitizer.log"
            atomic_text(replay_log, output)
            agent_crash = {key: value for key, value in expected.items() if key != "output_tail"}
            evidence = {"crash": agent_crash, "language": self.task.language, "input": ws.to_container(state), "source_commit": env.get("source_commit"),
                        "harness_files": ["/ws/harness/" + name for name in lg.harness_layout()],
                        "replay_output": output, "replay_log": ws.to_container(replay_log)}
            if expected.get("semantic_property"):
                from fbv3.jvm.properties import API_DIR, validate_binding
                property = validate_binding(expected["semantic_property"])
                api_source = dest / "runtime" / API_DIR / "PropertyChecks.java"
                if sha256(api_source) != property["api_source_sha256"]:
                    raise ConfigError("preserved JVM property checker source changed")
                visible_api = ws.path("harness") / API_DIR
                visible_api.mkdir(parents=True, exist_ok=True)
                shutil.copy2(api_source, visible_api / "PropertyChecks.java")
                evidence["property_api_source"] = "/ws/harness/" + API_DIR + "/PropertyChecks.java"
            if ws.path("state/jvm-runtime-dependencies.json").is_file():
                evidence["runtime_dependencies"] = "/ws/state/jvm-runtime-dependencies.json"
            if self.task.language in ("java", "jvm") and ws.path("state/jvm-runtime.json").is_file():
                evidence["jvm_runtime_manifest"] = "/ws/state/jvm-runtime.json"
            if previous_dir is not None:
                previous = _read(previous_dir / "triage.json")
                rec["previous_version"] = str(previous_dir.relative_to(self.run_dir))
                evidence["previous_analysis"] = previous.get("analysis") or {}
                previous_environment = previous.get("verification_environment") or {}
                if (previous.get("path_audit") and previous.get("input_sha256") == rec.get("input_sha256")
                        and env.get("source_sha256") and previous_environment.get("source_sha256") == env["source_sha256"]):
                    saved_audit = ws.path("state") / f"{fid}-previous-audit-{uuid.uuid4().hex[:8]}.json"
                    _json(saved_audit, {"source_sha256": env["source_sha256"], "input_sha256": rec["input_sha256"],
                                        "audit": previous["path_audit"]})
                    evidence["previous_path_audit_path"] = ws.to_container(saved_audit)
                reviewed_previous = previous_reviewed_reproducer(self.run_dir, previous_dir, fid,
                    rec.get("input_sha256", ""), env.get("source_sha256", ""), deadline=self.deadline)
                previous_bundle = reviewed_previous[0] if reviewed_previous else previous_dir / "reproducer"
                if (previous_bundle / "reproduce.sh").is_file():
                    saved = ws.path("state") / f"{fid}-previous-{uuid.uuid4().hex[:8]}"
                    snapshot_bundle(previous_bundle, saved)
                    evidence["previous_reproducer"] = ws.to_container(saved)
                    if reviewed_previous:
                        rec["previous_reproducer_origin"] = reviewed_previous[1]
                        evidence["previous_reproducer_origin"] = reviewed_previous[1]
            prior_sessions = previous_triage_sessions(self.store, ws, fid)
            if prior_sessions:
                evidence["previous_triage_sessions"] = prior_sessions
                if not evidence.get("previous_analysis"):
                    evidence["previous_analysis"] = next((item["submission"] for item in prior_sessions
                                                          if item["submission"]), {})
            if crash.get("vh_id"):
                evidence["hypothesis"] = self.store.get_vh(crash["vh_id"])
            cfg = self.task.triage
            proxy = upstream.proxy_path(self.task.project, cfg)
            contract = upstream.load_policy(proxy, self.source, self.task.project)
            policy_context = {"security_proxy": str(proxy),
                              "repository": contract.get("repository") or upstream.repository_name(self.source),
                              "existing_policy_rule_ids": [r.get("id", "") for r in contract["rules"] if isinstance(r, dict)]}
            _json(dest / "security_proxy.yaml", contract)
            evidence["upstream_feedback"] = upstream_feedback
            evidence["project_feedback"] = upstream.feedback_for(proxy)[-30:]
            evidence["security_proxy"] = {"active_rules": contract["active_rules"],
                                            "inactive_rules": contract["inactive_rules"]}
            audit_system, audit_prompt = prompts.crash_auditor(project=self.task.project, binary=lg.binary,
                evidence=_model_evidence(ws, fid, "path-audit", evidence))
            audit, audit_result = {}, None
            for audit_no in range(cfg.max_rounds):
                self._timeout(1)
                audit_result = self.pool.run("crash_auditor", scope="triage", system=audit_system, deadline=self.deadline,
                    task=audit_prompt, tools=prompts.ROLE_TOOLS["crash_auditor"],
                    session_root=ws.path("sessions"), subject=fid,
                    ctx={**policy_context, "container": ws.container, "ws_root": str(ws.root), "run_id": self.run_id,
                         "target_bin": "/ws/out/address/" + lg.binary, "harness_names": lg.names()})
                audit = _read(audit_result.out_dir / "path_audit.json") if audit_result.session_id else {}
                if audit.get("principles") or not audit_result.session_id or self.pool.stopped.is_set():
                    break
                audit_prompt += f"\nPrevious audit did not submit its result: {audit_result.final_text}. Call submit_path_audit."
            rec["path_audit"] = audit
            rec["audit_session_id"] = audit_result.session_id if audit_result else ""
            _json(dest / "path_audit.json", audit)
            rec["policy_proposals"] = upstream.propose_rules(proxy, self.task.project, self.source,
                                                              audit.get("policy_candidates") or [])
            policy_context["existing_policy_rule_ids"].extend(item["id"] for item in rec["policy_proposals"]
                                                             if item["status"] == "pending_review")
            if not audit_passed(audit):
                failures = [key for key, value in (audit.get("principles") or {}).items()
                            if isinstance(value, dict) and value.get("verdict") == "fail"]
                rec["status"] = "harness_issue" if failures else "needs_review"
                rec["reason"] = ("Crash-path audit failed " + ", ".join(failures) if failures
                                 else "The four-principles crash-path audit is incomplete.")
                return rec
            evidence["path_audit"] = audit
            checkpoint()
            replays, baseline = [], None
            for replay_no in range(1, cfg.replay_attempts + 1):
                with self.store.working("replay", f"Check stable replay {replay_no}/{cfg.replay_attempts} for {fid}", finding=fid):
                    replay_output, replay_code = reproduce(image=runner_image, build_out=dest / "runtime", binary=lg.binary,
                        artifact=dest / "crash_input.bin", afl=afl, run_id=self.run_id,
                        timeout_s=self._timeout(120), stopped=self.pool.stopped)
                replay_sig = compute_signature(replay_output, harness_names=lg.names(), exit_code=replay_code,
                    jvm_fault_format=expected.get("jvm_fault_format", "fbv3-jvm-fault-v1"))
                located = bool(replay_sig.frames) and same_fault(expected, replay_output, replay_code, lg.names())
                identity = replay_identity(replay_output, lg.names(), replay_code,
                    jvm_fault_format=expected.get("jvm_fault_format", "fbv3-jvm-fault-v1"))
                if baseline is None:
                    baseline = identity
                stable = bool(located and identity == baseline)
                log = dest / "replays" / f"{replay_no}.log"
                log.parent.mkdir(exist_ok=True)
                log.write_text(replay_output)
                replays.append({"attempt": replay_no, "matched": stable, "exit_code": replay_code,
                                "signature": replay_sig.key, "top_frames": list(replay_sig.frames)})
                incomplete = failure_reason(replay_output, replay_code) if not located else ""
                if incomplete:
                    replays[-1]["incomplete_reason"] = incomplete
                    rec["stable_replay"] = {"passed": False, "attempts": replays, "incomplete_reason": incomplete}
                    _json(dest / "replays/result.json", rec["stable_replay"])
                    rec["status"], rec["reason"] = "needs_review", "The stability replay did not complete: " + incomplete + "."
                    return rec
            rec["stable_replay"] = {"passed": all(r["matched"] for r in replays), "attempts": replays}
            _json(dest / "replays/result.json", rec["stable_replay"])
            if not rec["stable_replay"]["passed"]:
                rec["status"], rec["reason"] = "unstable", "The original input did not reproduce the same located fault on every replay."
                return rec
            evidence["stable_replay"] = rec["stable_replay"]
            checkpoint()
            repository = contract.get("repository") or upstream.repository_name(self.source)
            self._timeout(1)
            with self.store.working("upstream", "Check existing upstream reports for " + fid, finding=fid):
                lookup = (upstream.find_existing_issues(proxy, repository, expected, limit=cfg.upstream_lookup_limit,
                            cache_seconds=cfg.upstream_cache_seconds, deadline=self.deadline,
                            source=self.source if self.task.language in ("java", "jvm") else None) if cfg.upstream_lookup else
                          {"repository": repository, "queries": [], "candidates": [], "error": "", "disabled": True})
            rec["upstream_lookup"] = evidence["upstream_lookup"] = lookup
            _json(dest / "upstream_lookup.json", lookup)
            upstream_evidence = ws.path("state") / f"{fid}-upstream-{uuid.uuid4().hex[:8]}.json"
            _json(upstream_evidence, lookup)
            evidence["upstream_evidence_path"] = ws.to_container(upstream_evidence)
            checkpoint()
            model_evidence = _model_evidence(ws, fid, "triage", evidence,
                compact_fields=self.task.agents.roles["triager"].backend == "local")
            if model_evidence.get("format") in ("fbv3-triage-evidence-index-v1", "fbv3-triage-evidence-index-v2"):
                from fbv3.triage_context import retain as retain_context
                rec.setdefault("model_contexts", []).append(retain_context(ws, model_evidence, dest / "model-context"))
                checkpoint()
            system, prompt = prompts.triager(project=self.task.project, binary=lg.binary,
                evidence=model_evidence,
                compact_upstream=self.task.agents.roles["triager"].backend == "local")
            feedback, data, selected_result = "", {}, None
            for attempt_no in range(1, cfg.max_rounds + 1):
                self._timeout(1)
                result = self.pool.run("triager", scope="triage", system=system, task=prompt + feedback, deadline=self.deadline,
                    tools=prompts.ROLE_TOOLS["triager"], session_root=ws.path("sessions"), subject=fid,
                    ctx={**policy_context, "container": ws.container, "ws_root": str(ws.root), "run_id": self.run_id,
                         "target_bin": "/ws/out/address/" + lg.binary, "harness_names": lg.names(),
                         "repro_image": image, "repro_source": str(self.source), "repro_input": str(state),
                         "repro_expected": expected, "repro_timeout_s": self._timeout(cfg.reproduce_timeout_s),
                         "repro_runtime": str(lg.asan_out),
                         "repro_runtime_manifest": _read(self.run_dir / "lg" / lg.name / "jvm-runtime.json")
                             if self.task.language in ("java", "jvm") else {},
                         "repro_deadline": self.deadline,
                         "repro_memory_mb": cfg.memory_mb, "repro_cpus": cfg.cpus,
                         "security_rule_ids": [r["id"] for r in contract["active_rules"]],
                         "feedback_ids": [item["id"] for item in upstream_feedback],
                         "existing_issue_urls": [item["url"] for item in lookup["candidates"]]})
                submitted = _read(result.out_dir / "triage.json") if result.session_id else {}
                rid = submitted.get("reproduction_id", "")
                attempted = (_read(result.out_dir / "reproductions" / rid / "result.json")
                             if re.fullmatch(r"[0-9a-f]{32}", rid) else {})
                retained = retain_reproduction_attempts(result.out_dir, dest, rec, result.session_id) if result.session_id else 0
                if submitted:
                    data, selected_result = submitted, result
                    rec["analysis"], rec["session_id"] = data, result.session_id
                    rec["session_directory"] = str(result.out_dir.parent.relative_to(self.run_dir))
                    rec["basic_verified"] = bool(replayed and data.get("verdict") == "library_bug"
                        and audit_passed(audit) and rec["stable_replay"]["passed"]
                        and data.get("root_cause") and data.get("harness_review"))
                    if upstream_feedback:
                        resolution = upstream.evaluate_feedback(upstream_feedback, data.get("feedback_responses") or [])
                        rec["feedback_resolution"] = resolution
                        rec["feedback_pending"] = bool(resolution["unanswered"] or resolution["errors"])
                    existing = upstream.evaluate_existing_issues(lookup, data.get("existing_issues") or [])
                    if lookup.get("error"):
                        existing["lookup_error"] = lookup["error"]
                    rec["existing_issue_gate"] = existing
                    if existing["matched"] and rec.get("upstream_status") not in (
                            "accepted", "fixed", "duplicate", "not_security", "rejected"):
                        rec["upstream_status"] = "known_issue"
                    elif not existing["matched"] and rec.get("upstream_status") == "known_issue":
                        if upstream_feedback:
                            rec["upstream_status"] = upstream_feedback[-1]["decision"]
                        else:
                            rec.pop("upstream_status", None)
                    # Checkpoint before a retry can exhaust the remaining budget.
                    checkpoint()
                elif retained:
                    checkpoint()
                if submitted.get("verdict") == "harness_issue" or attempted.get("matched") or not result.session_id:
                    break
                previous_session = ws.to_container(result.out_dir.parent)
                feedback = (f"\n\nPrevious attempt {attempt_no} ({result.status}) did not submit a verified "
                            f"reproduction. Its files remain at {previous_session}; inspect its mcp_calls.jsonl "
                            "and copy useful files from its work directory into your own work/reproducer. "
                            "Call verify_reproducer('reproducer'), then submit_triage even if it fails.\n"
                            f"Previous answer: {result.final_text}\n"
                            f"Previous submission: {json.dumps(submitted)}\n")
            rec["policy_proposals"].extend(upstream.propose_rules(proxy, self.task.project, self.source,
                                                                  data.get("policy_candidates") or []))
            if data.get("verdict") == "harness_issue":
                rec["status"], rec["reason"] = "harness_issue", data.get("harness_review", "")
            rid = data.get("reproduction_id", "")
            if selected_result is not None and re.fullmatch(r"[0-9a-f]{32}", rid):
                attempt = selected_result.out_dir / "reproductions" / rid
                if (attempt / "bundle" / "reproduce.sh").is_file():
                    shutil.copytree(attempt / "bundle", dest / "reproducer", dirs_exist_ok=True)
                    with self.store.working("production", "Build and replay the production reproducer for " + fid, finding=fid):
                        verified = run_reproducer(image=image, source=self.source, artifact=dest / "crash_input.bin",
                            bundle=dest / "reproducer", out=dest / "production", expected=expected, run_id=self.run_id,
                            timeout_s=self._timeout(cfg.reproduce_timeout_s), memory_mb=cfg.memory_mb, cpus=cfg.cpus)
                    rec["production_replay"] = verified
                    self._production_script(dest, image)
                    checkpoint()
                    if verified["matched"] and rec["basic_verified"]:
                        review_bundle = ws.path("state") / f"{fid}-production-{uuid.uuid4().hex[:8]}"
                        shutil.copytree(dest / "reproducer", review_bundle)
                        fingerprint = bundle_fingerprint(review_bundle)
                        review_evidence = {"crash": agent_crash, "language": self.task.language, "bundle": ws.to_container(review_bundle),
                            "bundle_sha256": fingerprint, "replay": verified, "analysis": data,
                            "path_audit": audit, "source_commit": env.get("source_commit")}
                        review_model_evidence, review_receipt = _review_model_evidence(
                            ws, fid, "production-review", review_evidence, dest)
                        review_system, review_prompt = prompts.production_reviewer(
                            project=self.task.project, binary=lg.binary,
                            evidence=review_model_evidence)
                        review = {}
                        for review_no in range(cfg.max_rounds):
                            self._timeout(1)
                            reviewed = self.pool.run("production_reviewer", scope="triage", system=review_system, deadline=self.deadline,
                                task=review_prompt, tools=prompts.ROLE_TOOLS["production_reviewer"],
                                session_root=ws.path("sessions"), subject=fid,
                                ctx={"container": ws.container, "ws_root": str(ws.root), "run_id": self.run_id,
                                     "production_bundle": str(review_bundle), "review_evidence": review_receipt})
                            review = _read(reviewed.out_dir / "production_review.json") if reviewed.session_id else {}
                            if review.get("checks") or not reviewed.session_id or self.pool.stopped.is_set():
                                break
                            review_prompt += "\nThe previous review did not submit its result. Call submit_production_review."
                        if (bundle_fingerprint(review_bundle) != fingerprint
                                or not _review_evidence_unchanged(ws, review_receipt)):
                            review["error"] = "The review changed the submitted bundle or supplied evidence."
                            review["checks"] = {}
                        review["bundle_sha256"] = fingerprint
                        review["evidence_file"] = review_receipt
                        rec["production_review"] = review
                        rec["production_review_session_id"] = reviewed.session_id
                        _json(dest / "production_review.json", review)
                        rec["production_verified"] = production_review_passed(review)
                        if not rec["production_verified"]:
                            rec["reason"] = "The standalone production reproducer did not pass independent validity review."
            if rec["production_verified"]:
                checkpoint()
                impact_evidence = {**review_evidence, "production_review": review,
                    "security_proxy": evidence["security_proxy"], "upstream_feedback": upstream_feedback}
                impact_model_evidence, impact_receipt = _review_model_evidence(
                    ws, fid, "security-impact", impact_evidence, dest)
                impact_system, impact_prompt = prompts.security_reviewer(
                    project=self.task.project, binary=lg.binary,
                    evidence=impact_model_evidence)
                impact, impact_session = {}, None
                for impact_no in range(cfg.max_rounds):
                    self._timeout(1)
                    impact_session = self.pool.run("security_reviewer", scope="triage", system=impact_system,
                        task=impact_prompt, deadline=self.deadline, tools=prompts.ROLE_TOOLS["security_reviewer"],
                        session_root=ws.path("sessions"), subject=fid,
                        ctx={"container": ws.container, "ws_root": str(ws.root), "run_id": self.run_id,
                             "production_bundle": str(review_bundle), "review_evidence": impact_receipt})
                    impact = _read(impact_session.out_dir / "security_impact.json") if impact_session.session_id else {}
                    if impact.get("checks") or not impact_session.session_id or self.pool.stopped.is_set():
                        break
                    impact_prompt += "\nThe previous review did not submit its result. Call submit_security_impact."
                if (bundle_fingerprint(review_bundle) != fingerprint
                        or not _review_evidence_unchanged(ws, impact_receipt)):
                    impact["error"] = "The security review changed the submitted bundle or supplied evidence."
                    impact["checks"] = {}
                impact["bundle_sha256"] = fingerprint
                impact["evidence_file"] = impact_receipt
                impact["input_sha256"] = rec["input_sha256"]
                rec["security_impact"] = impact
                rec["security_review_session_id"] = impact_session.session_id if impact_session else ""
                _json(dest / "security_impact.json", impact)
                security = upstream.evaluate(contract, expected, data.get("security_assessment") or {}, impact)
                rec["security_gate"] = security
                existing = rec["existing_issue_gate"]
                rec["status"] = "confirmed" if security["decision"] == "in_scope" else security["decision"]
                rec["reason"] = security["reason"]
                if rec["status"] == "confirmed" and not security_impact_passed(impact):
                    rec["status"], rec["reason"] = "needs_review", "Independent security-impact review did not establish a feasible attacker-controlled consequence."
                if rec["status"] == "confirmed" and existing["unresolved"]:
                    rec["status"], rec["reason"] = "needs_review", "Potential upstream duplicates were not resolved."
                if rec["status"] == "confirmed" and not upstream.existing_issue_lookup_completed(lookup):
                    reason = lookup.get("error") or "a complete issue and pull-request search was not recorded"
                    rec["status"], rec["reason"] = "needs_review", "Existing upstream reports could not be checked: " + reason
                if rec["feedback_pending"]:
                    rec["status"], rec["reason"] = "needs_review", "The new analysis did not address the recorded upstream feedback."
                if rec["status"] != "confirmed":
                    return rec
                for prior in self.store.triages():
                    if prior.get("status") != "confirmed" or prior.get("id") == fid or not current_verification(prior):
                        continue
                    if same_defect(rec, prior):
                        rec["status"], rec["duplicate_of"] = "duplicate", prior["id"]
                        rec["reason"] = f"Independently reproduced; the same fault is recorded as {prior['id']}."
                        break
            elif (rec.get("production_replay") or {}).get("incomplete_reason"):
                rec["status"], rec["reason"] = "needs_review", "The production reproduction did not complete: " + rec["production_replay"]["incomplete_reason"] + "."
            elif data.get("production_exhausted") and rec.get("production_replay") and not rec["production_replay"].get("matched") and data.get("production_notes"):
                rec["status"], rec["reason"] = "harness_only", data["production_notes"]
            elif data.get("production_notes") and not rec.get("production_review"):
                rec["reason"] = data["production_notes"]
        except ProviderRefusal as exc:
            rec["status"], rec["reason"] = "needs_review", str(exc)
            rec["triage_state"], self.interrupted = "interrupted", True
            raise
        except (_BudgetExpired, BudgetExpired) as exc:
            rec["status"], rec["reason"] = "needs_review", str(exc)
            rec["triage_state"], self.interrupted = "interrupted", True
            logger.info("triage interrupted for %s: %s", fid, exc)
        except Exception as exc:  # noqa: BLE001 -- preserve the report even if one finding fails
            logger.exception("triage failed for %s", fid)
            rec["reason"] = f"{type(exc).__name__}: {exc}"
            rec["triage_state"], self.interrupted = "interrupted", True
        finally:
            if rec["triage_state"] == "running":
                rec["triage_state"] = "finished"
            from fbv3.disclosure import archive_superseded_verification
            archive_superseded_verification(rec, dest, env, previous=previous)
            write_finding(dest, rec, crash, env)
            record_drop(self.run_dir, rec, crash)
            self.store.set_triage(fid, lg.name, rec["status"], rec)
            journal.unlink(missing_ok=True)
            logger.info("triage %s: %s", fid, rec["status"])
        return rec

    def _production_script(self, dest: Path, image: str) -> None:
        cfg = self.task.triage
        script = ('#!/usr/bin/env bash\nset -euo pipefail\n'
                  + docker.BASH_BIND_MOUNT +
                  'here="$(cd -- "$(dirname -- "$0")" && pwd)"\n'
                  'work="$(mktemp -d "$here/reproduction.XXXXXX")"\n'
                  'tar -xzf "$here/../../environment/source.tar.gz" -C "$work"\n'
                  'mkdir "$work/build"\nname="fbv3-production-$$-$RANDOM"\n'
                  'trap \'docker rm -f -v "$name" >/dev/null 2>&1 || true\' EXIT\n'
                  f'timeout {cfg.reproduce_timeout_s} docker run --rm --name "$name" --entrypoint bash --network none '
                  + shlex.join(docker.resource_args(cfg.memory_mb, cfg.cpus)) + docker.portable_sanitizer_args(dest)
                  + ' --user "$(id -u):$(id -g)" -e HOME=/tmp '
                  + shlex.join(["-e", "FBV3_SOURCE=/source", "-e", "FBV3_INPUT=/input", "-e", "FBV3_BUNDLE=/reproducer",
                                "-e", "FBV3_OUTPUT=/work", "-e", f"ASAN_OPTIONS={ASAN_OPTIONS}", "-e", f"UBSAN_OPTIONS={UBSAN_OPTIONS}",
                                "-e", "MSAN_OPTIONS=halt_on_error=1:print_stats=0"])
                  + ' --mount "$(fbv3_mount "$work/src" /source ro)" --mount "$(fbv3_mount "$here/crash_input.bin" /input ro)" '
                  + ' --mount "$(fbv3_mount "$here/reproducer" /reproducer ro)" --mount "$(fbv3_mount "$work/build" /work)" -w /work '
                  + shlex.join([image, "/reproducer/reproduce.sh"]) + "\n")
        (dest / "reproduce.sh").write_text(script)
        (dest / "reproduce.sh").chmod(0o755)
