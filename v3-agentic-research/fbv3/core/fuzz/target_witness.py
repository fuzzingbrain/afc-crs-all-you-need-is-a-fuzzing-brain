"""Retain independently checkable evidence for one ordinary target execution."""

from __future__ import annotations

import hashlib
import json
import os
import re
import uuid
from pathlib import Path

from fbv3.common.time_limit import TimeLimitReached
from fbv3.core.fuzz.reach_witness import MAX_LOG, _directory, _regular_bytes, retain_text, stage_input
from fbv3.core.fuzz.replay_status import failure_reason
from fbv3.triage.triage import bundle_fingerprint, sha256

FORMAT = "fbv3-target-witness-v1"


def retain_mutation(root: Path, *, input_path: Path, manifest: dict, runtime: dict,
                    output: str, exit_code: int, crash_class: str, crashed: bool,
                    run_id: str = "", mutator_id: str = "") -> str:
    """Keep a worker replay only after its caller checks before/after identity."""
    from datetime import datetime, timezone
    if (not manifest.get("sanitizer_runtime_sha256")
            or runtime != {"binary_sha256":manifest.get("sanitizer_sha256"),
                           "runtime_sha256":manifest["sanitizer_runtime_sha256"]}):
        raise ValueError("mutation execution requires its complete recorded runtime")
    _, log_sha = retain_text(root, "logs", output)
    incomplete = "" if crashed else failure_reason(output, exit_code)
    witness = {"format":FORMAT, "timestamp":datetime.now(timezone.utc).isoformat(),
        "run_id":run_id, "session_id":"", "mutator_id":mutator_id,
        "source":{"source_content_sha256":manifest.get("source"),
                  "source_commit":manifest.get("source_commit", "")},
        "input_sha256":input_path.name, "input_size":input_path.stat().st_size,
        "binary":manifest.get("binary", ""), **runtime,
        "identity_unchanged":True, "execution_complete":not bool(incomplete),
        "incomplete_reason":incomplete, "exit_code":exit_code,
        "crash_class":crash_class, "crashed":crashed, "output_log_sha256":log_sha}
    _, identity = retain_text(root, "records", json.dumps(witness, indent=2, ensure_ascii=False) + "\n")
    read(root, identity, input_path=input_path, manifest=manifest)
    return identity


def read(root: Path, identity: str, *, input_path: Path, manifest: dict) -> dict:
    """Verify a cited execution against its measured input and target identity."""
    if not isinstance(identity, str) or not re.fullmatch(r"[0-9a-f]{64}", identity):
        raise ValueError("expected a full execution witness identity")
    record = root / "records" / (identity + ".json")
    if root.parent.is_symlink() or root.is_symlink() or record.parent.is_symlink():
        raise ValueError("saved execution witness was modified")
    data = _regular_bytes(record, MAX_LOG)
    if hashlib.sha256(data).hexdigest() != identity:
        raise ValueError("saved execution witness was modified")
    value = json.loads(data)
    if not isinstance(value, dict):
        raise ValueError("invalid execution witness")
    log_id = value.get("output_log_sha256", "")
    source = value.get("source") or {}
    if (value.get("format") != FORMAT or not isinstance(log_id, str) or not re.fullmatch(r"[0-9a-f]{64}", log_id)
            or value.get("input_sha256") != input_path.name or input_path.parent.is_symlink()
            or hashlib.sha256(_regular_bytes(input_path, 8 * 1024 * 1024)).hexdigest() != input_path.name
            or value.get("binary_sha256") != manifest.get("sanitizer_sha256")
            or not manifest.get("sanitizer_runtime_sha256")
            or value.get("runtime_sha256") != manifest["sanitizer_runtime_sha256"]
            or not isinstance(source, dict) or source.get("source_content_sha256") != manifest.get("source")):
        raise ValueError("saved execution witness belongs to different evidence")
    log = root / "logs" / (log_id + ".log")
    if log.parent.is_symlink() or hashlib.sha256(_regular_bytes(log, MAX_LOG)).hexdigest() != log_id:
        raise ValueError("saved execution log was modified")
    return value


def copy(source: Path, destination: Path, identity: str, *, input_path: Path, manifest: dict,
         deadline=None, stopped=None) -> dict:
    """Copy checked execution metadata and its complete log atomically."""
    from fbv3.core.context import copy_regular
    value = read(source, identity, input_path=input_path, manifest=manifest)
    for category, name in (("records", identity + ".json"), ("logs", value["output_log_sha256"] + ".log")):
        path = _directory(destination, category) / name
        if not path.exists():
            temporary = path.parent / (".copy-" + uuid.uuid4().hex)
            try:
                copy_regular(source / category / name, temporary, maximum=MAX_LOG, deadline=deadline, stopped=stopped)
                if sha256(temporary, deadline=deadline) != name.rsplit(".", 1)[0]:
                    raise ValueError("copied execution evidence was modified")
                try:
                    os.link(temporary, path)
                except FileExistsError:
                    pass
            finally:
                temporary.unlink(missing_ok=True)
        if path.is_symlink() or sha256(path, deadline=deadline) != name.rsplit(".", 1)[0]:
            raise ValueError("copied execution evidence was modified")
    return value


def run(server, original_path: str, *, detect_leaks: bool = False) -> dict:
    root = server._ws_root()
    deadline = server.CTX.get("session_deadline")
    saved, input_sha, input_size = stage_input(root, server._to_host(original_path),
                                               deadline=deadline, category="target-runs")
    path = server._to_container(saved)
    binary = server._target_bin()
    executable = server._to_host(binary)
    runtime = executable.parent
    files = {}
    runtime_sha = bundle_fingerprint(runtime, deadline=deadline, file_digests=files)
    binary_sha = files.get(executable.name) or sha256(executable, deadline=deadline)
    result = server._run_input(path, binary=binary, keep_crash=False, retain_output=True, detect_leaks=detect_leaks)
    output = result.pop("output")
    identity_error = ""
    try:
        after = {}
        unchanged = (not saved.is_symlink() and sha256(saved, deadline=deadline) == input_sha
                     and bundle_fingerprint(runtime, deadline=deadline, file_digests=after) == runtime_sha
                     and (after.get(executable.name) or sha256(executable, deadline=deadline)) == binary_sha)
    except TimeLimitReached:
        unchanged = False
        identity_error = "The session budget expired before the execution identity could be verified."
    except (OSError, ValueError):
        unchanged = False
    incomplete = ((identity_error or "The retained input or target runtime changed during execution.") if not unchanged else
                  "replay timed out" if result["timed_out"] else
                  "" if result["crashed"] else failure_reason(output, result["exit_code"]))
    if not unchanged:
        result.update(crashed=False)
        for key in ("crash_class", "signature", "where", "top_frames"):
            result.pop(key, None)
    elif result["crashed"]:
        server._keep_crashing_input(path, result["signature"])
    protected = root / "state/target-runs"
    log, log_sha = retain_text(protected, "logs", output)
    out = {"ok": not bool(incomplete), "input":path, "original_input":original_path,
           "input_sha256":input_sha, "input_size":input_size,
           "binary":binary, "binary_sha256":binary_sha,
           "runtime_directory":server._to_container(runtime), "runtime_sha256":runtime_sha,
           "identity_unchanged":unchanged, "execution_complete":not bool(incomplete),
           "incomplete_reason":incomplete, "output_log":server._to_container(log),
           "output_log_sha256":log_sha, **result}
    witness = {"format":FORMAT, "timestamp":server._now(),
               "run_id":server.CTX.get("run_id", ""), "session_id":server.CTX.get("session_id", ""),
               "source":server.CTX.get("source_identity") or {}, **out}
    record, record_sha = retain_text(protected, "records", json.dumps(witness, indent=2, ensure_ascii=False) + "\n")
    return {**out, "witness":server._to_container(record), "witness_sha256":record_sha}
