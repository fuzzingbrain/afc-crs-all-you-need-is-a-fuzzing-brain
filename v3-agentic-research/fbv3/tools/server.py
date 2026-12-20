"""MCP tool server for one agent session (stdio; the agent CLI launches it).

    <python> fbv3/tools/server.py --ctx <session_dir>/ctx.json

It runs on the host next to the CLI. Every command it runs for the agent --
``exec``, input generators, the fuzz target, gdb -- runs in the workspace
container, which sees only ``/ws`` and ``/src``. Builds run in the project's
builder image. Which tools a session gets is ``ctx["tools"]`` (set from its
role). Every call is appended to ``<session>/mcp_calls.jsonl`` before its
result is returned; what a session submits lands in ``<session>/out/`` and the
orchestrator reads it from there once the session ends.
"""

from __future__ import annotations

import argparse
import functools
import hashlib
import json
import math
import re
import shutil
import sys
import time
import uuid
from pathlib import Path
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from fbv3.fuzz import signature as sigmod  # noqa: E402
from fbv3.files import atomic_text  # noqa: E402
from fbv3.sandbox import docker  # noqa: E402

OUTPUT_CAP = 20000
SAN_MARKERS = ("ERROR: AddressSanitizer", "ERROR: MemorySanitizer", "WARNING: MemorySanitizer",
               "ERROR: LeakSanitizer", "runtime error:", "ERROR: libFuzzer: deadly signal",
               "SUMMARY: UndefinedBehaviorSanitizer", "ERROR: libFuzzer: out-of-memory")
RUN_ASAN = "detect_leaks=0:symbolize=1:abort_on_error=0:handle_abort=1:allocator_may_return_null=1"
GDB_ASAN = "abort_on_error=1:detect_leaks=0:symbolize=1"

CTX: dict[str, Any] = {}

ContextLocation = Annotated[str, Field(
    description="Exact target-source file:line only; put function names and explanatory prose in the description. Use query_call_graph to resolve a function.",
    examples=["src/parser.c:42"])]
ContextSeedHash = Annotated[str, Field(
    description="The full SHA-256 returned by read_seed_cov for this measured input.")]
ContextCitations = Annotated[list[str], Field(
    description="Checked source file:line or file:start-end citations. Generated input contracts may also cite /ws/harness/file:line.",
    examples=[["src/parser.c:40-48", "/ws/harness/driver.c:21"]])]


class ContextBranchGoal(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    function: str = Field(min_length=1, max_length=4096, description="Exact compiled function from target_branches.records.")
    start: list[Annotated[int, Field(ge=1)]] = Field(min_length=2, max_length=2)
    end: list[Annotated[int, Field(ge=1)]] = Field(min_length=2, max_length=2)
    side: Literal["true", "false"]
    file_id: int = Field(default=0, ge=0)
    expanded_file_id: int = Field(default=0, ge=0)


class JvmBranchGoal(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    kind: Literal["jvm_bytecode"]
    edge_id: str = Field(pattern=r"^[0-9a-f]{64}$", description="Exact id copied from measured JVM target_branches.records.")


class JvmCallObservation(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    trace_id: str = Field(pattern=r"^[0-9a-f]{64}$", description="Exact trace_id returned by trace_jvm_calls.")
    sequence: int = Field(ge=1, le=128, description="Sequence of an observed entry or normal return in that trace.")


class ConditionPathBase(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, str_strip_whitespace=True)
    description: str = Field(min_length=1, max_length=4096)
    citations: ContextCitations = Field(min_length=1, max_length=16)


ConditionTarget = Annotated[str, Field(min_length=3, max_length=4096, pattern=r"^[^\r\n]+:[1-9]\d*$",
    description="One exact target-source file:line inside the selected indexed function, such as src/parser.c:42. Put the logical predicate in condition.")]


class ConditionLeaf(ConditionPathBase):
    kind: Literal["leaf"]
    condition: str = Field(min_length=1, max_length=4096, description="Concrete sufficient input/state predicate, written in words or a source expression.")
    target: ConditionTarget


class ConditionCallee(ConditionPathBase):
    kind: Literal["callee"]
    condition: str = Field(min_length=1, max_length=4096, description="Concrete necessary predicate the callee must satisfy; this is separate from its source location.")
    target: ConditionTarget
    callee: str = Field(min_length=1, max_length=4096, description="Exact indexed callee name or JVM method descriptor.")
    callee_file: str = Field(min_length=1, max_length=4096, description="Exact callee source file returned by query_call_graph.")
    callsite: ConditionTarget


class ConditionBlocked(ConditionPathBase):
    kind: Literal["skip", "blocked"]


ConditionPath = Annotated[ConditionLeaf | ConditionCallee | ConditionBlocked, Field(discriminator="kind")]


class RuleAssessment(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, str_strip_whitespace=True)
    rule_id: str = Field(min_length=1)
    applies: bool | None
    evidence: str = Field(min_length=1)


class SecurityAssessment(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, str_strip_whitespace=True)
    attacker_controlled: bool | None
    evidence: str = Field(min_length=1)
    rules: list[RuleAssessment] = Field(default_factory=list)


class ExistingIssueAssessment(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, str_strip_whitespace=True)
    url: str = Field(min_length=1)
    same_defect: bool | None
    evidence: str = Field(min_length=1)


class FeedbackResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, str_strip_whitespace=True)
    feedback_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    response: str = Field(min_length=1)
    evidence: str = Field(min_length=1)


class ReviewCheck(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, str_strip_whitespace=True)
    verdict: Literal["pass", "fail", "unknown"]
    evidence: str = Field(min_length=1)
    citations: list[str]


class PathPrinciples(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    P1: ReviewCheck
    P2: ReviewCheck
    P3: ReviewCheck
    P4: ReviewCheck


class ProductionChecks(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    public_entry: ReviewCheck
    api_contract: ReviewCheck
    unchanged_target: ReviewCheck
    authentic_fault: ReviewCheck


class ImpactChecks(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    attacker_control: ReviewCheck
    production_path: ReviewCheck
    security_consequence: ReviewCheck
    feasibility: ReviewCheck


SourceCitation = Annotated[str, Field(pattern=r"^[^\r\n]+:[1-9]\d*(?:-[1-9]\d*)?$",
    description="Exact source file:line or file:start-end; no parenthetical explanation. Ranges are limited to 100 lines.")]


class JvmExpectedException(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, str_strip_whitespace=True)
    exception: str = Field(pattern=r"^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*$",
                           description="Specific exception class named by the public rejection contract.")
    reason: str = Field(min_length=1)
    citations: list[SourceCitation] = Field(min_length=1, max_length=128)


class JvmForbiddenBytes(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    kind: Literal["forbidden_bytes"]
    value_base64: str = Field(min_length=4, max_length=344, description="Canonical Base64 of 1..256 bytes forbidden by the public output contract.")
    ascii_case_insensitive: bool


class JvmIntegerRange(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    kind: Literal["integer_range"]
    minimum: int = Field(ge=-(1 << 63), le=(1 << 63) - 1)
    maximum: int = Field(ge=-(1 << 63), le=(1 << 63) - 1)


class JvmAllowedIntegers(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    kind: Literal["allowed_integers"]
    values: list[Annotated[int, Field(ge=-(1 << 63), le=(1 << 63) - 1)]] = Field(min_length=1, max_length=64)


class JvmSemanticProperty(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, str_strip_whitespace=True)
    id: str = Field(pattern=r"^[a-z][a-z0-9_]{0,63}$")
    description: str = Field(min_length=1, max_length=2048)
    citations: list[SourceCitation] = Field(min_length=1, max_length=16)
    check: Annotated[JvmForbiddenBytes | JvmIntegerRange | JvmAllowedIntegers, Field(discriminator="kind")]


class ProductionFileOracle(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    kind: Literal["file_created"]
    path: str = Field(min_length=1, description="Created file relative to FBV3_OUTPUT, outside allowed_directory.")
    allowed_directory: str = Field(min_length=1, description="Permitted application output directory relative to FBV3_OUTPUT.")
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$", description="SHA-256 of the expected file contents.")


class ProductionHttpOracle(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    kind: Literal["http_request"]
    port: int = Field(ge=1, le=65535, description="Loopback port from the original Jazzer SSRF diagnostic.")
    method: Literal["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]
    path: str = Field(min_length=1, max_length=8192, description="Exact HTTP request path, including any query.")


class ProductionCodeExecutionOracle(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    kind: Literal["code_execution_file"]
    path: str = Field(min_length=1, description="Fresh file created by the injected code, relative to FBV3_OUTPUT.")
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$", description="SHA-256 of the expected file contents.")


class ProductionPropertyOracle(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    kind: Literal["property_output"]
    property_id: str = Field(pattern=r"^[a-z][a-z0-9_]{0,63}$", description="The exact semantic property from the original JVM finding.")
    path: str = Field(min_length=1, description="Fresh file containing the actual public API output, relative to FBV3_OUTPUT.")
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$", description="SHA-256 of the exact observed output bytes.")


class ProgramComponent(BaseModel):
    model_config = ConfigDict(extra="allow", strict=True)
    name: str = Field(min_length=1)
    responsibility: str = Field(min_length=1)
    citations: list[SourceCitation] = Field(min_length=1)


class ProgramInputSurface(BaseModel):
    model_config = ConfigDict(extra="allow", strict=True)
    name: str = Field(min_length=1)
    input: str = Field(min_length=1)
    trust_boundary: str = Field(min_length=1)
    citations: list[SourceCitation] = Field(min_length=1)


class PublicEntryContract(BaseModel):
    model_config = ConfigDict(extra="allow", strict=True)
    description: str = Field(min_length=1)
    citations: list[SourceCitation] = Field(min_length=1)
    supported: bool = True


class PublicApiConstraint(BaseModel):
    model_config = ConfigDict(extra="allow", strict=True)
    constraint: str = Field(min_length=1)
    citations: list[SourceCitation] = Field(min_length=1)


class JvmEntrySetup(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    kind: Literal["default", "required", "requested", "static", "constructor"]
    receiver_call: str = Field(default="", max_length=4096, description="Exact constructor/factory JVM symbol producing the target receiver; use its declaring class and erased descriptor. Put earlier framework bootstrap in prerequisites. Empty only for a static API. Example: p.Parser.<init>()V")
    description: str = Field(min_length=1)
    citations: list[SourceCitation] = Field(min_length=1, max_length=16)


class JvmProcessingStep(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    method: str = Field(min_length=1, max_length=4096, description="Exact JVM method or constructor descriptor of a required source-project processing step.")
    description: str = Field(min_length=1, max_length=2048)
    citations: list[SourceCitation] = Field(min_length=1, max_length=16)


class ExistingFuzzerEvidence(BaseModel):
    model_config = ConfigDict(extra="allow", strict=True)
    citations: list[SourceCitation] = Field(min_length=1)
    path: str = ""
    coverage_notes: str = ""


class ExcludedProgramCandidate(BaseModel):
    model_config = ConfigDict(extra="allow", strict=True)
    function: str = Field(min_length=1)
    reason: str = Field(min_length=1)
    citations: list[SourceCitation] = Field(min_length=1)


class ProgramCandidate(BaseModel):
    model_config = ConfigDict(extra="allow", strict=True)
    function: str = Field(min_length=1, description="Unique exact source symbol; fully qualified class.method or class.<init>(...)V for Java. Do not repeat a function for different configurations.")
    description: str = Field(min_length=1)
    input: str = Field(min_length=1)
    call_path: str | list[str]
    logic_core: list[str] = Field(default_factory=list, max_length=32)
    prerequisites: str = Field(min_length=1)
    selection_reason: str = Field(min_length=1)
    citations: list[SourceCitation] = Field(min_length=1)
    public_contract: PublicEntryContract
    api_constraints: list[PublicApiConstraint] = Field(default_factory=list, max_length=12)
    jvm_entry_setup: JvmEntrySetup | None = None
    jvm_processing_chain: list[JvmProcessingStep] | None = Field(default=None, max_length=16)


class ProgramAnalysisSubmission(BaseModel):
    model_config = ConfigDict(extra="allow", strict=True)
    overview: str = Field(min_length=1)
    build_notes: str = Field(min_length=1)
    components: list[ProgramComponent] = Field(min_length=1)
    input_surfaces: list[ProgramInputSurface] = Field(min_length=1)
    candidates: list[ProgramCandidate] = Field(min_length=1, description="Ranked entries. The field name is candidates.")
    existing_fuzzers: list[ExistingFuzzerEvidence] = Field(default_factory=list)
    excluded_candidates: list[ExcludedProgramCandidate] = Field(default_factory=list)


class LogicGroupSubmission(BaseModel):
    model_config = ConfigDict(extra="allow", strict=True)
    name: str = Field(min_length=1, description="Short phrase describing the functionality, e.g. 'MVG vector drawing command parsing'; not a function name.")
    entry_functions: list[str] = Field(min_length=1, max_length=16, description="Functions the harness calls directly, together, with the input. C/C++: the exact function name; JVM: package.Class.method with its JVM descriptor.")
    core_functions: list[str] = Field(default_factory=list, max_length=32, description="Functions that carry out this logic, including any setup they need; same spelling as entry_functions.")
    description: str = Field(min_length=1, description="Why this logic may be dangerous and why it was chosen.")
    related_file_paths: dict[str, str] = Field(min_length=1, max_length=32, description="/src-relative path -> one-sentence role of that file in this logic.")


# -- plumbing -------------------------------------------------------------------------


def _sdir() -> Path:
    return Path(CTX["session_dir"])


def _out() -> Path:
    p = _sdir() / "out"
    p.mkdir(parents=True, exist_ok=True)
    return p


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _append(path: Path, rec: dict, *, durable: bool = False) -> None:
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, default=lambda value: value.model_dump(mode="json", exclude_unset=True)
                            if isinstance(value, BaseModel) else str(value)) + "\n")
        if durable:
            import os
            fh.flush()
            os.fsync(fh.fileno())
    if durable:
        from fbv3.files import _sync_directory
        _sync_directory(path.parent)


def _with_remaining_time(result):
    deadline = CTX.get("session_deadline")
    if not isinstance(result, dict) or not isinstance(deadline, (int, float)) or not math.isfinite(deadline):
        return result
    return {**result, "session_seconds_remaining": max(0, int(deadline - time.monotonic()))}


def recorded(fn):
    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        started = time.monotonic()
        activity = {"tool": fn.__name__, "state": "running", "started_at": time.time()}
        if fn.__name__ == "exec":
            from fbv3.activity import command_kind
            kind = command_kind(kwargs.get("command", args[0] if args else ""))
            if kind:
                activity["command_kind"] = kind
        activity_path = _sdir() / "activity" / (uuid.uuid4().hex + ".json")
        def publish_activity(value):
            from fbv3.files import atomic_text
            try:
                atomic_text(activity_path, json.dumps(value) + "\n")
                atomic_text(_sdir() / "activity.json", json.dumps(value) + "\n")
            except OSError:
                pass  # A status display must not change the tool's outcome.
        publish_activity(activity)
        rec = {"ts": _now(), "tool": fn.__name__, "args": kwargs or list(args)}
        try:
            result = _with_remaining_time(fn(*args, **kwargs))
            rec["result"] = result
            return result
        except Exception as exc:  # noqa: BLE001 -- reported to the agent and logged
            rec["error"] = f"{type(exc).__name__}: {exc}"
            rec["result"] = _with_remaining_time({"ok": False, "error": rec["error"]})
            return rec["result"]
        finally:
            rec["duration_s"] = round(time.monotonic() - started, 3)
            _append(_sdir() / "mcp_calls.jsonl", rec)
            publish_activity({**activity, "state": "failed" if "error" in rec else "completed",
                              "updated_at": time.time(), "elapsed_seconds": rec["duration_s"]})
            try:
                activity_path.unlink(missing_ok=True)
            except OSError:
                pass

    return wrapper


def _workdir() -> str:
    return "/ws/sessions/" + _sdir().name + "/work"


def _env_run() -> dict:
    env = {"ASAN_OPTIONS": RUN_ASAN, "UBSAN_OPTIONS": "print_stacktrace=1:halt_on_error=1",
           "MSAN_OPTIONS": "halt_on_error=1:print_stats=0"}
    if (_ws_root() / "out" / "llvm" / "llvm-symbolizer").is_file():
        env["ASAN_SYMBOLIZER_PATH"] = env["MSAN_SYMBOLIZER_PATH"] = "/ws/out/llvm/llvm-symbolizer"
    return env


def _tool_timeout(limit: int) -> int:
    deadline = CTX.get("session_deadline")
    remaining = int(float(deadline) - time.monotonic()) if deadline is not None else limit
    if remaining < 1:
        raise TimeoutError("agent session budget exhausted")
    return min(limit, remaining)


def _dexec(argv: list[str], *, timeout: int, env: dict | None = None, workdir: str = "", stdin: bytes | None = None) -> dict:
    timeout = _tool_timeout(timeout)
    cmd = ["docker", "exec", *(["-i"] if stdin is not None else []), "-u", docker.uid_gid(), "-w", workdir or _workdir()]
    for k, v in (env or {}).items():
        cmd += ["-e", f"{k}={v}"]
    cmd += [CTX["container"], "timeout", "--kill-after=2s", f"{max(1, timeout - 3)}s", *argv]
    t = time.monotonic()
    proc = docker.run(cmd, timeout=timeout, **({"input": stdin} if stdin is not None else {}))
    return {"exit_code": proc.returncode, "timed_out": proc.returncode == 124,
            "stdout": proc.stdout.decode("utf-8", "replace"), "stderr": proc.stderr.decode("utf-8", "replace"),
            "duration_s": round(time.monotonic() - t, 2)}


def _tail(text: str, cap: int = OUTPUT_CAP) -> str:
    return text if len(text) <= cap else f"[... {len(text) - cap} chars cut ...]\n" + text[-cap:]


def _ws_root() -> Path:
    return Path(CTX["ws_root"])


def _to_host(cpath: str) -> Path:
    from fbv3.sandbox.workspace import container_to_host
    return container_to_host(_ws_root(), cpath)


def _to_container(host: Path) -> str:
    return "/ws/" + str(Path(host).resolve().relative_to(_ws_root().resolve()))


def _workspace_path(path: Path) -> Path:
    value = Path(path).resolve()
    if not value.is_relative_to(_ws_root().resolve()):
        raise ValueError("artifact path leaves the workspace")
    return value


def _write_generated(path: Path, data: bytes, *, staging_dir: Path | None = None) -> bool:
    """Publish immutable generated input bytes without following an old link."""
    path = Path(path)
    _workspace_path(path)
    if path.is_symlink():
        raise ValueError("generated input destination is a symlink")
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        from fbv3.files import atomic_create_bytes
        atomic_create_bytes(path, data, staging_dir=staging_dir)
        return True
    except FileExistsError:
        if path.is_symlink() or not path.is_file() or path.read_bytes() != data:
            raise ValueError("generated input destination already has different content") from None
        return False


def _read_generated(path: Path) -> bytes:
    import os
    import stat
    _workspace_path(path)
    if path.is_symlink():
        raise ValueError("generated input is a symlink")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > 8 * 1024 * 1024:
            raise ValueError("generated input is not a bounded regular file")
        data = stream.read(8 * 1024 * 1024 + 1)
    if len(data) > 8 * 1024 * 1024:
        raise ValueError("generated input grew beyond its size limit")
    return data


def _materialize(code: str, count: int, label: str) -> tuple[list[Path], str]:
    work = _workspace_path(_sdir() / "work" / "generated" / f"{label}-{uuid.uuid4().hex[:8]}")
    work.mkdir(parents=True, exist_ok=False)
    with (work / "generator.py").open("x", encoding="utf-8") as stream:
        stream.write(code)
    res = _dexec(["python3", "/opt/fbv3/gen_runner.py", _to_container(work / "generator.py"), str(count),
                  _to_container(work)], timeout=120)
    try:
        report = json.loads(res["stdout"].strip().splitlines()[-1])
    except (ValueError, IndexError):
        return [], f"generator runner failed (exit {res['exit_code']}): {_tail(res['stderr'] + res['stdout'], 3000)}"
    files = []
    for item in report.get("inputs", []):
        candidate = work / Path(item["path"]).name
        if (candidate.is_symlink() or not candidate.resolve().is_relative_to(work)
                or not candidate.is_file() or candidate.stat().st_size > 8 * 1024 * 1024):
            return [], "generator reported an unsafe or oversized input file"
        files.append(candidate)
    msg = "\n".join(x for x in (report.get("error", ""), report.get("warning", "")) if x)
    return files, msg


def _target_bin() -> str:
    """The fuzz target this session runs inputs on (container path)."""
    if CTX.get("target_bin"):
        return CTX["target_bin"]
    last = _last_build()
    if last and last.get("ok"):
        return last["binary_container"]
    raise RuntimeError("there is no built fuzz target yet: call build_harness first")


def _single_input_argv(binary: str, cinput: str, timeout: int = 0) -> list[str]:
    from fbv3.fuzz.fuzzer import is_afl_target
    host = _to_host(binary)
    if is_afl_target(host.parent, host.name):
        # AFL's standalone driver uses the one-file argument form. Passing
        # libFuzzer options can enter its persistent stdin loop instead.
        return [binary, cinput]
    return [binary, "-runs=1", *([f"-timeout={max(5, timeout - 10)}"] if timeout else []), cinput]


def _run_input(cinput: str, binary: str | None = None, timeout: int = 0, *,
               keep_crash: bool = True, retain_output: bool = False) -> dict:
    timeout = timeout or int(CTX.get("run_timeout_s", 60))
    res = _dexec(_single_input_argv(binary or _target_bin(), cinput, timeout),
                 timeout=timeout, env=_env_run())
    output = res["stderr"] + res["stdout"]
    # A fatal signal counts even with nothing printed: a stack overflow that
    # faults inside the sanitizer runtime kills the process before any handler
    # can write a report, and reporting that input as "did not crash" sends the
    # agent looking for a bug it has already triggered.
    signal_only = "" if any(m in output for m in SAN_MARKERS) else sigmod.signal_class(res["exit_code"])
    crashed = bool(signal_only) or (res["exit_code"] != 0 and any(m in output for m in SAN_MARKERS))
    out = {"crashed": crashed, "exit_code": res["exit_code"], "timed_out": res["timed_out"],
           "output_tail": _tail(output, 6000)}
    if signal_only:
        out["note"] = (f"the process died on a fatal signal (exit {res['exit_code']}) without printing a "
                       "sanitizer report, which is what a stack overflow does when the fault lands inside "
                       "the sanitizer's own code. It is a crash; there is no stack trace to read.")
    if crashed:
        sig = sigmod.compute_signature(output, harness_names=CTX.get("harness_names") or [],
                                       exit_code=res["exit_code"])
        out.update(crash_class=sig.crash_class, signature=sig.short, where=sig.describe(),
                   top_frames=[list(f) for f in sig.frames[:5]])
        if keep_crash:
            _keep_crashing_input(cinput, sig.short)
    if retain_output:
        out["output"] = output
    return out


def _keep_crashing_input(cinput: str, signature: str) -> None:
    """Keep an input that made the target report, wherever it was found.

    Any role can stumble on a crash while reading or probing. The session's
    scratch space is thrown away, so the input is copied where the
    orchestrator looks for it and can reproduce it itself.
    """
    try:
        src = _to_host(cinput)
        if not src.is_file():
            return
        keep = _out() / "crashing"
        keep.mkdir(parents=True, exist_ok=True)
        dst = keep / f"{signature or 'unknown'}-{hashlib.sha1(src.read_bytes()).hexdigest()[:12]}.bin"
        if not dst.exists():
            shutil.copyfile(src, dst)
    except (OSError, ValueError):
        pass


def _resolve_input(input_path: str, generator_code: str, label: str) -> tuple[str, str]:
    if generator_code:
        files, err = _materialize(generator_code, 1, label)
        if not files:
            return "", err or "the generator produced no input"
        return _to_container(files[0]), ""
    if not input_path:
        return "", "give input_path (a file under /ws) or generator_code (def generate(n) -> bytes)"
    if not _to_host(input_path).is_file():
        return "", f"{input_path} does not exist"
    return input_path, ""


# -- every role ------------------------------------------------------------------------


@recorded
def exec(command: str, timeout_s: int = 120) -> dict:  # noqa: A001 -- the tool is called exec
    """Run a shell command (bash -lc) in the workspace container; cwd is your session work dir.

    The container sees /ws (this workspace) and /src (the project source, read-only). Use it to read
    code (rg, sed -n, grep), inspect binaries, run python3, gdb, llvm-cov. No network. Output is capped
    at 20k characters.
    """
    timeout_s = max(1, min(int(timeout_s), 900))
    res = _dexec(["bash", "-lc", command], timeout=timeout_s + 5)
    return {"exit_code": res["exit_code"], "timed_out": res["timed_out"],
            "stdout": _tail(res["stdout"]), "stderr": _tail(res["stderr"], 6000)}


@recorded
def run_target(input_path: str = "", generator_code: str = "") -> dict:
    """Run the fuzz target once on one input and report whether a sanitizer fired.

    Give input_path (a file under /ws, e.g. one you wrote in your work dir) or generator_code
    defining `def generate(n: int) -> bytes` (called with n=1). The result binds
    the retained read-only input, full output log and target runtime by SHA-256.
    An incomplete execution cannot establish a clean negative result.
    """
    path, err = _resolve_input(input_path, generator_code, "run")
    if err:
        return {"ok": False, "error": err}
    from fbv3.fuzz.target_witness import run
    result = run(sys.modules[__name__], path)
    if CTX.get("role") == "poc" and result.get("execution_complete"):
        _promote_attempt(result, _to_host(result["input"]), result["input_sha256"])
    return result


def _debugger_fallback(argv: list[str], *, timeout: int) -> dict:
    """Use the already-built analysis image when a project builder omits gdb."""
    from fbv3.sandbox.image import TAG
    timeout = _tool_timeout(timeout)
    root = _ws_root()
    command = ["docker", "run", "--rm", "--pull", "never", "--network", "none", "--entrypoint", "",
        "--user", docker.uid_gid(), "-e", "HOME=/tmp", "-e", "LC_ALL=C", "-e", "ASAN_OPTIONS=" + GDB_ASAN,
        *docker.label_args(CTX.get("run_id", ""), "debugger", CTX.get("session_id", "")),
        *docker.resource_args(int(CTX.get("probe_memory_mb", 1024)), float(CTX.get("probe_cpus", 1)),
                              int(CTX.get("probe_pids", 512))),
        "--cap-add", "SYS_PTRACE", "--security-opt", "seccomp=unconfined",
        *docker.bind_mount(root, "/ws"), *docker.bind_mount(root / "src", "/src", "ro")]
    for protected in ("src", "out", "harness", "state", "crashes"):
        command += docker.bind_mount(root / protected, "/ws/" + protected, "ro")
    command += ["-w", _workdir(), TAG, "timeout", "--kill-after=2s", f"{max(1, timeout - 3)}s", *argv]
    started = time.monotonic()
    result = docker.run_container(command, timeout=timeout)
    return {"exit_code": result.returncode, "timed_out": result.returncode == 124,
            "stdout": result.stdout.decode("utf-8", "replace"), "stderr": result.stderr.decode("utf-8", "replace"),
            "duration_s": round(time.monotonic() - started, 2)}


@recorded
def reach_probe(target: str, input_path: str = "", generator_code: str = "") -> dict:
    """Does this input reach `target` (a function name or file:line)? Runs the fuzz target under gdb with a
    breakpoint there and returns whether it was hit, the backtrace and arguments at the hit; then runs it
    normally and reports whether a sanitizer fired. Give input_path or generator_code (`generate(n)`)."""
    path, err = _resolve_input(input_path, generator_code, "probe")
    if err:
        return {"ok": False, "error": err}
    binary = _target_bin()
    from fbv3.fuzz.reach_witness import FORMAT as WITNESS_FORMAT, retain_text, stage_input
    from fbv3.triage import bundle_fingerprint, sha256
    original_path = path
    saved, input_sha, input_size = stage_input(_ws_root(), _to_host(path), deadline=CTX.get("session_deadline"))
    path = _to_container(saved)
    binary_sha = sha256(_to_host(binary), deadline=CTX.get("session_deadline"))
    runtime = _to_host(binary).parent
    runtime_sha = bundle_fingerprint(runtime, deadline=CTX.get("session_deadline"))
    # A large C++ target with full debug info takes a while just to load in gdb.
    probe_timeout = max(1, int(CTX.get("probe_timeout_s", 240)))
    deadline = time.monotonic() + probe_timeout
    argv = ["gdb", "-q", "-batch", "-nx", "-ex", "set pagination off", "-ex", "set breakpoint pending on",
            "-ex", f"break {target}", "-ex", "run", "-ex", "bt 25", "-ex", "info args",
            "--args", *_single_input_argv(binary, path)]
    gdb = _dexec(argv, timeout=probe_timeout, env={"ASAN_OPTIONS": GDB_ASAN, "LC_ALL": "C"})
    initial = gdb["stdout"] + gdb["stderr"]
    fallback = gdb["exit_code"] in (126, 127) and "gdb" in initial.lower() and any(
        marker in initial.lower() for marker in ("not found", "no such file", "permission denied"))
    if fallback:
        try:
            gdb = _debugger_fallback(argv, timeout=max(1, int(deadline - time.monotonic())))
        except TimeoutError:
            gdb = {"exit_code": 124, "timed_out": True, "stdout": "",
                   "stderr": "The agent session budget was exhausted before the debugger fallback."}
    text = gdb["stdout"] + gdb["stderr"]
    hit = re.search(r"Breakpoint 1(?:\.\d+)?, ", text)
    reached = bool(hit)
    breakpoint_set = reached or bool(re.search(r"Breakpoint 1 at ", text))
    ended = bool(re.search(r"exited normally|exited with code |Program terminated with signal", text))
    inconclusive = not reached and (gdb["timed_out"] or not breakpoint_set or not ended)
    from fbv3.files import atomic_create_text
    log_path = _out() / "reach-probes" / (uuid.uuid4().hex + ".log")
    atomic_create_text(log_path, ("Workspace debugger:\n" + initial + "\nFallback debugger:\n" if fallback else "") + text)
    out = {"ok": True, "input": path, "original_input":original_path, "input_sha256":input_sha,
           "input_size":input_size, "binary":binary, "binary_sha256":binary_sha,
           "runtime_directory":_to_container(runtime), "runtime_sha256":runtime_sha,
           "target": target, "reached": reached,
           "reachability": "reached" if reached else "inconclusive" if inconclusive else "not_reached",
           "inconclusive": inconclusive, "breakpoint_set": breakpoint_set,
           "debugger": "fallback" if fallback else "workspace", "debugger_exit_code": gdb["exit_code"],
           "hit": text[hit.start():][:5000] if hit else "", "gdb_log": _to_container(log_path),
           "gdb_tail": "" if reached else _tail(text, 2500)}
    if gdb["timed_out"] and not reached:
        # Do not let a slow probe read as "the input does not get there".
        out["timed_out"] = True
        out["note"] = (f"gdb did not finish within {probe_timeout}s, so this says nothing about whether the "
                       "input reaches the target; try a smaller input or a breakpoint closer to the entry")
    elif inconclusive:
        out["note"] = ("The debugger did not establish both a resolved breakpoint and a completed target execution; "
                       "this does not show that the input misses the target. Inspect gdb_log or use coverage evidence.")
    def same_files():
        try:
            return (not saved.is_symlink() and sha256(saved) == input_sha
                    and sha256(_to_host(binary)) == binary_sha and bundle_fingerprint(runtime) == runtime_sha)
        except (OSError, ValueError):
            return False
    run = None
    if same_files():
        try:
            run = _run_input(path, binary=binary)
            out.update({f"run_{k}": v for k, v in run.items()})
        except TimeoutError:
            out["run_skipped"] = "The agent session budget was exhausted after the debugger probe."
    else:
        out["run_skipped"] = "The retained input or target runtime changed during the debugger probe."
    # The target sees /ws/state read-only. Also reject host-side changes before
    # retaining an observation that another session might use as evidence.
    unchanged = same_files()
    out["identity_unchanged"] = unchanged
    if not unchanged:
        out.update(ok=False, reached=False, reachability="inconclusive", inconclusive=True,
                   error="The retained input or target runtime changed during the debugger probe.")
    out["gdb_log_sha256"] = sha256(log_path)
    protected = _ws_root() / "state/reach-probes"
    protected_log, log_sha = retain_text(protected, "logs", log_path.read_text(encoding="utf-8"))
    out.update(gdb_log=_to_container(protected_log), gdb_log_sha256=log_sha)
    witness = {"format":WITNESS_FORMAT, "timestamp":_now(),
               "run_id":CTX.get("run_id", ""), "session_id":CTX.get("session_id", ""),
               "source":CTX.get("source_identity") or {}, "identity_unchanged":unchanged,
               **out}
    witness_text = json.dumps(witness, indent=2, ensure_ascii=False) + "\n"
    witness_path, witness_sha = retain_text(protected, "records", witness_text)
    atomic_create_text(log_path.with_suffix(".json"), witness_text)
    out.update(witness=_to_container(witness_path), witness_sha256=witness_sha)
    if CTX.get("role") == "poc" and unchanged and run:
        _promote_attempt(run, saved, input_sha)
        out.update({f"run_{k}": v for k, v in run.items() if k.startswith("seed_")})
    return out


# -- seeds -------------------------------------------------------------------------------

@recorded
def read_seed_cov(target: ContextLocation = "", input_path: str = "", max_seeds: int = 5, include_features: bool = False,
                  call_path: list[ContextLocation] | None = None) -> dict:
    """Read measured seed coverage and its LLVM export. Query source file:line for exact branch counts and available source expressions, or measure a /ws input. Supply target and a candidate source file:line call_path to rank recent inputs by measured progress toward an uncovered target. Call order and conditions remain unproven."""
    if CTX.get("language") in ("java", "jvm") and CTX.get("jvm"):
        from fbv3.jvm import guidance as context_guidance
    else:
        from fbv3.tools import context_guidance
    result = context_guidance.read_seed_cov(sys.modules[__name__], target, input_path, max_seeds, include_features, call_path)
    if input_path and CTX.get("condition_task_id") and result.get("seeds"):
        from fbv3.tools.condition_guidance import observe_assigned_seed
        observation = observe_assigned_seed(sys.modules[__name__], result["seeds"][0]["sha256"])
        if observation is not None:
            result["condition_observation"] = observation
    return result


@recorded
def submit_context(target: ContextLocation, condition: str, description: str, seed_sha256: ContextSeedHash,
                   call_path: list[ContextLocation], citations: ContextCitations,
                   kind: Literal["sink", "path", "key_condition"] = "key_condition",
                   parent_context_id: str = "", branch_goal: ContextBranchGoal | JvmBranchGoal | None = None,
                   jvm_call: JvmCallObservation | None = None) -> dict:
    """Record a source-cited blocker using read_seed_cov's measured sha256. Target and path steps use source file:line. Optional branch_goal copies a measured LLVM identity plus true/false side, or {kind: jvm_bytecode, edge_id: exact JVM edge id}. JVM contexts may bind an observed normal return using jvm_call={trace_id,sequence}; it must use the same measured input. Citations may also include checked /ws/harness/file:line. Source conditions remain unproven."""
    extra = {}
    if CTX.get("language") in ("java", "jvm") and CTX.get("jvm"):
        from fbv3.jvm import guidance as context_guidance
    else:
        from fbv3.tools import context_guidance
        if jvm_call is not None:
            raise ValueError("JVM call observations require a JVM context")
    if jvm_call is not None:
        if isinstance(jvm_call, BaseModel):
            jvm_call = jvm_call.model_dump()
        extra["jvm_call"] = JvmCallObservation.model_validate(jvm_call).model_dump()
    if branch_goal is not None:
        if isinstance(branch_goal, BaseModel):
            branch_goal = branch_goal.model_dump()
        branch_goal = (JvmBranchGoal if branch_goal.get("kind") == "jvm_bytecode" else ContextBranchGoal).model_validate(branch_goal).model_dump()
    return context_guidance.submit_context(sys.modules[__name__], target, condition, description,
                                           seed_sha256, call_path, citations, kind, parent_context_id,
                                           branch_goal, **extra)


@recorded
def submit_mutator(context_id: str, code: str, dataflow_trace: Annotated[list[dict], Field(
        description="Each step must contain function, variable, source, and citation strings. Trace controlling bytes from the reviewed harness into the target condition.",
        examples=[[{"function":"LLVMFuzzerTestOneInput", "variable":"data", "source":"JSON bytes after the four-byte control header",
                    "citation":"/ws/harness/driver.c:21"}]])], replaces_mutator_id: str = "") -> dict:
    """Check mutate(seed: bytes) -> bytes on the context's measured input, then submit it. Fix execution errors and resubmit. Set replaces_mutator_id when correcting a saved script for the same context. Trace steps need function, variable, source, citation (source file:line or /ws/harness/file:line)."""
    if CTX.get("language") in ("java", "jvm") and CTX.get("jvm"):
        from fbv3.jvm import guidance as context_guidance
    else:
        from fbv3.tools import context_guidance
    return context_guidance.submit_mutator(sys.modules[__name__], context_id, code, dataflow_trace, replaces_mutator_id)


@recorded
def report_attempt(target: ContextLocation, seed_sha256: ContextSeedHash, observation: str,
                   call_path: list[ContextLocation], citations: ContextCitations,
                   context_id: str = "", reach_witnesses: list[str] | None = None,
                   execution_witnesses: list[str] | None = None) -> dict:
    """Retain a source-cited exploration attempt against a measured seed. Optional reach_witnesses and execution_witnesses are exact hashes returned by reach_probe and run_target. Coverage does not prove a condition or call order."""
    from fbv3.tools import context_guidance
    return context_guidance.report_attempt(sys.modules[__name__], target, seed_sha256, observation,
                                           call_path, citations, context_id, reach_witnesses, execution_witnesses)


@recorded
def guidance_status(attempt_id: str = "", context_id: str = "", mutator_id: str = "") -> dict:
    """Read measured gains and retained contexts. Select one attempt_id, context_id or mutator_id for its evidence; mutator details include bounded previews and paths to the complete checked script and definition."""
    if CTX.get("language") in ("java", "jvm") and CTX.get("jvm"):
        from fbv3.jvm import guidance as context_guidance
    else:
        from fbv3.tools import context_guidance
    return context_guidance.guidance_status(sys.modules[__name__], attempt_id, context_id, mutator_id)


@recorded
def query_call_graph(function: str, source_file: str = "", depth: int = 2, direction: str = "callees") -> dict:
    """Explore source-cited candidate callees, callers, or both among indexed functions. Runtime reachability is reported separately."""
    if CTX.get("language") in ("java", "jvm") and CTX.get("jvm"):
        from fbv3.jvm.call_graph import query_context
        return query_context(sys.modules[__name__], function, source_file, depth, direction)
    from fbv3.tools import context_guidance
    return context_guidance.query_call_graph(sys.modules[__name__], function, source_file, depth, direction)


@recorded
def queue_condition(context_id: str, function: str, source_file: str = "") -> dict:
    """Queue recursive analysis of a saved measured context in one indexed function. Use the exact function name/descriptor returned by query_call_graph. Work is bounded, persistent, and independently measured."""
    from fbv3.tools import condition_guidance
    return condition_guidance.queue_condition(sys.modules[__name__], context_id, function, source_file)


@recorded
def submit_condition_analysis(task_id: str, paths: list[ConditionPath]) -> dict:
    """Complete the assigned condition-analysis task. Classify source-cited paths as leaf, callee, skip, or blocked. A leaf needs target and a locally testable condition. A callee also needs its exact indexed name, source file, and checked callsite. Child work remains unproven until independently measured."""
    from fbv3.tools import condition_guidance
    result = condition_guidance.submit_condition_analysis(sys.modules[__name__], task_id,
        [TypeAdapter(ConditionPath).validate_python(path, strict=True).model_dump() for path in paths])
    atomic_text(_out() / "condition-result.json", json.dumps({"format": "fbv3-condition-submission-v1",
        "submission": "submit_condition_analysis", **result}, indent=2) + "\n")
    return result


@recorded
def submit_condition_mutator(task_id: str, mutator_id: str = "", reason: str = "", citations: ContextCitations | None = None) -> dict:
    """Finish the assigned mutation task with a previously tested submit_mutator ID for that context. If no defensible script is possible, give a source-cited reason. This records accepted work, not a satisfied vulnerability condition."""
    from fbv3.tools import condition_guidance
    result = condition_guidance.submit_condition_mutator(sys.modules[__name__], task_id, mutator_id, reason, citations or [])
    atomic_text(_out() / "condition-result.json", json.dumps({"format": "fbv3-condition-submission-v1",
        "submission": "submit_condition_mutator", **result}, indent=2) + "\n")
    return result


@recorded
def condition_status(task_id: str = "") -> dict:
    """Read the persistent recursive-condition queue, or one exact task and its accepted analysis. Completion describes work performed; condition satisfaction requires an independent observation."""
    from fbv3.tools.condition_guidance import queue_for
    queue = queue_for(sys.modules[__name__])
    return {"ok": True, "summary": queue.summary(), **({"task": queue.get(task_id)} if task_id else {"tasks": queue.recent()})}


def _publish_seed(data: bytes, *, poc: bool = False) -> dict:
    corpus = _workspace_path(Path(CTX["seed_corpus"]))
    digest = hashlib.sha1(data).hexdigest()
    name = f"poc-{digest}" if poc else f"{CTX['role']}-{CTX['session_id'][:8]}-{digest[:16]}"
    created = _write_generated(corpus / name, data, staging_dir=corpus.parent)
    if created or not poc:
        _append(_out() / "seeds.jsonl", {"ts": _now(), "sha1": digest, "size": len(data), "corpus": name}, durable=True)
    return {"sha1": digest[:16], "size": len(data)}


def _promote_attempt(run: dict, path: Path, expected_sha256: str) -> dict | None:
    """Only publish the same bytes that completed a normal target execution."""
    from fbv3.fuzz.replay_status import failure_reason
    if (not CTX.get("seed_corpus") or run.get("exit_code") != 0 or run.get("crashed")
            or run.get("timed_out") or failure_reason(run.get("output_tail", ""), 0)):
        return None
    try:
        data = _read_generated(path)
        if hashlib.sha256(data).hexdigest() != expected_sha256:
            raise ValueError("input changed after execution")
        seed = _publish_seed(data, poc=True)
        run["seed_sha1"] = seed["sha1"]
        return seed
    except (OSError, ValueError) as exc:
        # Keep the verification result even if corpus publication failed.
        run["seed_error"] = str(exc)
        return None


@recorded
def create_seed(generator_code: str, num_seeds: int = 5) -> dict:
    """Add inputs to the fuzzer's corpus from `def generate(seed_num: int) -> bytes`.

    generate is called with seed_num = 1..num_seeds (at most 20). Return different bytes
    for each. PoC sessions test each input once before adding it to the global corpus.
    """
    n = max(1, min(int(num_seeds), 20))
    files, err = _materialize(generator_code, n, "seed")
    added = []
    for f in files:
        data = _read_generated(f)
        if CTX.get("role") == "poc":
            result = _run_input(_to_container(f))
            seed = _promote_attempt(result, f, hashlib.sha256(data).hexdigest())
            if seed is None:
                err = result.get("seed_error") or "Only inputs completing without a crash or execution error enter the corpus."
                continue
            added.append(seed)
        else:
            added.append(_publish_seed(data))
    if not added:
        return {"ok": False, "error": err or "no inputs produced"}
    return {"ok": True, "added": added, "warning": err}


@recorded
def coverage_frontier(max_targets: int = 25, refresh: bool = False) -> dict:
    """The coverage frontier: functions that are linked into the target but not yet executed, called from
    functions that are. Reuses a recent measured index; refresh=True explicitly re-measures the corpus.
    The result includes its measurement source and age. Ranked with callees that do
    parsing / copying / length arithmetic first. Also returns partial_functions with measured
    untaken branch sides and uncovered region/branch start locations inside reached functions.
    expanded_coverage identifies macro branches by their actual files and compiled expansion IDs.
    Available source_expression fields quote the precise LLVM byte range.
    A listed start line may also contain other code that already executed."""
    from fbv3.fuzz import coverage

    class _WS:
        root = _ws_root()

        def exec(self, argv, timeout=900, stdin=None):
            r = _dexec(argv, timeout=timeout, workdir="/ws", stdin=stdin)
            import subprocess
            return subprocess.CompletedProcess(argv, r["exit_code"], r["stdout"].encode(), r["stderr"].encode())

    rows, err = [], ""
    measurement = {"source": "fresh_export", "age_seconds": 0}
    if not refresh and CTX.get("function_index_source") == "coverage" and CTX.get("function_index"):
        index = Path(CTX["function_index"])
        try:
            age = max(0.0, time.time() - index.stat().st_mtime)
            max_age = max(300, min(3600, int(CTX.get("coverage_interval_s") or 180) * 2))
            if age <= max_age:
                rows = coverage.load_index(index)
                if rows:
                    measurement = {"source": "saved_index", "age_seconds": round(age, 1)}
        except (OSError, ValueError, TypeError):
            pass
    if not rows:
        rows, err = coverage.collect_functions(_WS(), coverage_binary=CTX["coverage_bin"],
                                               corpus_dir=CTX["union_corpus"], timeout_s=_tool_timeout(600))
    if err:
        return {"ok": False, "error": err}
    if measurement["source"] != "saved_index":
        rows = coverage.project_functions(rows, CTX.get("harness_files", []))
    covered = [r for r in rows if r.execution_count > 0]
    uncovered = [r for r in rows if r.execution_count == 0]
    from fbv3.fuzz.source_calls import SourceCalls, identity
    def read_source(filename, limit):
        with _to_host(filename).open("rb") as stream:
            return stream.read(limit)
    graph = SourceCalls(rows, read_source)
    uncovered_ids = {identity(row) for row in uncovered}
    risky = re.compile(r"\b(memcpy|memmove|strcpy|strcat|sprintf|alloca|malloc|realloc|len|size|count|idx|offset)\b",
                       re.I)
    frontier, seen = [], set()
    for caller in sorted(covered, key=lambda r: -r.execution_count):
        for edge, target in graph.neighbors(identity(caller), "callees"):
            if target in seen or target not in uncovered_ids:
                continue
            seen.add(target)
            tgt = graph.rows[target]
            interesting = bool(risky.search(graph.body(target)))
            frontier.append({"target": tgt.name, "file": tgt.file, "lines": [tgt.start_line, tgt.end_line],
                             "called_from": caller.name, "callsite": f"{caller.file}:{edge[2]}",
                             "hint": "parsing/copy/length ops" if interesting else "",
                             "_rank": (int(interesting), caller.execution_count)})
    frontier.sort(key=lambda d: d.pop("_rank"), reverse=True)
    from fbv3.fuzz.coverage_source import SourceExpressions
    expressions = SourceExpressions(_ws_root() / "src")
    partial_rows = [row for row in sorted(covered, key=coverage.exploration_order)
                    if coverage.has_uncovered(row)][:max(1, int(max_targets))]
    partial = [{"target": row.name, "file": row.file, "lines": [row.start_line, row.end_line],
                **expressions.annotate(coverage.exploration_evidence(row, max_branches=4), row.file)}
               for row in partial_rows]
    context_frontier = {}
    if CTX.get("context_identity"):
        from fbv3.tools import context_guidance
        context_frontier["exploration_frontier"] = context_guidance.store_for(
            sys.modules[__name__]).exploration_frontier(min(5,max(1,int(max_targets))))
    return {"ok": True, "measurement": measurement, "covered_functions": len(covered), "uncovered_linked": len(uncovered),
            **context_frontier,
            "candidate_analysis": {"source": "source_call_candidates", "scanned_functions": len(graph.scanned),
                "source_bytes": graph.bytes_read, "truncated": graph.truncated,
                "unavailable_files": sorted(graph.unavailable_files)[:16]},
            "frontier": frontier[: max(1, int(max_targets))], "partial_functions": partial[:max(1, int(max_targets))]}


def _read_lines(cfile: str, start: int, end: int) -> str:
    try:
        lines = _to_host(cfile).read_text(errors="replace").splitlines()
    except (OSError, ValueError):
        return ""
    return "\n".join(lines[max(0, start - 1): max(start, end)])


# -- directed: mapper / finder / verifier / PoC ---------------------------------------------


def _index() -> dict[str, list[dict]]:
    try:
        rows = json.loads(Path(CTX["function_index"]).read_text())
    except (OSError, ValueError, KeyError):
        return {}
    by: dict[str, list[dict]] = {}
    for r in rows:
        by.setdefault(r["name"], []).append(r)
    return by


@recorded
def submit_functions(functions: list[dict]) -> dict:
    """Submit the functions worth analysing, most important first.

    Each item: {"name": str, "file": str (optional), "line": int (optional), "risk": "high"|"medium"|"low",
    "call_path": "entry -> ... -> name", "reason": str}. Names are checked against the functions linked
    into the fuzz target; the reply lists what was accepted and what was not found (with close matches).
    C++ source names are accepted when they identify one linked symbol. For
    overloaded functions, supply the full demangled name or a file and line.
    You may call this more than once.
    """
    index = _index()
    from fbv3.fuzz.coverage import function_aliases
    aliases = {}
    for symbol, indexed in index.items():
        for alias in function_aliases(symbol):
            aliases.setdefault(alias, []).extend(indexed)
    accepted, rejected = [], []
    if not index:  # no function index for this target: take the names as given
        for item in functions or []:
            if str(item.get("name", "")).strip():
                _append(_out() / "functions.jsonl", {
                    "name": item["name"], "file": item.get("file", ""), "start_line": 0, "end_line": 0,
                    "risk": item.get("risk", "medium"), "call_path": item.get("call_path", ""),
                    "reason": item.get("reason", "")})
                accepted.append({"name": item["name"], "where": item.get("file", "")})
        return {"ok": True, "accepted": accepted, "rejected": [],
                "note": "no function index was available for this fuzz target, so names were not checked"}
    for item in functions or []:
        name = str(item.get("name", "")).strip()
        rows = index.get(name, []) or aliases.get(name, [])
        if item.get("file"):
            want = str(item["file"]).replace("\\", "/").removeprefix("./")
            rows = [r for r in rows if r["file"] == want or r["file"].endswith("/" + want)]
        if item.get("line"):
            rows = [r for r in rows if r["start_line"] <= int(item["line"]) <= r["end_line"]]
        if not rows:
            close = sorted(n for n in index if name and (name.lower() in n.lower() or n.lower() in name.lower()))[:5]
            rejected.append({"name": name, "reason": "not linked into the fuzz target", "close_matches": close})
            continue
        if len(rows) > 1:
            rejected.append({"name": name, "reason": "ambiguous function; use the full symbol, file, and optional line",
                             "close_matches": [{"name": r["name"], "file": r["file"], "line": r["start_line"]} for r in rows[:10]]})
            continue
        r = rows[0]
        _append(_out() / "functions.jsonl", {"name": r["name"], "file": r["file"], "start_line": r["start_line"],
                                             "end_line": r["end_line"], "risk": item.get("risk", "medium"),
                                             "call_path": item.get("call_path", ""), "reason": item.get("reason", "")})
        accepted.append({"name": r["name"], "where": f"{r['file']}:{r['start_line']}-{r['end_line']}"})
    return {"ok": True, "accepted": accepted, "rejected": rejected}


@recorded
def submit_vh(function_name: str, description: str, score: float, important_controlflow: str = "",
              sink_code: str = "", sink_line: int = 0) -> dict:
    """Report one vulnerability hypothesis (VH) in the function you are analysing.

    description: the bug class and the root-cause reasoning (the control flow, not just a line).
    score: 0.75 if you think it can crash under the sanitizer, 0.5 or 0.25 if unsure.
    important_controlflow: the functions/variables on the path, one per line, "<name>: <role>".
    sink_code: the faulting statement verbatim; sink_line: its line. Call again for each further VH.
    """
    local = uuid.uuid4().hex[:12]
    _append(_out() / "vhs.jsonl", {
        "local_id": local, "ts": _now(), "function_name": function_name,
        "function_file": (CTX.get("function") or {}).get("file", ""), "description": description,
        "finder_score": max(0.0, min(1.0, float(score))), "important_controlflow": important_controlflow,
        "sink_code": sink_code, "sink_line": int(sink_line or 0)}, durable=True)
    return {"ok": True, "vh_local_id": local}


@recorded
def submit_assessment(status: Literal["complete", "incomplete"], evidence: str, citations: list[str], remaining: str = "") -> dict:
    """Finish this function's analysis after submitting all VHs.

    Use complete only after examining the assigned function's relevant memory
    operations and input paths. Cite real /src/file:line locations; generated
    input contracts may additionally cite /ws/harness/file:line. Keep each cited
    range to at most 100 lines. For complete,
    remaining must be exactly empty. Use incomplete and explain remaining work
    when time or missing evidence prevents completion. Put optional follow-up
    observations outside this assigned function in evidence.
    """
    from fbv3.directed.assessment import validate
    try:
        value = validate(status, evidence, citations, remaining, _ws_root() / "src", CTX.get("function") or {},
                         harness=_ws_root() / "harness")
    except (ValueError, TypeError, OSError) as exc:
        return {"ok": False, "error": str(exc)}
    atomic_text(_out() / "finder_assessment.json", json.dumps(value, indent=2) + "\n")
    return {"ok": True, "recorded": True, "status": value["status"]}


@recorded
def submit_verdict(score: float, evidence: str, verification_notes: str, poc_guidance: str,
                   description: str = "", important_controlflow: str = "", poc_signature: str = "") -> dict:
    """Finish verifying the VH with ONE call.

    score: 1.0 a sanitizer report was produced; 0.75-1 real, no report yet; 0.5-0.75 probably real;
    0.25-0.5 probably not; 0-0.25 not real (with evidence); 0 if the sanitizer cannot detect it.
    evidence: facts for and against, each with file:line or a reach_probe result. poc_guidance: how to
    trigger it, with ONE generator (`def generate(variant) -> bytes`) and how far it got.
    description / important_controlflow: only to correct the VH's. poc_signature: the exact
    signature returned by run_target/reach_probe (or signature_short from jvm_probe) when you already triggered this specific VH.
    The orchestrator must independently reproduce that signature before reusing the input as its PoC.
    """
    if poc_signature and not re.fullmatch(r"[0-9a-f]{16}", poc_signature):
        return {"ok": False, "error": "poc_signature must be the exact 16-character crash signature returned by a target run"}
    atomic_text(_out() / "verdict.json", json.dumps({
        "ts": _now(), "vh_id": CTX.get("vh_id", ""), "score": max(0.0, min(1.0, float(score))),
        "evidence": evidence, "verification_notes": verification_notes, "poc_guidance": poc_guidance,
        "description": description, "important_controlflow": important_controlflow,
        "poc_signature": poc_signature}, indent=2) + "\n")
    return {"ok": True, "recorded": True}


@recorded
def create_poc(generator_code: str) -> dict:
    """Try a PoC: `def generate(variant: int) -> bytes` is called with variant 1, 2, 3.

    Each variant runs on the ASan fuzz target; the reply says which made a sanitizer fire, with the
    report tail and crash signature. Every variant stays with the VH. Clean variants
    also enter the global corpus for this target.
    """
    files, err = _materialize(generator_code, 3, "poc")
    if not files:
        return {"ok": False, "error": err or "the generator produced no variants"}
    pocs = _workspace_path(Path(CTX["pocs_dir"]))
    pocs.mkdir(parents=True, exist_ok=True)
    attempt = uuid.uuid4().hex[:8]
    results = []
    for i, f in enumerate(files, start=1):
        blob = pocs / f"{attempt}-v{i}.bin"
        data = _read_generated(f)
        _write_generated(blob, data)
        run = _run_input(_to_container(blob))
        _promote_attempt(run, blob, hashlib.sha256(data).hexdigest())
        _append(_out() / "pocs.jsonl", {"ts": _now(), "attempt": attempt, "variant": i, "blob": str(blob),
                                        "size": blob.stat().st_size, **run})
        results.append({"variant": i, "blob": _to_container(blob),
                        **{k: v for k, v in run.items() if k != "output_tail"}, "output_tail": run["output_tail"][-3000:]})
    return {"ok": True, "attempt": attempt, "variants": results,
            "any_crashed": any(r["crashed"] for r in results), "warning": err}


@recorded
def submit_poc(status: str, summary: str, blob: str = "") -> dict:
    """Finish the PoC session. For crashed give the crash path. For failed an optional
    /ws input is tested for inclusion in the global corpus."""
    atomic_text(_out() / "poc_result.json", json.dumps({
        "ts": _now(), "vh_id": CTX.get("vh_id", ""), "status": status, "summary": summary, "blob": blob},
        indent=2) + "\n")
    result = {"ok": True, "recorded": True}
    if status == "failed" and blob and CTX.get("role") == "poc":
        checked = run_target(input_path=blob)
        result["seed_sha1"] = checked.get("seed_sha1")
        if not result["seed_sha1"]:
            result["seed_error"] = checked.get("error") or checked.get("seed_error") or "No clean execution."
    return result


# -- harness generation ------------------------------------------------------------------------


def _last_build() -> dict:
    p = _out() / "last_build.json"
    return json.loads(p.read_text()) if p.is_file() else {}


@recorded
def list_build_targets() -> dict:
    """The fuzz-target sources the project's build.sh compiles, and build.sh itself.

    A new harness REPLACES one of these sources (its "overlay" path): build.sh then compiles your code
    into that fuzz target. Pick the source whose build line links the library the target logic lives in.
    """
    res = _dexec(["bash", "-lc",
                  "grep -rlE 'LLVMFuzzerTestOneInput' /src --include=*.c --include=*.cc --include=*.cpp "
                  "--include=*.cxx 2>/dev/null | head -100"], timeout=120, workdir="/ws")
    sources = [s for s in res["stdout"].split() if s]
    build_sh = _ws_root() / "src" / "build.sh"
    return {"ok": True, "fuzzer_sources": sources,
            "suggested_overlay": CTX.get("overlay_hint", ""), "expected_binary": CTX.get("expected_binary", ""),
            "build_sh": _tail(build_sh.read_text(errors="replace"), 12000) if build_sh.is_file() else "(none)"}


@recorded
def build_harness(code: str, overlay: str = "", build_sh: str = "") -> dict:
    """Compile `code` as this project's fuzz-target source and report what happened.

    When the project has its own OSS-Fuzz build, `overlay` is the existing /src/... source your file
    replaces, and the project's own build runs with your file in place of it. When the build script was
    written for this run, your code goes to the harness path that script compiles and `overlay` is
    ignored. For an integrated source tree, build_sh can replace the run's build recipe when another
    required sanitizer cannot compile it. Either way the reply carries the compiler errors when it fails, or the built fuzz target
    and the deterministic principle checks when it succeeds. Fix and call again until it builds; then
    call smoke_test.
    """
    from fbv3.harness.principles import static_findings

    n = len(list(Path(CTX["builds_dir"]).glob("b*"))) + 1
    bdir = Path(CTX["builds_dir"]) / f"b{n:02d}-{CTX['session_id'][:6]}"
    integration_draft = {}
    if CTX.get("build_sh"):  # an integrated tree: rebuild through the run's own build.sh
        from fbv3.build.workspace_build import build_workspace
        from fbv3.crash_inputs import write as write_json

        overlay = CTX["harness_path"]
        recipe = build_sh or _last_build().get("build_sh") or CTX["build_sh"]
        integration_draft = {"build_sh": recipe, "harness_path": overlay,
            "harness_code": code, "target_name": CTX.get("expected_binary", ""),
            "entry_function": CTX.get("entry_function", ""), "status": "building"}
        write_json(_out() / "build_attempt.json", integration_draft)
        res = build_workspace(
            base_image=CTX["base_image"], source_dir=Path(CTX["source_dir"]), build_sh=recipe,
            harness_files={overlay: code}, build_dir=bdir, sanitizer="address", engine="libfuzzer",
            context_guidance=bool(CTX.get("context_guidance")),
            language=CTX.get("language", "c"), run_id=CTX.get("run_id", ""), session_id=CTX.get("session_id", ""),
            timeout_s=_tool_timeout(int(CTX.get("build_timeout_s", 3600))),
            memory_mb=int(CTX.get("build_memory_mb", 8192)), cpus=float(CTX.get("build_cpus", 4.0)),
            allow_network=bool(CTX.get("allow_network", False)),
            expected_binary=CTX.get("expected_binary", ""))
    else:
        from fbv3.build.builder import build_harness as _build

        if build_sh:
            return {"ok": False, "error": "build_sh is available only for an integrated source tree"}
        if not overlay:
            return {"ok": False, "error": "give the overlay: the /src/... source your harness replaces "
                                          "(list_build_targets shows which ones build.sh compiles)"}
        res = _build(builder_image=CTX["builder_image"], overlay=overlay, source=code, build_dir=bdir,
                     sanitizer="address", engine="libfuzzer", context_guidance=bool(CTX.get("context_guidance")), language=CTX.get("language", "c"),
                     run_id=CTX.get("run_id", ""), session_id=CTX.get("session_id", ""), timeout_s=_tool_timeout(int(CTX.get("build_timeout_s", 1800))),
                     memory_mb=int(CTX.get("build_memory_mb", 8192)),
                     cpus=float(CTX.get("build_cpus", 4.0)),
                     expected_binary=CTX.get("expected_binary", ""))
    findings = [f.to_dict() for f in static_findings(code, CTX.get("sanitizers", ["address"]), CTX.get("language", "c"))]
    rec = {"ts": _now(), "n": n, "overlay": overlay, "ok": res.ok, "binary": res.binary, "error": res.error,
           "infra": res.infra, "build_dir": str(bdir), "code_sha1": hashlib.sha1(code.encode()).hexdigest(),
           "findings": findings}
    if integration_draft:
        integration_draft.update(status="built" if res.ok else "failed")
        write_json(_out() / "build_attempt.json", {**integration_draft, **rec,
                                                   "build_log_excerpt": res.log_excerpt})
    if res.ok:
        rec["binary_container"] = _to_container(Path(res.out_dir) / res.binary)
        (bdir / "source").write_text(code)
        atomic_text(_out() / "last_build.json", json.dumps({**integration_draft, **rec, "code": code}, indent=2) + "\n")
    _append(_out() / "builds.jsonl", rec)
    reply = {"ok": res.ok, "binary": res.binary, "error": res.error, "principle_checks": findings}
    if not res.ok:
        reply["build_log_excerpt"] = res.log_excerpt
        if res.infra:
            from fbv3.build.builder import infra_guidance
            reply["note"] = infra_guidance(res.infra)
    return reply


@recorded
def smoke_test(seconds: int = 0) -> dict:
    """Fuzz the last successful build briefly and judge reachability (P4): edges covered, exec/s, and
    whether it crashed at once (a harness bug, or a real bug the reviewer must look at)."""
    from fbv3.config import HarnessConfig
    from fbv3.harness.smoke import smoke

    last = _last_build()
    if not last.get("ok"):
        return {"ok": False, "error": "no successful build yet: call build_harness first (or build_project for source integration)"}

    def run(script: str, timeout: int) -> tuple[int, str]:
        r = _dexec(["bash", "-lc", script], timeout=timeout, env=_env_run())
        return r["exit_code"], r["stdout"] + r["stderr"]

    out = {"ok": True, **smoke(run, binary=last["binary_container"], work_dir=_workdir(),
                               seconds=int(seconds or CTX.get("smoke_seconds", HarnessConfig.smoke_seconds)),
                               min_edges=int(CTX.get("min_edges", 20)), min_exec_s=int(CTX.get("min_exec_s", 10)),
                               harness_names=CTX.get("harness_names") or [last["binary"]],
                               memory_mb=CTX.get("probe_memory_mb"), rss_limit_mb=CTX.get("smoke_rss_limit_mb"),
                               seed_corpus=_to_container(Path(CTX["seed_corpus"])) if CTX.get("seed_corpus") else "")}
    atomic_text(_out() / "last_smoke.json", json.dumps({**out, "build": last["n"]}, indent=2) + "\n")
    return out


@recorded
def run_harness(input_path: str = "", generator_code: str = "") -> dict:
    """Run the last successful build once on one input (input_path or generator_code)."""
    last = _last_build()
    if not last.get("ok"):
        return {"ok": False, "error": "no successful build yet: call build_harness first (or build_project for source integration)"}
    path, err = _resolve_input(input_path, generator_code, "hrun")
    if err:
        return {"ok": False, "error": err}
    return {"ok": True, "input": path, **_run_input(path, last["binary_container"])}


@recorded
def submit_candidate(code: str, overlay: str = "", binary: str = "", notes: str = "") -> dict:
    """Submit one complete harness translation unit for the assigned LG. No compilation here."""
    from fbv3.build.batch import Submission

    path = CTX.get("assigned_path") or overlay
    name = CTX.get("expected_binary") or binary
    if (overlay and overlay != path) or (binary and binary != name):
        return {"ok": False, "error": "Use the assigned source and executable names."}
    if CTX.get("image_overlay") and not path.startswith("/src/"):
        return {"ok": False, "error": "Choose the existing fuzz source under /src/."}
    try:
        item = Submission(CTX["lg"], CTX["revision"], path, code, name)
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    atomic_text(_out() / "candidate.json", json.dumps({**item.identity(), "code": code, "notes": notes}))
    return {"ok": True, "submitted": item.identity()}


@recorded
def submit_recipe(common: str, links: dict[str, str]) -> dict:
    """Submit shared bash library build commands and a separate link script per LG, keyed by LG."""
    if set(links) != set(CTX["batch_lgs"]) or not all(v.strip() for v in links.values()):
        return {"ok": False, "error": "Provide one link command block for each assigned LG."}
    atomic_text(_out() / "recipe.json", json.dumps({"common": common, "links": links}))
    return {"ok": True, "submitted": list(links)}


@recorded
def submit_harness(notes: str = "") -> dict:
    """Submit the last successful build as your harness. Call it once, at the end, after smoke_test.
    notes: what the harness exercises and any setup choices a reviewer should know about."""
    last = _last_build()
    if not last.get("ok"):
        return {"ok": False, "error": "nothing to submit: no successful build (call build_harness)"}
    smoke = json.loads((_out() / "last_smoke.json").read_text()) if (_out() / "last_smoke.json").is_file() else {}
    atomic_text(_out() / "harness.json", json.dumps({
        "ts": _now(), "overlay": last["overlay"], "binary": last["binary"], "build_dir": last["build_dir"],
        "code": last["code"], "findings": last["findings"], "smoke": smoke if smoke.get("build") == last["n"] else {},
        **({"build_sh": last["build_sh"]} if last.get("build_sh") else {}),
        "notes": notes}, indent=2) + "\n")
    return {"ok": True, "submitted": last["binary"], "overlay": last["overlay"]}


@recorded
def build_project(build_sh: str, harness_path: str, harness_code: str, target_name: str = "") -> dict:
    """Run your build.sh over the source tree and report what happened.

    build_sh: the whole script. It runs through the fuzzing toolchain's `compile`, so $CC, $CXX,
    $CFLAGS, $CXXFLAGS, $LIB_FUZZING_ENGINE and $OUT are set; the working directory is a writable
    copy of the tree. harness_path: where to put your harness, relative to the tree root (e.g.
    "fuzz/parse_fuzzer.c"). target_name: the file name to produce in $OUT (default: the harness's
    stem). The reply carries the compiler errors when it fails; fix and call again.
    """
    from fbv3.build.workspace_build import build_workspace
    from fbv3.crash_inputs import write as write_json

    attempt = {"build_sh": build_sh, "harness_path": harness_path, "harness_code": harness_code,
               "target_name": target_name, "status": "building"}
    write_json(_out() / "build_attempt.json", attempt)

    n = len(list(Path(CTX["builds_dir"]).glob("i*"))) + 1
    bdir = Path(CTX["builds_dir"]) / f"i{n:02d}-{CTX['session_id'][:6]}"
    res = build_workspace(
        base_image=CTX["base_image"], source_dir=Path(CTX["source_dir"]), build_sh=build_sh,
        harness_files={harness_path: harness_code}, build_dir=bdir, sanitizer="address",
        engine="libfuzzer", context_guidance=bool(CTX.get("context_guidance")), language=CTX.get("language", "c"), run_id=CTX.get("run_id", ""), session_id=CTX.get("session_id", ""),
        timeout_s=_tool_timeout(int(CTX.get("build_timeout_s", 3600))), memory_mb=int(CTX.get("build_memory_mb", 8192)),
        cpus=float(CTX.get("build_cpus", 4.0)), allow_network=bool(CTX.get("allow_network", False)),
        expected_binary=target_name or Path(harness_path).stem)
    rec = {"ts": _now(), "n": n, "ok": res.ok, "binary": res.binary, "binaries": res.binaries,
           "error": res.error, "infra": res.infra, "build_dir": str(bdir),
           "harness_path": harness_path, "target_name": target_name}
    if res.ok:
        rec["binary_container"] = _to_container(Path(res.out_dir) / res.binary)
    write_json(_out() / "build_attempt.json", {**attempt, **rec, "status": "built" if res.ok else "failed",
                                               "build_log_excerpt": res.log_excerpt})
    if res.ok:
        atomic_text(_out() / "last_build.json", json.dumps(
            {**rec, "build_sh": build_sh, "harness_code": harness_code}, indent=2) + "\n")
    _append(_out() / "builds.jsonl", rec)
    reply = {"ok": res.ok, "binary": res.binary, "fuzz_targets_found": res.binaries, "error": res.error}
    if not res.ok:
        reply["build_log_excerpt"] = res.log_excerpt
        if res.infra:
            from fbv3.build.builder import infra_guidance
            reply["note"] = infra_guidance(res.infra)
    else:
        reply["binary_container"] = rec["binary_container"]
        reply["note"] = ("it builds. Before you submit, make sure the LIBRARY was compiled with $CFLAGS "
                         "and the final link retains $CFLAGS/$CXXFLAGS and $LIB_FUZZING_ENGINE "
                         "-- a build that only instruments the harness passes this step and then finds "
                         "nothing, and the gate after you submit will reject it. Run smoke_test with the "
                         "actual resource limits before submit_build.")
    return reply


@recorded
def submit_build(notes: str = "", entry_function: str = "") -> dict:
    """Submit your last successful build. notes: how the library is built, where the flags go in,
    and anything a later harness author needs to know. entry_function is the
    public API this harness primarily drives; supply it when you chose the target."""
    last = _last_integrate_build()
    if not last.get("ok"):
        return {"ok": False, "error": "nothing to submit: no successful build yet (call build_project)"}
    atomic_text(_out() / "build.json", json.dumps({**last, "notes": notes, "entry_function": entry_function}, indent=2) + "\n")
    return {"ok": True, "submitted": last["binary"], "harness_path": last["harness_path"]}


def _last_integrate_build() -> dict:
    p = _out() / "last_build.json"
    return json.loads(p.read_text()) if p.is_file() else {}


@recorded
def submit_review(verdict: str, violations: list[dict], feedback: str, probes: str = "") -> dict:
    """Finish the review with ONE call.

    verdict: "accept" (no blocking violation) or "request_fix".
    violations: [{"principle": "P1".."P5", "lines": "12-15", "description": str, "consequence": str,
    "blocking": bool}] -- every violation you found, blocking or not.
    feedback: for the generator, concrete and actionable (what to change and why), empty on accept.
    probes: the inputs you ran and what they showed.
    """
    if verdict not in ("accept", "request_fix"):
        return {"ok": False, "error": 'verdict must be "accept" or "request_fix"'}
    atomic_text(_out() / "review.json", json.dumps({
        "ts": _now(), "verdict": verdict, "violations": violations or [], "feedback": feedback,
        "probes": probes}, indent=2) + "\n")
    return {"ok": True, "recorded": True}


@recorded
def submit_report(report: str) -> dict:
    """Submit the API research report (markdown) for the harness generator."""
    if len(report.strip()) < 200:
        return {"ok": False, "error": "the report is too short to be useful; cover every section asked for"}
    atomic_text(_out() / "report.md", report)
    return {"ok": True, "recorded": True, "chars": len(report)}


@recorded
def submit_program_analysis(analysis: ProgramAnalysisSubmission) -> dict:
    """Save architecture, input surfaces, build notes, and source-cited ranked entry points."""
    from fbv3.program_analysis import validate
    try:
        if isinstance(analysis, ProgramAnalysisSubmission):
            analysis = analysis.model_dump(exclude_unset=True)
        value = validate(analysis, _ws_root() / "src", int(CTX.get("analysis_max_candidates", 8)),
                         require_public_contract=True, language=CTX.get("language", "c"),
                         require_jvm_entry_setup=bool(CTX.get("require_jvm_entry_setup")),
                         require_jvm_processing_chain=bool(CTX.get("require_jvm_processing_chain")))
    except (ValueError, TypeError, OSError) as exc:
        return {"ok": False, "error": str(exc),
                "retry": "Submit the entire corrected analysis object, including all previously supplied fields.",
                "required_fields": {"overview": "nonempty string", "build_notes": "nonempty string",
                    "components": "nonempty list of {name, responsibility, citations}",
                    "input_surfaces": "nonempty list of {name, input, trust_boundary, citations}",
                    "candidates": "nonempty ranked list; every item needs all candidate_fields"},
                "candidate_fields": {"function": "exact source symbol", "description": "nonempty string",
                    "input": "nonempty string", "call_path": "nonempty string or ordered list of strings",
                    "prerequisites": "nonempty string", "selection_reason": "nonempty string",
                    "citations": "nonempty list of real file:line or file:start-end strings; ranges <= 100 lines",
                    "public_contract": "object with nonempty description and source citations for this public entry"}}
    atomic_text(_out() / "program_analysis.json", json.dumps(value, indent=2, ensure_ascii=False) + "\n")
    return {"ok": True, "recorded": True, "candidates": [c["function"] for c in value["candidates"]],
            **({"excluded_candidates": value["excluded_candidates"]} if value.get("excluded_candidates") else {})}


@recorded
def submit_program_candidate(candidate: ProgramCandidate | None = None, reason: str = "") -> dict:
    """Submit exactly ONE more ranked entry point, or candidate=null with a reason when none remain."""
    from fbv3.program_analysis import validate
    try:
        base = json.loads((_ws_root() / "state/program-analysis-base.json").read_text())
    except (OSError, ValueError) as exc:
        return {"ok": False, "error": "the saved program analysis is unavailable: " + str(exc)}
    if candidate is None:
        if len(reason.strip()) < 40:
            return {"ok": False, "error": "explain, with source evidence, why no further supported entry point remains"}
        atomic_text(_out() / "program_candidate.json",
                    json.dumps({"exhausted": True, "reason": reason.strip()}, indent=2, ensure_ascii=False) + "\n")
        return {"ok": True, "recorded": True, "exhausted": True}
    if isinstance(candidate, ProgramCandidate):
        candidate = candidate.model_dump(exclude_unset=True)
    taken = base.get("taken") or {}
    try:
        whole = {key: value for key, value in base.items() if key != "taken"}
        value = validate({**whole, "candidates": [candidate]}, _ws_root() / "src", 1,
                         require_public_contract=True, language=CTX.get("language", "c"))
        item = value["candidates"][0]
    except (ValueError, TypeError, OSError) as exc:
        return {"ok": False, "error": str(exc),
                "retry": "Submit one corrected candidate; every field of a candidate is required."}
    symbols = {item["function"], *(item.get("entries") or [])}
    for name, used in taken.items():
        clash = symbols & set(used)
        if clash:
            return {"ok": False, "error": f"{item['function']} overlaps with {name} through {sorted(clash)}; "
                    "choose an entry point that reaches different logic."}
    atomic_text(_out() / "program_candidate.json",
                json.dumps({"candidate": item}, indent=2, ensure_ascii=False) + "\n")
    return {"ok": True, "recorded": True, "candidate": item["function"]}


@recorded
def submit_lg(lg: LogicGroupSubmission | None = None, reason: str = "") -> dict:
    """Submit exactly ONE new logic group, or lg=null with a reason when no worthwhile one remains."""
    from fbv3 import lg_discovery
    out = _out()
    if (out / "lg.json").is_file():
        return {"ok": False, "error": "this session already submitted; finish now"}
    counter = out / "lg_rejections.json"
    try:
        rejected = int(json.loads(counter.read_text())["count"])
    except (OSError, ValueError, KeyError, TypeError):
        rejected = 0
    retries = int(CTX.get("lg_retries", lg_discovery.RETRIES))
    if rejected > retries:
        return {"ok": False, "error": "no attempts left in this session; stop now without submitting"}
    if lg is None:
        if len(reason.strip()) < 40:
            return {"ok": False, "error": "explain, with source evidence, why no further logic group is worth fuzzing"}
        atomic_text(out / "lg.json", json.dumps({"exhausted": True, "reason": reason.strip()}, indent=2, ensure_ascii=False) + "\n")
        return {"ok": True, "recorded": True, "exhausted": True}
    if isinstance(lg, LogicGroupSubmission):
        lg = lg.model_dump()
    try:
        known = json.loads((_ws_root() / "state/known-lgs.json").read_text())
    except (OSError, ValueError) as exc:
        return {"ok": False, "error": "the list of known logic groups is unavailable: " + str(exc)}
    value, error = lg_discovery.check(lg, _ws_root() / "src", known)
    if value is None:
        rejected += 1
        atomic_text(counter, json.dumps({"count": rejected}) + "\n")
        return {"ok": False, "error": error, "attempts_left": max(0, retries + 1 - rejected)}
    atomic_text(out / "lg.json", json.dumps({"lg": value}, indent=2, ensure_ascii=False) + "\n")
    return {"ok": True, "recorded": True, "name": value["name"]}


@recorded
def submit_targets(targets: list[dict]) -> dict:
    """Submit the target functions to build harnesses for, most valuable first.

    Each item: {"function": str, "description": str (what to fuzz and why it is security relevant),
    "logic_core": [ordered substantive processing symbols, excluding setup],
    "entries": [other entry points of the same logic, optional], "overlay": "/src/... (optional)"}.
    """
    good, bad = [], []
    for t in targets or []:
        fn = str(t.get("function", "")).strip()
        if not fn or not t.get("description"):
            bad.append({"target": t, "reason": "function and description are required"})
            continue
        if any(not isinstance(t.get(key, []), list) or not all(isinstance(s, str) and s.strip() for s in t[key])
               for key in ("entries", "logic_core") if key in t):
            bad.append({"target": t, "reason": "entries and logic_core must be lists of function names"})
            continue
        _append(_out() / "targets.jsonl", {"function": fn, "description": t["description"],
                                           "logic_core": t.get("logic_core", []),
                                           "entries": list(t.get("entries") or []), "overlay": t.get("overlay", "")})
        good.append(fn)
    return {"ok": True, "accepted": good, "rejected": bad}


def _validate_policy_candidates(rules: list[dict]) -> list[dict]:
    from fbv3 import policy
    rejected, seen = [], set()
    for rule in rules:
        try:
            policy.validate_rule(rule)
            if rule["id"] in seen or rule["id"] in CTX.get("existing_policy_rule_ids", []):
                raise ValueError("rule id already exists")
            seen.add(rule["id"])
            proxy = Path(CTX.get("security_proxy") or _ws_root() / "security_proxy.yaml")
            policy.citation(rule, _ws_root() / "src", proxy, CTX.get("repository", ""))
        except ValueError as exc:
            rejected.append({"id": rule.get("id", "") if isinstance(rule, dict) else "", "reason": str(exc)})
    return rejected


@recorded
def submit_policy_candidates(rules: list[dict], notes: str) -> dict:
    """Propose exact, cited upstream security rules. No rule is activated here."""
    if not notes.strip():
        return {"ok": False, "error": "describe the upstream documents you reviewed"}
    rejected = _validate_policy_candidates(rules)
    if rejected:
        return {"ok": False, "rejected": rejected}
    atomic_text(_out() / "policy_candidates.json", json.dumps({"rules": rules, "notes": notes}, indent=2) + "\n")
    return {"ok": True, "proposed": [r["id"] for r in rules], "requires_human_review": True}


def _review_citation(location, roots: list[Path]) -> set[int]:
    match = re.fullmatch(r"((?:/src/|/ws/).+):([1-9][0-9]*)(?:-([1-9][0-9]*))?", location) if isinstance(location, str) else None
    if not match:
        raise ValueError(f"invalid citation {location!r}; use file:line or file:start-end")
    start, end = int(match.group(2)), int(match.group(3) or match.group(2))
    if end < start or end - start >= 100:
        raise ValueError(f"invalid citation range: {location}; cite at most 100 lines")
    path = _to_host(match.group(1)).resolve()
    allowed = {i for i, root in enumerate(roots) if path.is_relative_to(root)}
    if not allowed or not path.is_file():
        raise ValueError(f"citation does not resolve in the allowed source or evidence: {location}")
    line = 0
    with path.open(encoding="utf-8", errors="replace") as stream:
        for line, _ in enumerate(stream, 1):
            if line >= end:
                break
    if line < end:
        raise ValueError(f"citation ends after line {line}: {location}")
    return allowed


def _production_review_roots() -> list[Path]:
    roots = [(_ws_root() / "src").resolve(), Path(CTX["production_bundle"]).resolve()]
    receipt = CTX.get("review_evidence")
    if receipt:
        path = _to_host(receipt["workspace_path"])
        if (path.is_symlink() or not path.resolve().is_relative_to((_ws_root() / "state").resolve())
                or not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != receipt.get("sha256")):
            raise ValueError("the supplied review evidence file changed or left its state directory")
        roots.append(path.resolve())
    return roots


@recorded
def submit_path_audit(principles: PathPrinciples, call_path: str, entry_point: str,
                      policy_candidates: list[dict] | None = None) -> dict:
    """Record P1-P4 for this crash path. Each needs verdict, evidence, and real
    /src/file:line or /ws/harness/file:line citations. Missing evidence is unknown."""
    try:
        principles = PathPrinciples.model_validate(principles).model_dump()
    except ValueError as exc:
        return {"ok": False, "error": "invalid principles: " + str(exc)}
    rejected = _validate_policy_candidates(policy_candidates or [])
    if rejected:
        return {"ok": False, "error": "invalid policy_candidates; correct them or submit an empty list", "rejected": rejected}
    if not isinstance(principles, dict) or set(principles) != {"P1", "P2", "P3", "P4"} or not call_path.strip() or not entry_point.strip():
        return {"ok": False, "error": "P1-P4, call_path and entry_point are required"}
    for key, item in principles.items():
        if (not isinstance(item, dict) or item.get("verdict") not in ("pass", "fail", "unknown")
                or not isinstance(item.get("evidence"), str) or not item["evidence"].strip()):
            return {"ok": False, "error": f"{key} needs verdict and evidence"}
        citations = item.get("citations") or []
        if not isinstance(citations, list) or (item["verdict"] != "unknown" and not citations):
            return {"ok": False, "error": f"{key} needs source citations"}
        for location in citations:
            roots = [(_ws_root() / rel).resolve() for rel in ("src", "harness")]
            try:
                _review_citation(location, roots)
            except (ValueError, OSError) as exc:
                return {"ok": False, "error": str(exc)}
    data = {"principles": principles, "call_path": call_path, "entry_point": entry_point,
            "policy_candidates": policy_candidates or []}
    atomic_text(_out() / "path_audit.json", json.dumps(data, indent=2) + "\n")
    return {"ok": True, "passed": all(p["verdict"] == "pass" for p in principles.values())}


@recorded
def submit_production_review(checks: ProductionChecks, entry_point: str) -> dict:
    """Independently assess the saved production bundle. Every check needs
    verdict, evidence, and exact citations into /src, the supplied bundle, or
    the hash-bound complete_evidence_path. A passing review must cite source and bundle."""
    from fbv3.policy import PRODUCTION_CHECKS

    try:
        checks = ProductionChecks.model_validate(checks).model_dump()
    except ValueError as exc:
        return {"ok": False, "error": "invalid production checks: " + str(exc)}

    if not isinstance(checks, dict) or set(checks) != PRODUCTION_CHECKS or not entry_point.strip():
        return {"ok": False, "error": "public_entry, api_contract, unchanged_target, authentic_fault and entry_point are required"}
    try:
        roots = _production_review_roots()
    except (ValueError, OSError) as exc:
        return {"ok": False, "error": str(exc)}
    cited = set()
    for key, item in checks.items():
        if (not isinstance(item, dict) or item.get("verdict") not in ("pass", "fail", "unknown")
                or not isinstance(item.get("evidence"), str) or not item["evidence"].strip()):
            return {"ok": False, "error": f"{key} needs verdict and evidence"}
        citations = item.get("citations") or []
        if not isinstance(citations, list) or (item["verdict"] != "unknown" and not citations):
            return {"ok": False, "error": f"{key} needs source citations"}
        for location in citations:
            try:
                cited.update(_review_citation(location, roots))
            except (ValueError, OSError) as exc:
                return {"ok": False, "error": str(exc)}
    passed = all(item["verdict"] == "pass" for item in checks.values())
    if passed and not {0, 1}.issubset(cited):
        return {"ok": False, "error": "a passing review must cite both the original target source and the reproducer bundle"}
    data = {"checks": checks, "entry_point": entry_point}
    atomic_text(_out() / "production_review.json", json.dumps(data, indent=2) + "\n")
    return {"ok": True, "passed": passed}


@recorded
def submit_security_impact(decision: Literal["demonstrated", "credible", "needs_review", "not_security"],
                           impact_types: list[str], attacker_input: str,
                           entry_point: str, trust_boundary: str, preconditions: str,
                           observed_effect: str, limitations: str, checks: ImpactChecks) -> dict:
    """Record an independent, source-cited attacker and security-impact review.
    The hash-bound complete_evidence_path may supplement source and bundle citations."""
    from fbv3.security_impact import passed, validate
    try:
        checks = ImpactChecks.model_validate(checks).model_dump()
    except ValueError as exc:
        return {"ok": False, "error": "invalid security checks: " + str(exc)}
    data = {"decision": decision, "impact_types": impact_types, "attacker_input": attacker_input,
            "entry_point": entry_point, "trust_boundary": trust_boundary, "preconditions": preconditions,
            "observed_effect": observed_effect, "limitations": limitations, "checks": checks}
    try:
        validate(data)
        roots = _production_review_roots()
        cited = set()
        for item in checks.values():
            for location in item["citations"]:
                cited.update(_review_citation(location, roots))
        if passed(data) and not {0, 1}.issubset(cited):
            raise ValueError("a positive review must cite both the original target source and production bundle")
    except (ValueError, OSError) as exc:
        return {"ok": False, "error": str(exc)}
    atomic_text(_out() / "security_impact.json", json.dumps(data, indent=2) + "\n")
    return {"ok": True, "passed": passed(data)}


@recorded
def verify_reproducer(bundle_dir: str = "", build_sh: str = "", run_sh: str = "",
                      files: dict[str, str] | None = None,
                      runtime_dependencies: list[str] | None = None,
                      production_oracle: ProductionFileOracle | ProductionHttpOracle | ProductionCodeExecutionOracle | ProductionPropertyOracle | None = None) -> dict:
    """Preserve and run a production CLI/minimal-app reproducer. The directory must
    be under your session work directory and contain build.sh and run.sh. Use FBV3_SOURCE,
    FBV3_INPUT, FBV3_BUNDLE and FBV3_OUTPUT in those scripts. An optional generate_poc.py
    takes one output-path argument and must regenerate exactly FBV3_INPUT. Otherwise
    an exact-input generator is supplied. Legacy reproduce.sh packages still work. Returns a reproduction_id
    to pass to submit_triage. Alternatively, omit bundle_dir and submit build_sh,
    run_sh, and files={relative_name: source_text} directly. FBv3 creates the exact
    input generator and runs the same independent verification. All inputs, build
    outputs and full logs are retained. For JVM projects, runtime_dependencies
    lists exact third-party JAR paths from the recorded JVM classpath or explicit
    build_dependencies. Verified
    copies are available at $FBV3_BUNDLE/dependencies/<original path>; compile
    the unchanged project source yourself. Project and harness JARs are rejected.
    For an original Jazzer file-path-traversal finding, production_oracle can
    observe an actual file_created effect in an ordinary application. Supply
    path, allowed_directory and sha256; both paths are relative to FBV3_OUTPUT.
    The file must not exist before execution. For an original loopback SSRF
    finding, http_request with port, method and path observes the ordinary app's
    real request on 127.0.0.1 inside the offline container. For an original
    script-engine or OS-command-injection finding, code_execution_file observes
    a fresh, hash-checked file produced by the injected code. The reproducer
    itself must not create that witness. For an original declared JVM semantic
    property, property_output checks a fresh file containing the ordinary public
    API's real output against the same pinned predicate. Integer properties
    encode the genuine signed long as exactly eight big-endian bytes (for
    example DataOutputStream.writeLong); do not serialize a computed pass/fail
    predicate. Independent source review remains required."""
    from fbv3.triage import prepare_reproducer_bundle, run_reproducer, snapshot_bundle, write_reproducer_sources

    structured = bool(build_sh or run_sh or files is not None)
    if structured and bundle_dir:
        return {"ok": False, "error": "provide either bundle_dir or build_sh/run_sh/files, not both"}
    if not structured and not bundle_dir:
        return {"ok": False, "error": "provide bundle_dir, or submit build_sh and run_sh directly"}
    if not structured:
        path = (_to_host(bundle_dir) if bundle_dir.startswith("/") else _sdir() / "work" / bundle_dir).resolve()
        if not path.is_relative_to((_sdir() / "work").resolve()):
            return {"ok": False, "error": "bundle_dir must be inside your session work directory; "
                    "pass the relative directory containing build.sh and run.sh, e.g. 'reproducer' or 'repro'"}
    rid = uuid.uuid4().hex
    attempt = _out() / "reproductions" / rid
    attempt.mkdir(parents=True)
    if structured:
        write_reproducer_sources(attempt / "bundle", build_sh, run_sh, files)
    else:
        snapshot_bundle(path, attempt / "bundle")
    if runtime_dependencies:
        from fbv3.jvm.reproduction import copy_dependencies
        if not CTX.get("repro_runtime") or not CTX.get("repro_runtime_manifest"):
            return {"ok": False, "reproduction_id": rid, "error": "no recorded JVM runtime dependencies"}
        copy_dependencies(attempt / "bundle", Path(CTX["repro_runtime"]),
                          CTX["repro_runtime_manifest"], runtime_dependencies)
    if production_oracle is not None:
        from fbv3.reproduction_oracle import configure
        spec = production_oracle.model_dump() if isinstance(production_oracle, BaseModel) else production_oracle
        configure(attempt / "bundle", Path(CTX["repro_input"]), CTX["repro_expected"], spec)
    prepare_reproducer_bundle(attempt / "bundle", Path(CTX["repro_input"]))
    timeout_s = _tool_timeout(int(CTX.get("repro_timeout_s", 600)))
    if CTX.get("repro_deadline") is not None:
        timeout_s = min(timeout_s, int(float(CTX["repro_deadline"]) - time.monotonic()))
    if timeout_s < 1:
        return {"ok": False, "reproduction_id": rid, "error": "triage reproduction budget exhausted"}
    result = run_reproducer(image=CTX["repro_image"], source=Path(CTX["repro_source"]),
        artifact=Path(CTX["repro_input"]), bundle=attempt / "bundle", out=attempt,
        expected=CTX["repro_expected"], run_id=CTX.get("run_id", ""), session_id=CTX.get("session_id", ""),
        timeout_s=timeout_s, memory_mb=int(CTX.get("repro_memory_mb", 4096)),
        cpus=float(CTX.get("repro_cpus", 2.0)))
    return {"ok": True, "reproduction_id": rid, "saved_bundle": _to_container(attempt / "bundle"), **result}


def _matched_reproduction_ids() -> list[str]:
    root = _out() / "reproductions"
    if not root.is_dir() or root.is_symlink():
        return []
    matched = []
    for path in root.glob("*/result.json"):
        if (not re.fullmatch(r"[0-9a-f]{32}", path.parent.name) or path.is_symlink()
                or path.parent.is_symlink() or not path.resolve().is_relative_to(root.resolve())):
            continue
        try:
            if path.stat().st_size > 4 * 1024 * 1024:
                continue
            value = json.loads(path.read_text())
            if isinstance(value, dict) and value.get("matched") is True:
                matched.append(path.parent.name)
                if len(matched) >= 16:
                    break
        except (OSError, ValueError):
            continue
    return sorted(matched)


@recorded
def submit_triage(verdict: Literal["library_bug", "harness_issue", "needs_review"],
                  title: str, summary: str, root_cause: str, harness_review: str,
                  impact: str, suggested_fix: str, production_notes: str,
                  reproduction_id: str = "", severity: Literal["", "critical", "high", "medium", "low", "info"] = "", cwe: str = "",
                  affected_component: str = "", feature_validity: str = "",
                  security_assessment: SecurityAssessment | None = None, policy_candidates: list[dict] | None = None,
                  production_exhausted: bool = False, feedback_response: str = "",
                  existing_issues: list[ExistingIssueAssessment] | None = None,
                  feedback_responses: list[FeedbackResponse] | None = None) -> dict:
    """Submit the report analysis. verdict is library_bug, harness_issue, or needs_review.
    Severity is critical, high, medium, low, info, or empty when unassessed.
    Describe all four harness validity principles and cite exact source locations.
    reproduction_id must come from verify_reproducer; success is independently checked."""
    rejected = _validate_policy_candidates(policy_candidates or [])
    if rejected:
        return {"ok": False, "error": "invalid policy_candidates; correct them or submit an empty list", "rejected": rejected}
    if verdict not in ("library_bug", "harness_issue", "needs_review"):
        return {"ok": False, "error": "invalid triage verdict"}
    if severity not in ("", "critical", "high", "medium", "low", "info"):
        return {"ok": False, "error": "invalid severity; use critical, high, medium, low, info, or an empty string"}
    if not all(str(x).strip() for x in (title, summary, harness_review)):
        return {"ok": False, "error": "title, summary and harness_review are required"}
    if verdict == "library_bug" and not root_cause.strip():
        return {"ok": False, "error": "a library bug needs a documented root cause"}
    if security_assessment is not None:
        try:
            assessment = SecurityAssessment.model_validate(security_assessment).model_dump()
        except ValueError as exc:
            return {"ok": False, "error": "invalid security_assessment: " + str(exc)}
    else:
        assessment = {}
    if verdict == "library_bug" and not assessment:
        return {"ok": False, "error": "a library bug needs security_assessment with attacker_controlled, evidence, and rules"}
    known_rules = CTX.get("security_rule_ids")
    if known_rules is not None and any(r["rule_id"] not in known_rules for r in assessment.get("rules", [])):
        return {"ok": False, "error": "security_assessment references an unknown or inactive rule"}
    try:
        issue_assessments = [ExistingIssueAssessment.model_validate(item).model_dump() for item in existing_issues or []]
    except ValueError as exc:
        return {"ok": False, "error": "invalid existing_issues: " + str(exc)}
    urls = [item["url"] for item in issue_assessments]
    known_urls = CTX.get("existing_issue_urls")
    if len(urls) != len(set(urls)) or (known_urls is not None and set(urls) - set(known_urls)):
        return {"ok": False, "error": "existing_issues contains a repeated or unknown upstream URL"}
    if verdict == "library_bug" and known_urls is not None and set(urls) != set(known_urls):
        return {"ok": False, "error": "assess every supplied existing issue with same_defect and evidence"}
    try:
        responses = [FeedbackResponse.model_validate(item).model_dump() for item in feedback_responses or []]
    except ValueError as exc:
        return {"ok": False, "error": "invalid feedback_responses: " + str(exc)}
    response_ids = [item["feedback_id"] for item in responses]
    known_feedback = CTX.get("feedback_ids")
    if len(response_ids) != len(set(response_ids)) or (known_feedback is not None and set(response_ids) - set(known_feedback)):
        return {"ok": False, "error": "feedback_responses contains a repeated or unknown feedback ID"}
    if verdict == "library_bug" and known_feedback is not None and set(response_ids) != set(known_feedback):
        return {"ok": False, "error": "answer every recorded maintainer statement in feedback_responses with feedback_id, response, and evidence"}
    if reproduction_id and (not re.fullmatch(r"[0-9a-f]{32}", reproduction_id) or
            not (_out() / "reproductions" / reproduction_id / "result.json").is_file()):
        return {"ok": False, "error": "unknown reproduction_id"}
    if verdict == "library_bug" and not reproduction_id and (matched := _matched_reproduction_ids()):
        return {"ok": False, "error": "this session already has matched production reproduction evidence; "
                "inspect it and pass its reproduction_id, or explain remaining uncertainty with verdict needs_review",
                "matched_reproduction_ids": matched}
    data = {"verdict": verdict, "title": title, "summary": summary, "root_cause": root_cause,
            "harness_review": harness_review, "impact": impact, "suggested_fix": suggested_fix,
            "production_notes": production_notes, "reproduction_id": reproduction_id,
            "severity": severity, "cwe": cwe, "affected_component": affected_component,
            "feature_validity": feature_validity, "security_assessment": assessment,
            "policy_candidates": policy_candidates or [], "production_exhausted": production_exhausted,
            "feedback_response": feedback_response, "feedback_responses": responses, "existing_issues": issue_assessments}
    atomic_text(_out() / "triage.json", json.dumps(data, indent=2) + "\n")
    return {"ok": True, "recorded": True}


@recorded
def submit_jvm_build(build_sh: str, target_class: str, harness_path: str, harness_code: str,
                     class_path: Annotated[list[str], Field(description="Exact paths relative to OUT for the full runtime classpath, including the separately compiled harness directory or JAR.")],
                     project_classes: Annotated[list[str], Field(description="Exact paths relative to OUT containing only upstream project classes for measured coverage; exclude the harness.")],
                     instrumentation_includes: list[str], notes: str = "",
                     expected_exceptions: Annotated[list[JvmExpectedException], Field(max_length=64)] | None = None,
                     semantic_properties: list[JvmSemanticProperty] | None = None,
                     harness_sources: dict[str, str] | None = None,
                     runtime_files: list[str] | None = None, source_roots: list[str] | None = None,
                     source_languages: list[Literal["java", "kotlin"]] | None = None,
                     source_mapping: Literal["path-v1", "package-v1", "package-v2"] = "package-v2",
                     source_encoding: str = "UTF-8", harness_encoding: str = "UTF-8",
                     source_excludes: list[str] | None = None,
                     class_path_dirs: list[str] | None = None,
                     build_dependencies: list[str] | None = None, build_dependency_dirs: list[str] | None = None,
                     jvm_args: list[str] | None = None, target_args: list[str] | None = None,
                     runtime_env: dict[str, str] | None = None, runtime_setup_sh: str = "",
                     workdir_files: list[str] | None = None, target_method: str = "",
                     original_harness_path: str = "", native_sanitizers: list[str] | None = None,
                     build_sh_file: str = "", harness_code_file: str = "") -> dict:
    """Submit a JVM build recipe. Paths in class_path/project_classes are relative to $OUT.

    target_class is the fully qualified, separately compiled HARNESS class:
    either public static void fuzzerTestOneInput(byte[]) or an existing JUnit
    @FuzzTest class selected by target_method. It is not the library API class.
    Example: harness_path=fuzz/ParserFuzzer.java, target_class=fuzz.ParserFuzzer.
    instrumentation_includes matches upstream classes, e.g. org.example.**.
    New recipes map Java and Kotlin sources by declared package. Select source_languages explicitly
    when needed; source_roots and source_excludes disambiguate compiled modules
    and platform variants. Exclusions are exact source-relative files/directories.
    source_encoding selects the actual upstream character set; harness_encoding
    selects the retained harness bytes. Both default to UTF-8. Use the matching
    javac -encoding option in build_sh; FBV3_JVM_SOURCE_ENCODING and
    FBV3_JVM_HARNESS_ENCODING expose the retained values to that script.
    Every catch clause needs expected_exceptions=[{exception, reason, citations}].
    Cite a public/protected Java throws clause, @throws Javadoc, documented
    public exception type, or non-test API documentation. Imports, implementation
    throw statements, and tests
    expecting a runtime failure alone do not authorize swallowing it.
    Optional semantic_properties declare source-cited forbidden output bytes,
    an inclusive integer_range, or allowed_integers. Call
    fbv3.api.PropertyChecks.check(id, actualStringOrBytesOrLong) on the real API
    result and compile the harness with $FBV3_PROPERTY_CLASSPATH. FBv3 pins and
    adds that checker to the runtime automatically; do not list it in class_path.
    The build receives SRC=/work/project, OUT=/out, HARNESS=/harness, and
    JAZZER_HOME=/opt/jazzer. The harness is stored separately from upstream source.
    Optional runtime_files/workdir_files retain real configuration, resources and
    native libraries. runtime_setup_sh initializes real local services in an isolated
    per-execution working directory. build_dependencies/build_dependency_dirs retain
    third-party generator or compiler JARs for offline reproduction without adding
    them to the execution classpath. JVM arguments and runtime_env may use {runtime}
    for the retained runtime directory. target_method selects an existing JUnit
    @FuzzTest; original_harness_path verifies an unchanged upstream harness.
    For a large recipe, write UTF-8 source and shell files under /ws first.
    Pass build_sh="" with build_sh_file="/ws/..." and/or harness_code="" with
    harness_code_file="/ws/...". The submission reads and freezes their current
    contents; each file is limited to 1 MiB. Inline and file forms are exclusive.
    For large metadata too, write the complete JSON arguments to a workspace
    file and call submit_jvm_build_file instead.
    """
    from fbv3.jvm.evidence import validate_recipe, save
    from fbv3.jvm.seeding import _read
    submitted_files = {}
    def content(name, inline, filename):
        if not filename:
            return inline
        if inline:
            raise ValueError(name + " and " + name + "_file are mutually exclusive")
        raw = _read(_ws_root().resolve(), _to_host(filename), 1024 * 1024)
        submitted_files[name] = {"path": filename, "sha256": hashlib.sha256(raw).hexdigest()}
        return raw.decode("utf-8")
    build_sh = content("build_sh", build_sh, build_sh_file)
    harness_code = content("harness_code", harness_code, harness_code_file)
    value = validate_recipe(dict(build_sh=build_sh, target_class=target_class,
        harness_path=harness_path, harness_code=harness_code, class_path=class_path,
        project_classes=project_classes, instrumentation_includes=instrumentation_includes, notes=notes,
        expected_exceptions=[JvmExpectedException.model_validate(item).model_dump()
                             for item in expected_exceptions or []], harness_sources=harness_sources or {},
        semantic_properties=[JvmSemanticProperty.model_validate(item).model_dump()
                             for item in semantic_properties or []],
        runtime_files=runtime_files or [], source_roots=source_roots or [],
        source_languages=source_languages if source_languages is not None else ["java", "kotlin"],
        source_mapping=source_mapping, source_encoding=source_encoding, harness_encoding=harness_encoding,
        fault_format="fbv3-jvm-fault-v4",
        source_excludes=source_excludes or [], class_path_dirs=class_path_dirs or [], jvm_args=jvm_args or [],
        build_dependencies=build_dependencies or [], build_dependency_dirs=build_dependency_dirs or [],
        target_args=target_args or [], runtime_env=runtime_env or {}, runtime_setup_sh=runtime_setup_sh,
        workdir_files=workdir_files or [], target_method=target_method,
        original_harness_path=original_harness_path, native_sanitizers=native_sanitizers or []))
    save(_out() / "jvm-build.json", value)
    if submitted_files:
        save(_out() / "jvm-build-inputs.json", submitted_files)
    else:
        (_out() / "jvm-build-inputs.json").unlink(missing_ok=True)
    return {"ok": True, "recorded": True, **({"submitted_files": submitted_files} if submitted_files else {})}


@recorded
def submit_jvm_build_file(recipe_file: str) -> dict:
    """Submit a UTF-8 JSON file under /ws containing submit_jvm_build arguments.

    Write or amend the file with small exec calls first. The file is limited to
    4 MiB. Every field and source citation receives the same strict validation
    as the inline tool. Source-file arguments are supported, and an existing
    normalized jvm-build.json can be used as a starting point. The accepted
    recipe freezes the exact current contents and records the input file hash.
    """
    import inspect
    from typing import get_type_hints
    from pydantic import TypeAdapter
    from fbv3.jvm.evidence import fault_format, save
    from fbv3.jvm.seeding import _read

    def unique_object(pairs):
        value = {}
        for key, item in pairs:
            if key in value:
                raise ValueError("duplicate JVM recipe field: " + key)
            value[key] = item
        return value

    def invalid_constant(value):
        raise ValueError("non-finite JSON number in JVM recipe: " + value)

    raw = _read(_ws_root().resolve(), _to_host(recipe_file), 4 * 1024 * 1024)
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object,
                       parse_constant=invalid_constant)
    if not isinstance(value, dict):
        raise ValueError("JVM build recipe must be a JSON object")
    if "fault_format" in value:
        fault_format(value)
        del value["fault_format"]
    submit = submit_jvm_build.__wrapped__
    inspect.signature(submit).bind(**value)
    hints = get_type_hints(submit, include_extras=True)
    validated = {key: TypeAdapter(hints[key]).validate_python(item, strict=True)
                 for key, item in value.items()}
    result = submit(**validated)
    submitted_files = {**result.get("submitted_files", {}),
                       "recipe": {"path": recipe_file, "sha256": hashlib.sha256(raw).hexdigest()}}
    save(_out() / "jvm-build-inputs.json", submitted_files)
    return {**result, "submitted_files": submitted_files}


@recorded
def submit_jvm_review(approved: bool, evidence: str, citations: list[str], entry_setup_preserved: bool = False,
                      processing_chain_preserved: bool = False) -> dict:
    """Record an independent JVM harness review. Cite upstream /src/project/file:line
    and, when useful, the exact reviewed /ws/harness/file:line. At least one
    upstream citation is required; put explanations in evidence, not in paths."""
    if not evidence.strip() or not citations:
        raise ValueError("JVM review needs evidence and source citations")
    if approved and CTX.get("require_jvm_entry_setup_review") and not entry_setup_preserved:
        return {"ok": False, "error": "compare the selected entry setup with the actual input-processing receiver; approve only after setting entry_setup_preserved=true"}
    if approved and CTX.get("require_jvm_processing_chain_review"):
        from fbv3.jvm.processing_chain import prove
        chain = prove(CTX["jvm"])
        if not processing_chain_preserved or not chain["complete"]:
            return {"ok": False, "error": "verify every requested processing component and execute valid inputs with jvm_probe; approval requires processing_chain_preserved=true and measured coverage of every required method",
                    "processing_chain": chain}
    from fbv3.jvm.review_citations import checked
    cfg = CTX["jvm"]
    if all(key in cfg for key in ("source", "project", "recipe", "build_out")):
        citations = checked(Path(cfg["source"]), cfg["project"], cfg["recipe"],
                            Path(cfg["build_out"]).parent / "harness", citations,
                            runtime_files=cfg.get("runtime_files"))
    else:
        from fbv3.program_analysis import _citation
        from fbv3.jvm.source_encoding import source as encoding
        citations = [_citation(_ws_root() / "src", c, encoding=encoding(cfg.get("recipe", {})))[0]
                     for c in citations]
    from fbv3.jvm.evidence import save
    save(_out() / "jvm-review.json", dict(approved=approved, evidence=evidence, citations=citations,
                                         entry_setup_preserved=entry_setup_preserved,
                                         processing_chain_preserved=processing_chain_preserved))
    return {"ok": True, "recorded": True}


@recorded
def jvm_probe(input_path: str = "", generator_code: str = "", method: str = "",
              measure_coverage: bool = True) -> dict:
    """Execute one input with Jazzer and return its fault and measured coverage.

    Optionally select an exact compiled method or fully qualified class.method.
    The response gives counters, bounded method names, and the complete coverage.json
    and witness paths. Inspect those files with exec for all methods and source lines.
    Fresh precise coverage can upgrade an existing line-only context seed when
    its ordinary coverage and execution observations are unchanged; the original
    witness is retained.
    Set measure_coverage=false for a faster fresh fault-only execution after
    establishing reachability. It keeps the input and execution log, but cannot
    establish method/branch coverage or satisfy processing-chain evidence.
    """
    from fbv3.jvm.probe import execute, response
    resolved, error = _resolve_input(input_path, generator_code, "jvm-probe")
    if error:
        return {"ok": False, "error": error}
    value = execute(CTX, _to_host(resolved), _tool_timeout(180), measure_coverage=measure_coverage)
    if CTX.get("jvm", {}).get("context_guidance") and value.get("coverage"):
        from fbv3.jvm.guidance import Ledger
        seed, added = Ledger(CTX).require().measured(value)
        value["context_seed"] = {"sha256": seed["sha256"], "new_features": added}
    return response(value, method or (CTX.get("function") or {}).get("name", ""))


@recorded
def jvm_observe(java_source: str, input_path: str = "", generator_code: str = "") -> dict:
    """Compile and run an ordinary Java public-API observation in the pinned target JVM.

    Supply a complete source file declaring package fbv3.observe and public class
    Observation with public static void main(String[] args). args[0] is the
    read-only input file. When input_path and generator_code are both omitted,
    a recorded empty input is supplied for self-contained observations.
    Print genuine API results to stdout; use nested helper
    classes if needed. The actual target dependencies and JDK are available.
    Source, exact input, classes, compile/run logs and runtime identity are retained.
    This is diagnostic evidence, not Jazzer coverage or a confirmed finding.
    """
    from fbv3.jvm.observation import execute
    defaulted = not input_path and not generator_code
    if defaulted:
        generator_code = "def generate(n):\n    return b''\n"
    resolved, error = _resolve_input(input_path, generator_code, "jvm-observe")
    if error:
        return {"ok": False, "error": error}
    return {**execute(CTX, java_source, _to_host(resolved), _tool_timeout(180)), "input_defaulted": defaulted}


@recorded
def inspect_jvm_class(class_name: str, include_private: bool = False) -> dict:
    """Read hierarchy, constructors, and erased descriptors from the pinned target JVM.

    Use fully qualified binary names, including $ for nested classes. This
    resolves the actual runtime classpath and JDK without initializing the
    selected class. The retained witness binds signatures to the class resource
    hash; it does not establish public-input reachability or security impact.
    """
    from fbv3.jvm.class_info import execute
    return execute(CTX, class_name, _tool_timeout(180), include_private=include_private)


@recorded
def inspect_jvm_build_class(class_name: str, include_private: bool = False) -> dict:
    """Find actual dependency classes after a failed project build.

    A simple name returns hashed candidates from the recorded build outputs.
    A fully qualified binary name also resolves the real constructors and
    methods in the pinned compiler image, without initializing the class.
    This is available to the integrator after a real build failure.
    """
    from fbv3.jvm.build_symbols import inspect
    return inspect(CTX, class_name, _tool_timeout(180), include_private=include_private)


@recorded
def trace_jvm_calls(seed_sha256: str, methods: list[str], refresh: bool = False,
                    phase: Literal["return", "entry"] = "return") -> dict:
    """Observe entries or normal returns of exact compiled JVM methods or constructors.

    Select descriptors from query_call_graph and a measured seed hash from
    jvm_probe or read_seed_cov. The retained witness contains bounded actual
    arguments, return values, receiver types and caller stacks. Use phase=entry
    to capture mutable arguments before the call changes them. Exact <init>(...)V
    descriptors are accepted; a constructor entry does not prove completion. Entry
    and return observations are separate controlled executions, not paired invocations. Unobserved
    calls and exceptional exits remain unproven. Verified observations are
    reused unless refresh is true.
    """
    from fbv3.jvm.call_trace import execute
    return execute(CTX, seed_sha256, methods, _tool_timeout(180), refresh=refresh, phase=phase)


@recorded
def submit_jvm_assessment(status: Literal["complete", "incomplete"], evidence: str,
                          citations: list[str], remaining: str = "") -> dict:
    """Finish this assigned JVM method's source-cited assessment.

    Cite real /src/project/file:line locations, using ranges of at most 100
    lines. Use complete only when the assigned method's relevant input paths,
    contracts and hypotheses have been examined, with remaining="". Put optional
    follow-up observations outside that assigned work in evidence. If evidence
    or time is missing, use incomplete and explain the remaining work.
    """
    from fbv3.program_analysis import _citation
    from fbv3.jvm.source_encoding import source as encoding
    from fbv3.jvm.evidence import save
    if status not in ("complete", "incomplete"):
        return {"ok": False, "error": "status must be complete or incomplete"}
    if not evidence.strip():
        return {"ok": False, "error": "describe the JVM method's input paths, contracts and hypotheses actually examined"}
    if not citations:
        return {"ok": False, "error": "a JVM method assessment needs real source citations"}
    if status == "complete" and remaining.strip():
        return {"ok": False, "error": 'remaining must be "" for complete; use incomplete if assigned-method work '
                'remains, or put optional follow-up observations in evidence'}
    if status == "incomplete" and not remaining.strip():
        return {"ok": False, "error": "an incomplete assessment must explain the remaining work"}
    try:
        checked = [_citation(_ws_root() / "src", c, encoding=encoding(CTX.get("jvm", {}).get("recipe", {})))[0] for c in citations]
    except (ValueError, OSError) as exc:
        return {"ok": False, "error": str(exc)}
    assigned = (CTX.get("function") or {}).get("file", "").removeprefix("/src/")
    if assigned and not any(c.rsplit(":", 1)[0] == assigned for c in checked):
        return {"ok": False, "error": "cite the assigned method's source file"}
    save(_out() / "finder_assessment.json", dict(status=status, evidence=evidence, citations=checked, remaining=remaining))
    return {"ok": True, "recorded": True, "status": status}


TOOLS = {f.__name__: f for f in (
    exec, run_target, reach_probe, create_seed, coverage_frontier, read_seed_cov, submit_context, submit_mutator, report_attempt,
    guidance_status, query_call_graph, queue_condition, submit_condition_analysis, submit_condition_mutator, condition_status, submit_functions, submit_vh, submit_assessment,
    submit_verdict, create_poc, submit_poc, list_build_targets, build_harness, smoke_test, run_harness,
    submit_candidate, submit_recipe, submit_harness, submit_review, submit_report, submit_program_analysis, submit_program_candidate, submit_lg, submit_targets, build_project, submit_build,
    submit_policy_candidates, submit_path_audit, submit_production_review, submit_security_impact, verify_reproducer, submit_triage,
    submit_jvm_build, submit_jvm_build_file, submit_jvm_review, jvm_probe, jvm_observe, inspect_jvm_class, inspect_jvm_build_class, trace_jvm_calls, submit_jvm_assessment)}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--ctx", required=True)
    args = ap.parse_args()
    CTX.update(json.loads(Path(args.ctx).read_text()))
    from fastmcp import FastMCP

    server = FastMCP("fb")
    for name in CTX["tools"]:
        server.tool(TOOLS[name])
    server.run()


if __name__ == "__main__":
    main()
