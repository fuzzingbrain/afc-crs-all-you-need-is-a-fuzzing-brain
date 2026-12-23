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
RUN_TIMEOUT_S = 60  # one input on the fuzz target
PROBE_TIMEOUT_S = 240  # one input under gdb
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
    return CTX.get("container_workdir") or "/ws/sessions/" + _sdir().name + "/work"


def _env_run(detect_leaks: bool = False) -> dict:
    env = {"ASAN_OPTIONS": RUN_ASAN.replace("detect_leaks=0", "detect_leaks=1") if detect_leaks else RUN_ASAN, "UBSAN_OPTIONS": "print_stacktrace=1:halt_on_error=1",
           "MSAN_OPTIONS": "halt_on_error=1:print_stats=0"}
    return env


def _tool_timeout(limit: int) -> int:
    deadline = CTX.get("session_deadline")
    remaining = int(float(deadline) - time.monotonic()) if deadline is not None else limit
    if remaining < 1:
        raise TimeoutError("agent session budget exhausted")
    return min(limit, remaining)


def _dexec(argv: list[str], *, timeout: int, env: dict | None = None, workdir: str = "", stdin: bytes | None = None) -> dict:
    timeout = _tool_timeout(timeout)
    cmd = ["docker", "exec", *(["-i"] if stdin is not None else []), "-u", CTX.get("container_user") or docker.uid_gid(),
           "-w", workdir or _workdir()]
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
    raise RuntimeError("this session has no built fuzz target")


def _single_input_argv(binary: str, cinput: str, timeout: int = 0) -> list[str]:
    from fbv3.fuzz.fuzzer import is_afl_target
    host = _to_host(binary)
    if is_afl_target(host.parent, host.name):
        # AFL's standalone driver uses the one-file argument form. Passing
        # libFuzzer options can enter its persistent stdin loop instead.
        return [binary, cinput]
    return [binary, "-runs=1", *([f"-timeout={max(5, timeout - 10)}"] if timeout else []), cinput]


def _run_input(cinput: str, binary: str | None = None, *,
               keep_crash: bool = True, retain_output: bool = False, detect_leaks: bool = False) -> dict:
    res = _dexec(_single_input_argv(binary or _target_bin(), cinput, RUN_TIMEOUT_S),
                 timeout=RUN_TIMEOUT_S, env=_env_run(detect_leaks))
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
    if not crashed and "libFuzzer: timeout" in output:
        out["hung"] = True
        out["note"] = ("the target did not finish this input before the fuzzer's own time limit and was stopped. "
                       "It is no sanitizer crash and no clean run either; the stack shows where it was.")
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
    """Run a shell command (bash -lc) in your container, in your working directory.

    Your instructions say what the container holds. Use it to read code (rg, sed -n, grep) and run the
    tools that are there. A command is stopped after timeout_s seconds (at most 900). Output is capped at
    20k characters.
    """
    timeout_s = max(1, min(int(timeout_s), 900))
    res = _dexec(["bash", "-lc", command], timeout=timeout_s + 5)
    return {"exit_code": res["exit_code"], "timed_out": res["timed_out"],
            "stdout": _tail(res["stdout"]), "stderr": _tail(res["stderr"], 6000)}


@recorded
def run_target(input_path: str = "", generator_code: str = "", detect_leaks: bool = False) -> dict:
    """Run the fuzz target once on one input and report whether a sanitizer fired or the target hung.

    Give input_path (a file under /ws, e.g. one you wrote in your work dir) or generator_code
    defining `def generate(n: int) -> bytes` (called with n=1). The result binds
    the retained read-only input, full output log and target runtime by SHA-256.
    An incomplete execution cannot establish a clean negative result.
    detect_leaks=true also reports memory that is still allocated when the run ends.
    """
    path, err = _resolve_input(input_path, generator_code, "run")
    if err:
        return {"ok": False, "error": err}
    from fbv3.fuzz.target_witness import run
    result = run(sys.modules[__name__], path, **({"detect_leaks": True} if detect_leaks else {}))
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
    deadline = time.monotonic() + PROBE_TIMEOUT_S
    argv = ["gdb", "-q", "-batch", "-nx", "-ex", "set pagination off", "-ex", "set breakpoint pending on",
            "-ex", f"break {target}", "-ex", "run", "-ex", "bt 25", "-ex", "info args",
            "--args", *_single_input_argv(binary, path)]
    gdb = _dexec(argv, timeout=PROBE_TIMEOUT_S, env={"ASAN_OPTIONS": GDB_ASAN, "LC_ALL": "C"})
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
        out["note"] = (f"gdb did not finish within {PROBE_TIMEOUT_S}s, so this says nothing about whether the "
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
        for row in indexed:
            for alias in function_aliases(symbol) | {row.get("written_name") or symbol}:
                aliases.setdefault(alias, []).append(row)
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


@recorded
def submit_api_report(report: dict[str, dict[str, dict]]) -> dict:
    """Submit the API research: {entry function: {"P2.1": {"claim": str, "evidence": ["file:line", ...]}, ...}}.

    Answer P2.1 to P2.11 for every entry function of the logic group. Evidence is file:line or
    file:start-end (at most 100 lines) relative to /src. When an item demands nothing, say so and why,
    and cite the code that shows it. Send the report in parts, a few items per call: accepted items are
    kept, and the reply lists the items still missing and what is wrong with the rejected ones.
    """
    from fbv3.harness.checks import merge_report
    draft = _ws_root() / "state/api-reports" / (CTX["harness"] + ".json")
    try:
        known = json.loads(draft.read_text())
    except (OSError, ValueError):
        known = {}
    merged, problems, missing = merge_report(known, report, CTX["entry_functions"], _ws_root() / "src")
    draft.parent.mkdir(parents=True, exist_ok=True)
    atomic_text(draft, json.dumps(merged, ensure_ascii=False))
    if problems or missing:
        return {"ok": False, "error": "the report is not complete yet; accepted items are kept, send only the rest",
                "problems": problems[:60], "missing": missing}
    atomic_text(_out() / "api_report.json", json.dumps(merged, indent=2, ensure_ascii=False) + "\n")
    return {"ok": True, "recorded": True}


def _draft_sources() -> dict[str, str]:
    """The harness's draft and its further files, by name."""
    from fbv3.harness.sources import is_part
    draft = _to_host(CTX["draft"])
    if not _workspace_path(draft).is_file() or draft.stat().st_size > 1024 * 1024:
        raise ValueError("it must be a regular file of at most 1 MiB")
    parts = {p.name: _workspace_path(p).read_text() for p in sorted(draft.parent.iterdir()) if is_part(p.name, draft.name)}
    if len(parts) > 16 or sum(map(len, parts.values())) > 1024 * 1024:
        raise ValueError("at most 16 further files and 1 MiB in all")
    return {draft.name: draft.read_text(), **parts}


def _draft_change(answer: str) -> str:
    """Why a result about the built version cannot be accepted: the draft is no longer its source."""
    built = {Path(path).name: _to_host(path).read_text() for path in CTX["version_sources"]}
    try:
        if _draft_sources() == built:
            return ""
    except (OSError, ValueError):
        pass  # deleted or unreadable is a change too
    return (f"the draft is no longer the source of version {CTX['version']}, which is what this round is about. "
            f"If you changed it because version {CTX['version']} is wrong, {answer}. Otherwise restore it from "
            + ", ".join(CTX["version_sources"]))


@recorded
def submit_harness_code(notes: str = "") -> dict:
    """Submit the harness source you wrote to its draft file. It is checked at once; nothing is built here.

    notes: include directories, libraries and setup the build needs. A rejected submission is not a new
    version: fix the reported errors in the draft and submit again.
    """
    from fbv3.harness.principles import static_findings
    try:
        parts = _draft_sources()
        code = parts.pop(Path(CTX["draft"]).name)
    except (OSError, ValueError) as exc:
        return {"ok": False, "error": f"cannot read {CTX['draft']}: {exc}"}
    if not code.strip():
        return {"ok": False, "error": f"{CTX['draft']} is empty; write the complete source there"}
    findings = [f.to_dict() for f in static_findings("\n".join((code, *parts.values())), CTX.get("sanitizers", ["address"]),
                                                      CTX["language"])]
    if any(f["severity"] == "error" for f in findings):
        return {"ok": False, "error": "the static check rejected this source", "findings": findings}
    atomic_text(_out() / "harness_code.json", json.dumps({
        "harness": CTX["harness"], "path": CTX["harness_path"], "code": code, "parts": parts, "notes": notes,
        "sha256": hashlib.sha256(code.encode()).hexdigest()}, ensure_ascii=False) + "\n")
    return {"ok": True, "submitted": [CTX["harness_path"], *parts], "findings": findings}


@recorded
def submit_point_tests(tests: list[dict]) -> dict:
    """Finish the single-point tests and the seeds of this round with ONE call.

    tests: [{"item": "P1.6", "result": "passed" | "harness_fault" | "library_crash" | "inconclusive",
    "observation": str, "input": "/ws/... (required for library_crash)"}]. harness_fault means the harness
    itself is wrong: it breaks a P1/P2 item, or the input never reaches the target API although it should.
    Without a harness_fault, create seeds with create_seed before calling this.
    """
    from fbv3.harness.checks import point_test_errors
    errors = point_test_errors(tests, CTX["language"])
    for n, test in enumerate(tests if not errors else [], 1):
        if test.get("input") and not _to_host(test["input"]).is_file():
            errors.append(f"test {n}: {test['input']} does not exist")
    fault = not errors and any(t["result"] == "harness_fault" for t in tests)
    if not errors and not fault and not (_out() / "seeds.jsonl").is_file():
        errors.append("no harness fault was found, so this round needs seeds: call create_seed first")
    if not errors and not fault and (change := _draft_change("report that item as harness_fault")):
        errors.append(change)
    if errors:
        return {"ok": False, "error": f"{len(errors)} problem(s)", "problems": errors}
    atomic_text(_out() / "point_tests.json", json.dumps(
        {"harness_fault": fault, "tests": tests}, indent=2, ensure_ascii=False) + "\n")
    return {"ok": True, "recorded": True, "harness_fault": fault}


@recorded
def submit_adversarial_probing_decision(decision: Literal["submit", "change", "continue"], reason: str) -> dict:
    """Choose the next step after reading this round's results.

    submit: the harness is finished. change: the harness source has to change. continue: keep the harness
    and test other points next round. submit is only possible when the submission threshold is met.
    """
    if not reason.strip():
        return {"ok": False, "error": "give the reason, based on this round's results"}
    if decision == "submit" and CTX["submission_gaps"]:
        return {"ok": False, "error": "the submission threshold is not met; choose change or continue",
                "problems": CTX["submission_gaps"]}
    if decision != "change" and (change := _draft_change("choose change")):
        return {"ok": False, "error": change}
    atomic_text(_out() / "adversarial_probing_decision.json", json.dumps({"decision": decision, "reason": reason}) + "\n")
    return {"ok": True, "recorded": True}


@recorded
def submit_base(base: str, reason: str) -> dict:
    """Choose the base image this project is built and run on, and say what in the project calls for it."""
    if base not in CTX["bases"]:
        return {"ok": False, "error": "choose one of: " + ", ".join(CTX["bases"])}
    if not reason.strip():
        return {"ok": False, "error": "say which file or setting of the project calls for this base"}
    if (_out() / "recipe.json").is_file():
        return {"ok": False, "error": "this session already submitted; finish now"}
    atomic_text(_out() / "recipe.json", json.dumps({"base": base, "reason": reason.strip()}))
    return {"ok": True, "base": base, "next": "finish this session now"}


@recorded
def submit_recipe(install: str, common: str, links: dict[str, str]) -> dict:
    """Submit the bash commands that install what the build needs ("" when nothing is missing), the ones
    that build the project once, and one link block per harness, keyed by harness name."""
    if set(links) != set(CTX["batch_harnesses"]) or not all(v.strip() for v in links.values()):
        return {"ok": False, "error": "give exactly one non-empty link block for each harness: " + ", ".join(CTX["batch_harnesses"])}
    from fbv3.build.batch import syntax_errors
    recipe = {"install": install, "common": common, "links": links}
    if errors := syntax_errors(recipe):
        return {"ok": False, "error": "bash cannot parse the recipe; fix it and submit again", "errors": errors}
    atomic_text(_out() / "recipe.json", json.dumps(recipe))
    return {"ok": True, "submitted": list(links)}


@recorded
def submit_report(report: str) -> dict:
    """Finish the session with a markdown report of what was tested and observed."""
    if len(report.strip()) < 200:
        return {"ok": False, "error": "the report is too short to be useful; cover every section asked for"}
    atomic_text(_out() / "report.md", report)
    return {"ok": True, "recorded": True, "chars": len(report)}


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
                      production_oracle: ProductionFileOracle | ProductionHttpOracle | ProductionCodeExecutionOracle | None = None) -> dict:
    """Preserve and run a production CLI/minimal-app reproducer. The directory must
    be under your session work directory and contain build.sh and run.sh. Use FBV3_SOURCE,
    FBV3_INPUT, FBV3_BUNDLE and FBV3_OUTPUT in those scripts. An optional generate_poc.py
    takes one output-path argument and must regenerate exactly FBV3_INPUT. Otherwise
    an exact-input generator is supplied. Returns a reproduction_id
    to pass to submit_triage. Alternatively, omit bundle_dir and submit build_sh,
    run_sh, and files={relative_name: source_text} directly. FBv3 creates the exact
    input generator and runs the same independent verification. All inputs, build
    outputs and full logs are retained. For JVM projects, runtime_dependencies
    lists exact third-party JAR paths from the recorded JVM classpath. Verified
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
    itself must not create that witness. Independent source review remains required."""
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
    establish method or branch coverage.
    """
    from fbv3.jvm.probe import execute, response
    resolved, error = _resolve_input(input_path, generator_code, "jvm-probe")
    if error:
        return {"ok": False, "error": error}
    value = execute(CTX, _to_host(resolved), _tool_timeout(180), measure_coverage=measure_coverage)
    if value.get("fault"):
        _keep_crashing_input(resolved, value["fault"]["signature_short"])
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
    from fbv3.citations import source_citation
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
        checked = [source_citation(_ws_root() / "src", c, encoding=encoding(CTX.get("jvm", {}).get("recipe", {})))[0] for c in citations]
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
    submit_verdict, create_poc, submit_poc, submit_api_report, submit_harness_code, submit_point_tests, submit_adversarial_probing_decision, submit_base, submit_recipe, submit_report, submit_lg,
    submit_policy_candidates, submit_path_audit, submit_production_review, submit_security_impact, verify_reproducer, submit_triage,
    jvm_probe, jvm_observe, inspect_jvm_class, trace_jvm_calls, submit_jvm_assessment)}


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
