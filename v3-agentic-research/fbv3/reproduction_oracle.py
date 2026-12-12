"""Independently observe non-crashing production effects of saved JVM findings."""
from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import stat
from pathlib import Path, PurePosixPath

from fbv3.config import ConfigError
from fbv3.files import atomic_text
from fbv3.jvm.evidence import relative

NAME = ".fbv3-oracle.json"
READY = ".fbv3-oracle-ready"
RECEIPT = ".fbv3-http-receipt.json"
OBSERVER = ".fbv3-http-observer.py"
FORMAT = "fbv3-production-oracle-v1"
MAX_WITNESS = 4 * 1024 * 1024


def validate(spec: dict) -> dict:
    if isinstance(spec, dict) and spec.get("kind") == "property_output":
        from fbv3.jvm.properties import ID_PATTERN
        if (set(spec) != {"kind", "property_id", "path", "sha256"}
                or not isinstance(spec.get("property_id"), str) or not re.fullmatch(ID_PATTERN, spec["property_id"])
                or not isinstance(spec.get("path"), str) or not re.fullmatch(r"[0-9a-f]{64}", str(spec.get("sha256", "")))):
            raise ConfigError("property_output needs the declared property_id, output path and exact output SHA-256")
        path = relative(spec["path"])
        if PurePosixPath(path).parts[0].startswith(".fbv3-") or path == "input.bin":
            raise ConfigError("property output uses a reserved output path")
        return {**spec, "path": path}
    if isinstance(spec, dict) and spec.get("kind") == "http_request":
        if (set(spec) != {"kind", "port", "method", "path"}
                or type(spec["port"]) is not int or not 1 <= spec["port"] <= 65535
                or not isinstance(spec["method"], str)
                or spec["method"] not in {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}
                or not isinstance(spec["path"], str) or not spec["path"].startswith("/")
                or spec["path"].startswith("//") or len(spec["path"]) > 8192
                or any(ord(char) < 33 or ord(char) > 126 for char in spec["path"])):
            raise ConfigError("http_request oracle needs a loopback port, HTTP method and exact request path")
        return dict(spec)
    if isinstance(spec, dict) and spec.get("kind") == "code_execution_file":
        if (set(spec) != {"kind", "path", "sha256"}
                or not isinstance(spec["path"], str)
                or not isinstance(spec["sha256"], str)
                or not re.fullmatch(r"[0-9a-f]{64}", spec["sha256"])):
            raise ConfigError("code_execution_file needs path and witness SHA-256")
        path = relative(spec["path"])
        if PurePosixPath(path).parts[0].startswith(".fbv3-") or path == "input.bin":
            raise ConfigError("code execution witness uses a reserved output path")
        return {"kind": "code_execution_file", "path": path, "sha256": spec["sha256"]}
    if not isinstance(spec, dict) or set(spec) != {"kind", "path", "allowed_directory", "sha256"}:
        raise ConfigError("file_created oracle needs kind, path, allowed_directory and sha256")
    if spec["kind"] != "file_created" or not re.fullmatch(r"[0-9a-f]{64}", str(spec["sha256"])):
        raise ConfigError("unsupported production oracle or invalid witness SHA-256")
    path, allowed = relative(spec["path"]), relative(spec["allowed_directory"])
    p, a = PurePosixPath(path), PurePosixPath(allowed)
    if p == a or a in p.parents or p in a.parents or p.parts[0].startswith(".fbv3-") or path == "input.bin":
        raise ConfigError("file_created witness must be outside the permitted output directory")
    return {"kind": "file_created", "path": path, "allowed_directory": allowed, "sha256": spec["sha256"]}


def _digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _fault_identity(expected: dict, spec: dict) -> str:
    """Bind a consequence to a real, source-located Jazzer finding."""
    from fbv3.fuzz.signature import compute_signature
    kind = expected.get("crash_class", "")
    output = expected.get("output_tail", "")
    if spec["kind"] == "property_output":
        from fbv3.jvm.properties import API_EXCEPTION, PROPERTY_CLASS, validate_binding, violation
        if not isinstance(output, str):
            raise ConfigError("property_output requires the original JVM diagnostic")
        property = validate_binding(expected.get("semantic_property"))
        actual = compute_signature(output, jvm_fault_format=expected.get("jvm_fault_format", "fbv3-jvm-fault-v1"))
        frames = expected.get("top_frames") or []
        if (property["id"] != spec["property_id"] or kind != PROPERTY_CLASS + property["id"]
                or violation(API_EXCEPTION, output) != property["id"] or actual.crash_class != kind
                or not actual.frames or not frames or tuple(frames[0]) != actual.frames[0]
                or frames[0] != property["assertion_frame"]):
            raise ConfigError("property_output is not bound to the original declared JVM property fault")
        return actual.key
    prefix = "com.code_intelligence.jazzer.api.FuzzerSecurityIssue"
    if spec["kind"] == "file_created":
        diagnostic = r"File path traversal:"
    elif spec["kind"] == "code_execution_file":
        diagnostic = r"(?:Script Engine Injection:|OS Command Injection(?:\s|$))"
    else:
        diagnostic = (r"Server Side Request Forgery \(SSRF\)\s+Attempted connection to: (?:127\.0\.0\.1|localhost):"
                      + str(spec["port"]) + r"(?:\s|$)")
    if (kind not in {prefix + severity for severity in ("Low", "Medium", "High", "Critical")}
            or not isinstance(output, str)
            or not re.search(r"Java Exception:\s*" + re.escape(kind) + r": " + diagnostic, output)):
        raise ConfigError(spec["kind"] + " oracle requires the matching original Jazzer diagnostic")
    actual = compute_signature(output, jvm_fault_format=expected.get("jvm_fault_format", "fbv3-jvm-fault-v1"))
    frames = expected.get("top_frames") or []
    if actual.crash_class != kind or not actual.frames or not frames or tuple(frames[0]) != actual.frames[0]:
        raise ConfigError("production oracle is not bound to the original located fault")
    return actual.key


def configure(bundle: Path, artifact: Path, expected: dict, spec: dict) -> dict:
    if not all((bundle / name).is_file() for name in ("build.sh", "run.sh")):
        raise ConfigError("production oracles require separate build.sh and run.sh")
    spec = validate(spec)
    data = {"format": FORMAT, "oracle": spec, "input_sha256": _digest(artifact),
            "fault_signature": _fault_identity(expected, spec)}
    if spec["kind"] == "property_output":
        from fbv3.jvm.properties import validate_binding
        data["semantic_property"] = validate_binding(expected["semantic_property"])
    atomic_text(bundle / NAME, json.dumps(data, indent=2, sort_keys=True) + "\n")
    return data


def read(bundle: Path, artifact: Path, expected: dict | None = None) -> dict | None:
    path = bundle / NAME
    if not path.exists() and not path.is_symlink():
        return None
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 128 * 1024:
        raise ConfigError("invalid production oracle metadata")
    data = json.loads(path.read_text())
    if (not isinstance(data, dict) or data.get("format") != FORMAT
            or data.get("input_sha256") != _digest(artifact)):
        raise ConfigError("production oracle does not match the saved input")
    data["oracle"] = validate(data.get("oracle"))
    if data["oracle"]["kind"] == "property_output":
        from fbv3.jvm.properties import PROPERTY_CLASS, validate_binding
        property = validate_binding(data.get("semantic_property"))
        if (property["id"] != data["oracle"]["property_id"]
                or not str(data.get("fault_signature", "")).startswith(PROPERTY_CLASS + property["id"] + "|")
                or expected is not None and property != validate_binding(expected.get("semantic_property"))):
            raise ConfigError("production oracle semantic property changed")
    if expected is not None and data.get("fault_signature") != _fault_identity(expected, data["oracle"]):
        raise ConfigError("production oracle does not match the saved fault")
    return data


def token(data: dict) -> str:
    return hashlib.sha256(json.dumps(data, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def guard(data: dict | None) -> str:
    if data is None:
        return ""
    name = RECEIPT if data["oracle"]["kind"] == "http_request" else data["oracle"]["path"]
    path = '"$FBV3_OUTPUT"/' + shlex.quote(name)
    return ('if test -e ' + path + ' || test -L ' + path + '; then\n'
            '  printf "Production oracle witness already exists before execution.\\n" >&2\n'
            '  exit 125\nfi\n'
            'printf "%s\\n" ' + shlex.quote(token(data)) + ' > "$FBV3_OUTPUT/' + READY + '"\n')


def execution(bundle: Path, data: dict | None) -> str:
    """Install the trusted standalone observer for exported offline bundles."""
    if data and data["oracle"]["kind"] == "http_request":
        source = Path(__file__).with_name("http_observer.py")
        atomic_text(bundle / OBSERVER, source.read_text(encoding="utf-8"))
        return 'exec python3 "$FBV3_BUNDLE/' + OBSERVER + '"\n'
    return 'exec bash "$FBV3_BUNDLE/run.sh"\n'


def _read_regular(root: Path, name: str, limit: int) -> bytes:
    """Walk through directory descriptors without following any symlink."""
    parts = PurePosixPath(name).parts
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    def read_fd(fd):
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
                raise ValueError("witness is not a bounded regular file")
            content = stream.read(limit + 1)
            if len(content) > limit:
                raise ValueError("witness exceeds the size limit")
            return content
    if os.open not in os.supports_dir_fd:
        # Native Windows has no openat. The container has already stopped, so
        # reject links/reparse aliases before opening the retained output.
        path = root
        for part in parts:
            path = path / part
            info = path.lstat()
            if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
                raise ValueError("witness path contains a symbolic link or reparse point")
        if not path.resolve().is_relative_to(root.resolve()):
            raise ValueError("witness leaves the production output directory")
        return read_fd(os.open(path, flags))
    directory = os.open(root, flags | os.O_DIRECTORY)
    try:
        for part in parts[:-1]:
            child = os.open(part, flags | os.O_DIRECTORY, dir_fd=directory)
            os.close(directory)
            directory = child
        fd = os.open(parts[-1], flags, dir_fd=directory)
        return read_fd(fd)
    finally:
        os.close(directory)


def observe(work: Path, data: dict, *, phase: str, exit_code: int) -> dict:
    spec = data["oracle"]
    result = {"format": FORMAT, **spec,
              "input_sha256": data["input_sha256"], "fault_signature": data["fault_signature"],
              "matched": False, "requires_source_review": True}
    if spec["kind"] != "http_request":
        result["expected_sha256"] = result.pop("sha256")
    try:
        if phase != "run" or not 0 <= exit_code <= 125:
            raise ValueError("production execution did not finish")
        if _read_regular(work, READY, 128).decode().strip() != token(data):
            raise ValueError("the pre-execution witness check is missing or changed")
        if spec["kind"] == "http_request":
            receipt = json.loads(_read_regular(work, RECEIPT, MAX_WITNESS))
            if (not isinstance(receipt, dict) or receipt.get("format") != "fbv3-http-receipt-v1"
                    or receipt.get("token") != token(data) or receipt.get("exit_code") != exit_code
                    or receipt.get("completed") is not True or not isinstance(receipt.get("requests"), list)
                    or len(receipt["requests"]) > 32):
                raise ValueError("HTTP observer did not record a completed matching execution")
            result["requests"] = receipt["requests"]
            result["matched"] = any(isinstance(row, dict) and row.get("method") == spec["method"]
                                    and row.get("path") == spec["path"] for row in receipt["requests"])
            if not result["matched"]:
                result["reason"] = "the expected loopback HTTP request was not observed"
            return result
        if spec["kind"] == "file_created":
            allowed = work / spec["allowed_directory"]
            if not allowed.is_dir() or any((work / p).is_symlink() for p in
                    [PurePosixPath(spec["allowed_directory"]), *PurePosixPath(spec["allowed_directory"]).parents] if str(p) != "."):
                raise ValueError("permitted output directory is missing or contains a symlink")
        content = _read_regular(work, spec["path"], MAX_WITNESS)
        result.update(size=len(content), sha256=hashlib.sha256(content).hexdigest())
        result["matched"] = result["sha256"] == spec["sha256"]
        if spec["kind"] == "property_output":
            from fbv3.jvm.properties import matches
            result["property_check"] = data["semantic_property"]["check"]
            result["property_violated"] = matches(result["property_check"], content)
            result["matched"] = result["matched"] and result["property_violated"]
        if not result["matched"]:
            result["reason"] = ("ordinary API output does not match the bound property violation"
                                if spec["kind"] == "property_output" else "created file differs from the expected content")
    except (OSError, ValueError, UnicodeError) as exc:
        result["matched"] = False
        result["reason"] = str(exc)
    return result
