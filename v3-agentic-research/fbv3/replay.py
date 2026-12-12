"""Reproduce a saved finding or exported report without an agent login."""

from __future__ import annotations

import json
import os
import posixpath
import re
import shutil
import tarfile
import tempfile
import time
import uuid
import unicodedata
from pathlib import Path, PurePosixPath

from fbv3 import triage
from fbv3.bundles import _safe_name, verify_bundle
from fbv3.budget import BudgetExpired, remaining_timeout
from fbv3.config import ConfigError
from fbv3.fuzz.fuzzer import is_afl_target, reproduce
from fbv3.fuzz.signature import compute_signature
from fbv3.sandbox import docker


def _read(path: Path) -> dict:
    try:
        value = json.loads(path.read_text())
        if not isinstance(value, dict):
            raise ValueError("expected an object")
        return value
    except (OSError, ValueError) as exc:
        raise ConfigError(f"cannot read report metadata {path}: {exc}") from exc


def _host_path_rules(directory: Path) -> tuple[bool, bool, bool]:
    """Measure the destination filesystem, including case-insensitive mounts."""
    case = directory / ".fbv3-case-probe"
    normalized = directory / ".fbv3-unicode-\u00e9"
    try:
        case.touch(exist_ok=False)
        normalized.touch(exist_ok=False)
        return (os.name == "nt", not case.with_name(case.name.upper()).exists(),
                not normalized.with_name(unicodedata.normalize("NFD", normalized.name)).exists())
    finally:
        case.unlink(missing_ok=True)
        normalized.unlink(missing_ok=True)


def _check_host_layout(members: dict, rules: tuple[bool, bool, bool], *, deadline=None) -> None:
    """Reject names that the extraction filesystem would reinterpret or alias."""
    windows, case_sensitive, normalization_sensitive = rules
    observed = {}
    def check_windows(name):
        for part in name.split("/"):
            if windows and (part.startswith(" ") or part.endswith((" ", "."))
                    or any(ord(char) < 32 or char in ':*?"<>|\\' for char in part)
                    or re.fullmatch(r"(?i)(?:con|prn|aux|nul|conin\$|conout\$|com[1-9\u00b9\u00b2\u00b3]|lpt[1-9\u00b9\u00b2\u00b3])(?:\..*)?", part)):
                raise ConfigError(f"archive path is not representable on Windows: {name}; use the Linux toolbox")
    def check(name):
        check_windows(name)
        parts = name.split("/")
        for length in range(1, len(parts) + 1):
            prefix = "/".join(parts[:length])
            key = prefix if normalization_sensitive else unicodedata.normalize("NFD", prefix)
            if not case_sensitive:
                key = key.casefold()
            previous = observed.setdefault(key, prefix)
            if previous != prefix:
                raise ConfigError(f"archive paths alias on this filesystem: {previous} and {prefix}; use a case-sensitive Linux filesystem")
    for name in members:
        remaining_timeout(60, deadline)
        check(name)
    for name, item in members.items():
        remaining_timeout(60, deadline)
        if item.issym() or item.islnk():
            target = item.linkname
            if windows:
                # Normalizing foo./../bar first would hide an invalid component.
                for part in target.split("/"):
                    if part not in ("", ".", ".."):
                        check_windows(part)
            resolved = posixpath.normpath(posixpath.join(posixpath.dirname(name), target) if item.issym() else target)
            if resolved != ".":
                check(resolved)


def _extract(path: Path, destination: Path, *, deadline: float | None = None) -> None:
    if destination.exists() or destination.is_symlink():
        raise ConfigError(f"extraction destination already exists: {destination}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = Path(tempfile.mkdtemp(prefix=".fbv3-extract-", dir=destination.parent))
    try:
        with tarfile.open(path, "r:gz") as archive:
            # Python 3.11.2 (Debian 12) predates tarfile's extraction filters.
            # Validate the entire layout and write files before creating links.
            members = {}
            for item in archive:
                remaining_timeout(60, deadline)
                name = item.name.rstrip("/") if item.isdir() else item.name
                if not _safe_name(name) or name in members or not (item.isfile() or item.isdir() or item.issym() or item.islnk()):
                    raise ConfigError(f"unsafe or repeated archive entry: {name}")
                members[name] = item
            for name, item in members.items():
                if any(parent.as_posix() in members and not members[parent.as_posix()].isdir() for parent in PurePosixPath(name).parents):
                    raise ConfigError(f"archive entry has a non-directory parent: {name}")
                if item.issym() or item.islnk():
                    target = item.linkname
                    resolved = posixpath.normpath(posixpath.join(posixpath.dirname(name), target) if item.issym() else target)
                    if target.startswith("/") or "\\" in target or not _safe_name(resolved):
                        raise ConfigError(f"unsafe archive link: {name}")
                    if item.islnk() and (resolved not in members or not members[resolved].isfile()):
                        raise ConfigError(f"archive hardlink does not name a regular file: {name}")
            _check_host_layout(members, _host_path_rules(temporary), deadline=deadline)
            # All archive paths have been checked, and links are created only
            # after regular files. Avoid repeating mkdir/stat for thousands of
            # report entries sharing a directory on mounted filesystems.
            directories = {temporary}
            def ensure_directory(directory: Path) -> None:
                if directory not in directories:
                    directory.mkdir(parents=True, exist_ok=True)
                    directories.add(directory)
            for name, item in members.items():
                remaining_timeout(60, deadline)
                target = temporary / name
                ensure_directory(target.parent)
                if item.isdir():
                    ensure_directory(target)
                elif item.isfile():
                    with archive.extractfile(item) as source, target.open("xb") as output:
                        while block := source.read(1024 * 1024):
                            remaining_timeout(60, deadline)
                            output.write(block)
                    target.chmod((item.mode & 0o755) | 0o600)
            for name, item in members.items():
                remaining_timeout(60, deadline)
                if item.islnk():
                    os.link(temporary / posixpath.normpath(item.linkname), temporary / name)
                elif item.issym():
                    (temporary / name).symlink_to(item.linkname)
            for name, item in members.items():
                if item.issym() and not (temporary / name).resolve().is_relative_to(temporary):
                    raise ConfigError(f"archive symlink leaves the extracted tree: {name}")
            for name, item in members.items():
                if item.isdir():
                    (temporary / name).chmod((item.mode & 0o755) | 0o700)
        temporary.rename(destination)
    except BudgetExpired:
        raise
    except (OSError, tarfile.TarError, ValueError, RuntimeError) as exc:
        raise ConfigError(f"cannot extract saved report data: {exc}") from exc
    finally:
        if temporary.exists():
            shutil.rmtree(temporary)


def _select(root: Path, finding_id: str) -> Path:
    if (root / "triage.json").is_file():
        if finding_id and _read(root / "triage.json").get("id") != finding_id:
            raise ConfigError("the selected report directory has a different finding ID")
        return root
    directory = root / "results/findings"
    findings = sorted(p for p in directory.glob("*/triage.json") if p.is_file())
    if finding_id:
        findings = [p for p in findings if _read(p).get("id") == finding_id]
    if len(findings) != 1:
        choices = ", ".join(p.parent.name for p in findings) or "none"
        raise ConfigError(f"select one finding with --finding ID (available: {choices})")
    return findings[0].parent


def saved_fault(finding: Path) -> dict:
    expected = _read(finding / "crash.json") if (finding / "crash.json").is_file() else {}
    if (expected.get("crash_class") in {"stack-buffer-overflow", "stack-buffer-underflow"}
            or str(expected.get("crash_class", "")).startswith(("com.code_intelligence.jazzer.api.FuzzerSecurityIssue", "jvm-property:"))) and (finding / "sanitizer.log").is_file():
        expected["output_tail"] = (finding / "sanitizer.log").read_text(errors="replace")
    if expected.get("cycle") and "recursion_locations" not in expected and (finding / "sanitizer.log").is_file():
        from fbv3.fuzz.signature import recursion_locations
        expected["recursion_locations"] = sorted(recursion_locations({**expected,
            "output_tail": (finding / "sanitizer.log").read_text(errors="replace")}))
    if not expected.get("top_frames"):
        original = (finding / "sanitizer.log").read_text(errors="replace")
        signature = compute_signature(original, jvm_fault_format=expected.get("jvm_fault_format", "fbv3-jvm-fault-v1"))
        expected = {**expected, "crash_class": signature.crash_class, "top_frames": list(signature.frames), "output_tail": original}
    if not expected.get("crash_class") or not expected.get("top_frames"):
        raise ConfigError("the report has no located sanitizer fault to compare")
    return expected


def replay_report(report_path: Path, *, finding_id: str = "", harness: bool = False,
                  image: str = "", allow_image_change: bool = False, timeout_s: int = 600,
                  output: Path | None = None, deadline: float | None = None) -> dict:
    if timeout_s <= 0:
        raise ConfigError("--timeout must be positive")
    path = report_path.resolve()
    if not path.exists():
        raise ConfigError(f"report does not exist: {path}")
    root = (output or Path("reproductions") / (time.strftime("%Y%m%d-%H%M%S", time.gmtime()) + "-" + uuid.uuid4().hex[:8])).resolve()
    if root.exists():
        raise ConfigError(f"reproduction output already exists: {root}")
    if path.is_file():
        verify_bundle(path, deadline=deadline)
        root.mkdir(parents=True)
        selected = root / "report"
        _extract(path, selected, deadline=deadline)
    else:
        selected = path
    finding = _select(selected, finding_id)
    record = _read(finding / "triage.json")
    recipe = _read(finding / "build_recipe.json")
    manifest_path = finding.parent.parent / "environment/manifest.json"
    environment = record.get("verification_environment") or _read(manifest_path)
    artifact = finding / "crash_input.bin"
    if not artifact.is_file() or (record.get("input_sha256") and triage.sha256(artifact, deadline=deadline) != record["input_sha256"]):
        raise ConfigError("the saved crash input is missing or its SHA-256 does not match")
    expected = saved_fault(finding)
    saved = environment["runner" if harness else "toolchain"]
    if image:
        actual = triage._image_ref(image, deadline=deadline) if deadline is not None else triage._image_ref(image)
        if not actual.get("id"):
            raise ConfigError(f"requested reproduction image is not installed: {image}")
        exact = bool(actual["id"] == saved.get("id") or
                     (saved.get("content_sha256") and actual.get("content_sha256") == saved["content_sha256"]) or
                     (("@sha256:" in image or image.startswith("sha256:")) and
                      image in [saved.get("reference"), *(saved.get("digests") or [])]))
        if not exact and not allow_image_change:
            raise ConfigError("--image differs from the saved environment; use --allow-image-change to record the replacement")
        actual = {**actual, "original": saved, "changed": not exact}
    else:
        options = {"deadline": deadline} if deadline is not None else {}
        actual = triage.resolve_image(saved, saved.get("requested", ""), allow_change=allow_image_change, **options)
    root.mkdir(parents=True, exist_ok=True)
    run_id = "replay-" + uuid.uuid4().hex
    result = {"finding_id": record.get("id", finding.name), "mode": "harness" if harness else "production",
              "input_sha256": triage.sha256(artifact, deadline=deadline), "image": actual, "output": str(root), "matched": False}
    from fbv3.provenance import runtime_info
    result["fbv3"] = runtime_info()
    try:
        if harness:
            binary = recipe.get("binary", "")
            runtime = finding / "runtime"
            if not binary or Path(binary).name != binary or not (runtime / binary).is_file():
                raise ConfigError("the saved fuzzer binary is missing or invalid")
            if recipe.get("runtime_sha256") and triage.bundle_fingerprint(runtime, deadline=deadline) != recipe["runtime_sha256"]:
                raise ConfigError("the saved fuzzer runtime changed after triage")
            text, code = reproduce(image=actual["reference"], build_out=runtime, binary=binary,
                artifact=artifact, afl=is_afl_target(runtime, binary), run_id=run_id, timeout_s=remaining_timeout(timeout_s, deadline))
            (root / "output.log").write_text(text)
            result.update(exit_code=code, matched=triage.same_fault(expected, text, code))
            result["incomplete_reason"] = "" if result["matched"] else triage.failure_reason(text, code)
        else:
            bundle = finding / "reproducer"
            if not (bundle / "reproduce.sh").is_file():
                raise ConfigError("the finding has no production reproducer; use --harness for its saved fuzzer")
            reviewed = (record.get("production_review") or {}).get("bundle_sha256")
            if reviewed and triage.bundle_fingerprint(bundle, deadline=deadline) != reviewed:
                raise ConfigError("the production reproducer changed after its independent review")
            original = _read(manifest_path)
            archive = manifest_path.parent / "source.tar.gz"
            if original.get("source_sha256") and triage.sha256(archive, deadline=deadline) != original["source_sha256"]:
                raise ConfigError("the saved source archive SHA-256 does not match")
            _extract(archive, root / "source", deadline=deadline)
            result.update(triage.run_reproducer(image=actual["reference"], source=root / "source/src",
                artifact=artifact, bundle=bundle, out=root, expected=expected, run_id=run_id, timeout_s=remaining_timeout(timeout_s, deadline)))
    except Exception as exc:
        result["error"] = str(exc)
        raise
    finally:
        docker.kill_run_containers(run_id)
        triage._json(root / "reproduction.json", result)
    return result
