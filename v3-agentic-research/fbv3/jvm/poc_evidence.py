"""Check whether a retained probe supports its intended JVM hypothesis."""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from fbv3.jvm.evidence import digest, fault, fault_format, read_input

PROBE_FORMAT = "fbv3-jvm-input-probe-v2"


def intended_fault(finding: dict, expected_signature: str = "") -> bool:
    """Ordinary exceptions need an explicit match to the verified hypothesis."""
    if expected_signature:
        return bool(re.fullmatch(r"[0-9a-f]{16}", expected_signature)
                    and finding.get("signature_short") == expected_signature)
    kind = finding.get("class", "")
    return bool(finding.get("property_id") or re.fullmatch(
        r"com\.code_intelligence\.jazzer\.api\.FuzzerSecurityIssue(?:Low|Medium|High|Critical)", kind)
        or re.fullmatch(r"[a-z][a-z0-9-]+", kind))


def checked_probe(path: Path, cfg: dict, *, vh_id: str = "", session_id: str = "",
                  expected_signature: str | None = None) -> dict | None:
    """Recompute both hashes and fault identity before accepting probe evidence."""
    try:
        if any(p.is_symlink() for p in (path.parent, path, path.parent / "input", path.parent / "execution.log")):
            return None
        value = json.loads(path.read_text())
        if (not value.get("vh_id") or vh_id and value["vh_id"] != vh_id
                or value.get("runtime_sha256") != cfg["runtime_sha256"] or value.get("image") != cfg["image"]
                or value.get("execution_complete") is not True
                or session_id and (value.get("format") != PROBE_FORMAT or value.get("session_id") != session_id
                                   or value.get("role") != "poc")):
            return None
        if hashlib.sha256(read_input(path.parent / "input")).hexdigest() != value.get("input_sha256"):
            return None
        log = path.parent / "execution.log"
        if log.stat().st_size > 32 * 1024 * 1024 or digest(log) != value.get("log_sha256"):
            return None
        observed = fault(log.read_text(errors="replace"), cfg["recipe"]["target_class"],
                         format=fault_format(cfg["recipe"]))
        if not observed or observed != value.get("fault"):
            return None
        expected = value.get("expected_signature", "") if expected_signature is None else expected_signature
        return value if intended_fault(observed, expected) else None
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        return None
