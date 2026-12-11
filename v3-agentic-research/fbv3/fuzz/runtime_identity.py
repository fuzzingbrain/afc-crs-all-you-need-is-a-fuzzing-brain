"""Durable identities for the complete, copied target runtime."""

from __future__ import annotations

import json
from pathlib import Path

from fbv3.files import atomic_text
from fbv3.triage import bundle_fingerprint, sha256

FORMAT = "fbv3-target-runtime-v1"


def record(workspace: Path, binary: str, *, deadline=None) -> dict:
    value = {"format": FORMAT, "binary": binary, "builds": {}}
    for kind in ("address", "coverage"):
        directory = workspace / "out" / kind
        if (directory / binary).is_file():
            value["builds"][kind] = {"binary_sha256": sha256(directory / binary, deadline=deadline),
                "runtime_sha256": bundle_fingerprint(directory, deadline=deadline)}
    path = workspace / "state/runtime.json"
    if path.exists() and json.loads(path.read_text()) != value:
        raise ValueError("saved target runtime identity changed")
    atomic_text(path, json.dumps(value, indent=2) + "\n")
    return value


def compatible(previous: Path, current: Path, kind: str, binary: str, *, deadline=None) -> str | None:
    """Return the shared bundle digest, or decline unsafe evidence reuse.

    Older runs have no complete runtime record. Comparing both retained trees
    preserves their previous continuation behavior without inventing a
    historical bundle identity. New runs also check the original recorded hash.
    """
    prior = previous / "out" / kind
    if not (prior / binary).is_file() or not (current / binary).is_file():
        return None
    digest = bundle_fingerprint(prior, deadline=deadline)
    recorded = previous / "state/runtime.json"
    if recorded.exists():
        try:
            value = json.loads(recorded.read_text())
            expected = value["builds"][kind]
            if (value["format"] != FORMAT or value["binary"] != binary
                    or expected["runtime_sha256"] != digest):
                return None
        except (OSError, ValueError, KeyError, TypeError):
            return None
    if prior.resolve() != current.resolve() and bundle_fingerprint(current, deadline=deadline) != digest:
        return None
    return digest
