"""Reuse completed seed work only when its exact inputs survive a continuation."""
from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import stat
from pathlib import Path, PurePosixPath, PureWindowsPath

from fbv3.jvm.evidence import MAX_INPUT, digest, read_input, save

FORMAT = "fbv3-jvm-seeding-v1"
RECEIPT = "jvm-seeding.json"


def _inside(root: Path, path: Path) -> Path:
    current = root
    for part in path.relative_to(root).parts:
        current = current / part
        if current.is_symlink():
            raise ValueError("saved JVM seeding path contains a symlink")
    return path


def _read(root: Path, path: Path, limit: int) -> bytes:
    path = _inside(root, path)
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise ValueError("saved JVM seeding evidence is not a bounded regular file")
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("saved JVM seeding evidence is too large")
    return raw


def from_session(root: Path, directory: Path, corpus: Path, runtime_hash: str, run_id: str) -> dict | None:
    """Describe actual create_seed outputs, without relying on their filenames."""
    try:
        directory.relative_to(root / "shared/sessions")
        context_raw = _read(root, directory / "ctx.json", 4 * 1024 * 1024)
        result_raw = _read(root, directory / "result.json", 4 * 1024 * 1024)
        report = _read(root, directory / "out/report.md", 1024 * 1024)
        seeds_raw = _read(root, directory / "out/seeds.jsonl", 8 * 1024 * 1024)
        context, result = json.loads(context_raw), json.loads(result_raw)
        if (context.get("run_id") != run_id or context.get("role") != "seed"
                or context.get("language") not in ("java", "jvm")
                or context.get("jvm", {}).get("runtime_sha256") != runtime_hash
                or result.get("session_id") != context.get("session_id")
                or result.get("role") != "seed" or result.get("status") != "completed"
                or len(report.decode("utf-8").strip()) < 200):
            return None
        inputs = {}
        for line in seeds_raw.splitlines():
            row = json.loads(line)
            name = row["corpus"]
            if (not isinstance(name, str) or not name or name in (".", "..")
                    or PurePosixPath(name).name != name or PureWindowsPath(name).name != name
                    or not re.fullmatch(r"[0-9a-f]{40}", row["sha1"])
                    or type(row["size"]) is not int or not 0 <= row["size"] <= MAX_INPUT):
                return None
            raw = read_input(_inside(root, corpus / name))
            if len(raw) != row["size"] or hashlib.sha1(raw).hexdigest() != row["sha1"]:
                return None
            inputs[hashlib.sha256(raw).hexdigest()] = len(raw)
        if not inputs:
            return None
        return {"format": FORMAT, "runtime_sha256": runtime_hash,
            "origin": {"run_id": run_id, "session_id": context["session_id"],
                "context_sha256": hashlib.sha256(context_raw).hexdigest(),
                "result_sha256": hashlib.sha256(result_raw).hexdigest(),
                "report_sha256": hashlib.sha256(report).hexdigest(),
                "seeds_sha256": hashlib.sha256(seeds_raw).hexdigest()},
            "report": report.decode("utf-8"),
            "inputs": [{"sha256": sha, "size": size} for sha, size in sorted(inputs.items())]}
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        return None


def _present(value: dict, corpus: Path, runtime_hash: str) -> bool:
    try:
        if (value.get("format") != FORMAT or value.get("runtime_sha256") != runtime_hash
                or not isinstance(value.get("inputs"), list) or not value["inputs"]
                or len(value["report"].strip()) < 200
                or not value["origin"]["run_id"] or not value["origin"]["session_id"]
                or any(not re.fullmatch(r"[0-9a-f]{64}", value["origin"][field])
                       for field in ("context_sha256", "result_sha256", "report_sha256", "seeds_sha256"))
                or hashlib.sha256(value["report"].encode("utf-8")).hexdigest() != value["origin"]["report_sha256"]):
            return False
        seen = set()
        for row in value["inputs"]:
            sha = row["sha256"]
            if (not re.fullmatch(r"[0-9a-f]{64}", sha) or sha in seen
                    or type(row["size"]) is not int or not 0 <= row["size"] <= MAX_INPUT):
                return False
            raw = read_input(corpus / sha)
            if len(raw) != row["size"] or hashlib.sha256(raw).hexdigest() != sha:
                return False
            seen.add(sha)
        return True
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        return False


def previous(root: Path, parent_id: str, analysis: dict, runtime_hash: str, corpus: Path) -> dict | None:
    """Read-only validation of a finished parent's retained seed session."""
    if analysis.get("runtime_sha256") != runtime_hash or analysis.get("seed_session_completed") is not True:
        return None
    try:
        database = _inside(root, root / "fbv3.sqlite")
        with sqlite3.connect(database.as_uri() + "?mode=ro", uri=True) as db:
            parent = db.execute("SELECT id,status FROM runs ORDER BY started_at DESC LIMIT 1").fetchone()
            if not parent or parent[0] != parent_id or parent[1] == "running":
                return None
            saved_sha = analysis.get("seed_session_receipt_sha256")
            if saved_sha:
                raw = _read(root, root / "results" / RECEIPT, 10 * 1024 * 1024)
                if hashlib.sha256(raw).hexdigest() != saved_sha:
                    return None
                value = json.loads(raw)
                return value if _present(value, corpus, runtime_hash) else None
            origin = db.execute("SELECT value FROM run_metadata WHERE key='original_directory'").fetchone()
            original = origin[0] if origin else str(root)
            kind = PureWindowsPath if PureWindowsPath(original).drive else PurePosixPath
            sessions = db.execute("SELECT id,session_dir FROM sessions WHERE scope='jvm' AND role='seed' "
                                  "AND subject='seeds' AND status='completed' ORDER BY created_at DESC").fetchall()
        from fbv3.jvm.recovery import accepted_campaign
        accepted = accepted_campaign(root)
        if not accepted or accepted[2] != runtime_hash:
            return None
        for session_id, saved in sessions:
            try:
                relative = kind(saved).relative_to(kind(original))
                directory = root.joinpath(*relative.parts)
                value = from_session(root, directory, accepted[0] / "corpus", runtime_hash, parent_id)
                if value and value["origin"]["session_id"] == session_id and _present(value, corpus, runtime_hash):
                    return value
            except (TypeError, ValueError):
                continue
    except (OSError, ValueError, TypeError, KeyError, sqlite3.Error):
        pass
    return None


def publish(root: Path, value: dict) -> str:
    path = root / "results" / RECEIPT
    save(path, value)
    return digest(path)
