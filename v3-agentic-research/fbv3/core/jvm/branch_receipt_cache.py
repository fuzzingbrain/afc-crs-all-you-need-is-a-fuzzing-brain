"""Reuse a checked static edge inventory across independently measured inputs."""
from __future__ import annotations

import base64
import gzip
import hashlib
import json
import threading
from collections import OrderedDict
from pathlib import Path

MAX_RECEIPT_BYTES = 128 * 1024 * 1024
MAX_CACHE_BYTES = 16 * 1024 * 1024
MAX_CACHE_ENTRIES = 4


def _raw(path: Path) -> bytes:
    with (gzip.open(path, "rb") if path.suffix == ".gz" else path.open("rb")) as stream:
        raw = stream.read(MAX_RECEIPT_BYTES + 1)
    if len(raw) > MAX_RECEIPT_BYTES:
        raise ValueError("JVM branch receipt is too large")
    return raw


def identity(path: Path) -> tuple[str, str, bytes]:
    """Hash every static byte, separating only validated zero/one edge flags."""
    raw = _raw(path)
    static, flags = hashlib.sha256(), bytearray()
    for line in raw.decode("ascii").splitlines():
        if line.startswith("B\t"):
            fields = line.split("\t")
            if len(fields) != 11 or fields[8] not in ("0", "1"):
                raise ValueError("invalid JVM branch edge counters")
            flags.append(int(fields[8]))
            fields[8] = "0"
            line = "\t".join(fields)
        static.update(line.encode("ascii") + b"\n")
    return static.hexdigest(), hashlib.sha256(raw).hexdigest(), bytes(flags)


def _edge_ids(path: Path, records: list[dict]) -> list[str | None]:
    """Bind raw edge positions to the independently decoded selected inventory."""
    selected = {row["id"] for row in records}
    classes, result, found = {}, [], set()
    def text(value):
        return base64.b64decode(value, validate=True).decode("utf-8")
    for line in _raw(path).decode("ascii").splitlines():
        fields = line.split("\t")
        if fields[0] == "C":
            classes[text(fields[1])] = fields[2]
        elif fields[0] == "B":
            owner, method = text(fields[1]), text(fields[2])
            name = owner.replace("/", ".") + "." + method
            value = [classes[owner], name, int(fields[3]), int(fields[6])]
            edge = hashlib.sha256(json.dumps(value, separators=(",", ":")).encode()).hexdigest()
            result.append(edge if edge in selected else None)
            if edge in selected:
                found.add(edge)
    if found != selected:
        raise ValueError("JVM cached branch inventory does not match its raw receipt")
    return result


class ReceiptCache:
    """Bounded serialized metadata; it never stores an input's covered flags."""
    def __init__(self):
        self.entries = OrderedDict()
        self.bytes = 0
        self.lock = threading.Lock()

    def compact(self, static_key, receipt, exec_sha):
        key = (static_key, receipt[0])
        with self.lock:
            raw = self.entries.get(key)
            if raw is None:
                return None
            self.entries.move_to_end(key)
        metadata, edge_ids = json.loads(raw)
        if len(edge_ids) != len(receipt[2]):
            raise ValueError("JVM cached branch receipt count differs")
        covered = sorted(edge for edge, flag in zip(edge_ids, receipt[2]) if edge and flag)
        return {**metadata, "raw_sha256": receipt[1], "exec_sha256": exec_sha,
                "covered_edges": len(covered), "covered_ids": covered}

    def remember(self, static_key, receipt, path, compact, records):
        if compact.get("raw_sha256") != receipt[1]:
            raise ValueError("JVM branch evidence changed during cache publication")
        edge_ids = _edge_ids(path, records)
        if identity(path) != receipt:
            raise ValueError("JVM branch evidence changed during cache publication")
        if len(edge_ids) != compact["raw_edges"] or len(edge_ids) != len(receipt[2]):
            raise ValueError("JVM cached branch receipt count differs")
        covered = sorted(edge for edge, flag in zip(edge_ids, receipt[2]) if edge and flag)
        if covered != compact["covered_ids"] or len(covered) != compact["covered_edges"]:
            raise ValueError("JVM cached branch coverage differs")
        metadata = {k: v for k, v in compact.items()
                    if k not in ("raw_sha256", "exec_sha256", "covered_edges", "covered_ids")}
        raw = json.dumps((metadata, edge_ids), separators=(",", ":")).encode()
        if len(raw) > MAX_CACHE_BYTES:
            return
        key = (static_key, receipt[0])
        with self.lock:
            self.bytes -= len(self.entries.pop(key, b""))
            self.entries[key] = raw
            self.bytes += len(raw)
            while self.entries and (self.bytes > MAX_CACHE_BYTES or len(self.entries) > MAX_CACHE_ENTRIES):
                _, removed = self.entries.popitem(last=False)
                self.bytes -= len(removed)
