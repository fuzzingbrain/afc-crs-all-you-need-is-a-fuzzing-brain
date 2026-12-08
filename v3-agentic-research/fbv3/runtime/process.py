"""Identify only the isolated agent process groups created by this run."""

from __future__ import annotations

import os
import signal
from pathlib import Path


def identity(pid: int) -> dict:
    try:
        root = Path("/proc") / str(pid)
        fields = (root / "stat").read_text().rsplit(")", 1)[1].split()
        return {"pid": pid, "group": int(fields[2]), "session": int(fields[3]), "start_ticks": fields[19],
                "uid": root.stat().st_uid, "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                "pid_namespace": os.readlink(root / "ns/pid")}
    except (OSError, ValueError, IndexError):
        return {}


def stop_owned(saved: dict, *, stop: bool = True) -> str:
    """Return stopped/gone/foreign/unverified; never signal an unmatched PID."""
    current = identity(os.getpid())
    if not saved or not current or any(saved.get(key) != current.get(key) for key in ("boot_id", "pid_namespace", "uid")):
        return "foreign"
    pid = saved.get("pid", 0)
    if not isinstance(pid, int) or pid <= 1 or pid == os.getpid() or saved.get("group") != pid or saved.get("session") != pid:
        return "unverified"
    actual = identity(pid)
    if not actual or actual != saved:
        return "gone"
    if stop:
        try:
            os.killpg(pid, signal.SIGKILL)
        except ProcessLookupError:
            return "gone"
        except PermissionError:
            return "unverified"
    return "stopped" if stop else "owned"
