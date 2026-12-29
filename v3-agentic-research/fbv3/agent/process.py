"""Identify only the isolated agent process groups created by this run."""

from __future__ import annotations

import os
import signal
from pathlib import Path

from fbv3.common.sandbox.docker import local_engine_id


def identity(pid: int) -> dict:
    try:
        root = Path("/proc") / str(pid)
        fields = (root / "stat").read_text().rsplit(")", 1)[1].split()
        return {"pid": pid, "group": int(fields[2]), "session": int(fields[3]), "start_ticks": fields[19],
                "uid": root.stat().st_uid, "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                "pid_namespace": os.readlink(root / "ns/pid")}
    except (OSError, ValueError, IndexError):
        return {}


def record(pid: int) -> dict:
    """What to save about a process, so that a later command can tell whether it still runs."""
    value = identity(pid)
    return {**value, "engine": local_engine_id()} if value else {}


def _elsewhere(saved: dict) -> str:
    """"" for a process of this system; "gone" when this machine has restarted since; "foreign" when that cannot be told."""
    current = identity(os.getpid())
    if not saved or not current or saved.get("uid") != current["uid"]:
        return "foreign"
    if saved.get("boot_id") != current["boot_id"]:
        return "gone" if saved.get("engine") and saved["engine"] == local_engine_id() else "foreign"
    return "" if saved.get("pid_namespace") == current["pid_namespace"] else "foreign"


def _same(saved: dict, actual: dict) -> bool:
    return bool(actual) and all(saved.get(key) == value for key, value in actual.items())


def stop_owned(saved: dict, *, stop: bool = True) -> str:
    """Return stopped/gone/foreign/unverified; never signal an unmatched PID."""
    if elsewhere := _elsewhere(saved):
        return elsewhere
    pid = saved.get("pid", 0)
    if not isinstance(pid, int) or pid <= 1 or pid == os.getpid() or saved.get("group") != pid or saved.get("session") != pid:
        return "unverified"
    actual = identity(pid)
    if not _same(saved, actual):
        return "gone"
    if stop:
        try:
            os.killpg(pid, signal.SIGKILL)
        except ProcessLookupError:
            return "gone"
        except PermissionError:
            return "unverified"
    return "stopped" if stop else "owned"


def terminate_owner(saved: dict) -> str:
    """Ask one verified orchestrator PID to stop through its SIGTERM handler."""
    if elsewhere := _elsewhere(saved):
        return elsewhere
    pid = saved.get("pid", 0)
    if type(pid) is not int or pid <= 1 or pid == os.getpid():
        return "unverified"
    descriptor = None
    try:
        if hasattr(os, "pidfd_open") and hasattr(signal, "pidfd_send_signal"):
            descriptor = os.pidfd_open(pid)
        if not _same(saved, identity(pid)):
            return "gone"
        if descriptor is not None:
            signal.pidfd_send_signal(descriptor, signal.SIGTERM)
        else:
            os.kill(pid, signal.SIGTERM)
        return "requested"
    except ProcessLookupError:
        return "gone"
    except (PermissionError, OSError):
        return "unverified"
    finally:
        if descriptor is not None:
            os.close(descriptor)


def owner_state(saved: dict) -> str:
    """Inspect an orchestrator identity without requiring an isolated group."""
    if elsewhere := _elsewhere(saved):
        return elsewhere
    pid = saved.get("pid", 0)
    if type(pid) is not int or pid <= 1:
        return "unverified"
    return "owned" if _same(saved, identity(pid)) else "gone"
