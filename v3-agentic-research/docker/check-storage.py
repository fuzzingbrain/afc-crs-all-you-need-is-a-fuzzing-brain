"""Exercise the installed CLI on an independently bounded output filesystem."""

import errno
import shutil
import subprocess
import threading
from pathlib import Path

from fbv3.common.files import RunStorageGuard, atomic_text

root = Path("/limited")
assert root.is_dir() and shutil.disk_usage(root).free < 64 * 1024 * 1024
original = root / "existing-customer-data"
original.write_bytes(b"keep existing customer data\n")
destination = root / "new hunt" / "nested output"
result = subprocess.run([
    "fbv3", "scan", "https://github.com/zserge/jsmn.git", "--language", "c",
    "--backend", "claude", "--profile", "small", "--time-limit", "1m", "-o", str(destination),
], cwd="/tmp", capture_output=True, text=True, timeout=30)
output = result.stdout + result.stderr
assert result.returncode == 2, output
assert "workspace disk" in output and str(destination) in output, output
assert "nothing was started" in output, output
assert " login:" not in output and "workspace image:" not in output, output
assert not destination.exists(), "a rejected scan created a run directory"
assert original.read_bytes() == b"keep existing customer data\n"

# Exhaust only the dedicated 32 MiB tmpfs. The kernel's actual ENOSPC is
# independent of FBv3's free-space calculation and metadata implementation.
filler = root / "fill-only-this-test-filesystem"
try:
    with filler.open("wb") as stream:
        while True:
            stream.write(b"\0" * (1024 * 1024))
except OSError as exc:
    assert exc.errno == errno.ENOSPC, exc
else:
    raise AssertionError("the bounded filesystem unexpectedly did not fill")
try:
    atomic_text(original, "replacement" * 8192)
except OSError as exc:
    assert exc.errno == errno.ENOSPC, exc
else:
    raise AssertionError("metadata publication unexpectedly succeeded on the full filesystem")
assert original.read_bytes() == b"keep existing customer data\n"
assert not list(root.glob(".fbv3-write-*")), "failed publication left a partial metadata file"
# Space can disappear between the CLI preflight and reservation creation.
startup_failures = []
startup = RunStorageGuard(root, startup_failures.append, minimum_mb=8, reserve_mb=4)
try:
    startup.start()
    assert len(startup_failures) == 1 and "workspace disk space exhausted" in startup.reason
finally:
    startup.close()
assert not list(root.glob(".fbv3-reserve-*"))
filler.unlink()
atomic_text(original, "complete replacement\n")
assert original.read_text() == "complete replacement\n"

# A different workload may fill a filesystem after preflight. Reserve actual
# blocks, then consume a fixed amount of this isolated mount and let the
# production monitor release enough space for final metadata.
stopped = threading.Event()
reasons = []
def stop(reason):
    reasons.append(reason)
    stopped.set()

guard = RunStorageGuard(root, stop, minimum_mb=8, reserve_mb=4, interval=0.02)
guard.start()
try:
    available = shutil.disk_usage(root).free
    with filler.open("wb") as stream:
        left = available - 65536
        while left > 0:
            chunk = b"\0" * min(left, 1024 * 1024)
            stream.write(chunk)
            left -= len(chunk)
    assert stopped.wait(5), "a running hunt ignored its exhausted output filesystem"
    assert len(reasons) == 1 and "workspace disk space exhausted" in reasons[0]
    assert str(root) in reasons[0]
    atomic_text(root / "final-result.json", '{"preserved":"' + "x" * (1024 * 1024) + '"}\n')
    assert (root / "final-result.json").stat().st_size > 1024 * 1024
finally:
    guard.close()
    filler.unlink(missing_ok=True)
assert not list(root.glob(".fbv3-reserve-*"))
print("The installed CLI rejects low storage and preserves results after real disk exhaustion.")
