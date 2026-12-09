"""Exercise the installed CLI on an independently bounded output filesystem."""

import errno
import shutil
import subprocess
from pathlib import Path

from fbv3.files import atomic_text

root = Path("/limited")
assert root.is_dir() and shutil.disk_usage(root).free < 64 * 1024 * 1024
original = root / "existing-customer-data"
original.write_bytes(b"keep existing customer data\n")
destination = root / "new hunt" / "nested output"
result = subprocess.run([
    "fbv3", "scan", "https://github.com/zserge/jsmn.git", "--profile", "small",
    "--sessions", "1", "--budget", "1", "-o", str(destination),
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
filler.unlink()
atomic_text(original, "complete replacement\n")
assert original.read_text() == "complete replacement\n"
print("The installed CLI rejects low storage and preserves metadata after real disk exhaustion.")
