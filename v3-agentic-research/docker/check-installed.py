"""Verify the installed distribution independently of the source checkout."""

import hashlib
import importlib.metadata
import os
import re
import shutil
import subprocess
import sys
import sysconfig
import tempfile
from pathlib import Path

import fbv3


def files(root):
    return {path.relative_to(root).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in root.rglob("*") if path.is_file() and "__pycache__" not in path.parts}


source = Path(sys.argv[1]).resolve(strict=True)
installed = Path(fbv3.__file__).resolve().parent
assert installed != source and installed.is_relative_to(Path(sysconfig.get_paths()["purelib"]).resolve()), installed
assert files(installed) == files(source), "installed wheel differs from the selected source"
distribution = importlib.metadata.distribution("fbv3")
entries = {entry.name: entry.value for entry in distribution.entry_points if entry.group == "console_scripts"}
assert entries.get("fbv3") == "fbv3.cli:main"
assert entries.get("fbv3-container") == "fbv3.container_cli:main"
executable = shutil.which("fbv3", path=sysconfig.get_path("scripts"))
assert executable, "the installed console entry point is missing"
environment = {key: value for key, value in os.environ.items() if key not in ("PYTHONPATH", "PYTHONHOME")}
environment["PYTHONNOUSERSITE"] = "1"
with tempfile.TemporaryDirectory(prefix="fbv3-installed-") as temporary:
    def invoke(*args):
        return subprocess.run([executable, *args], cwd=temporary, env=environment,
                              capture_output=True, text=True, check=True, timeout=30).stdout
    assert distribution.version in invoke("--version")
    for command in re.search(r"\{setup,([a-z,-]+)\}", invoke("--help")).group(0).strip("{}").split(","):
        assert "usage:" in invoke(command, "--help")
print(f"Installed FBv3 {distribution.version}: {len(files(installed))} package files verified")
