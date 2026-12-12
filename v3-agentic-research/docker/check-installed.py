"""Verify the installed distribution independently of the source checkout."""

import hashlib
import importlib.metadata
import json
import os
import shutil
import subprocess
import sys
import sysconfig
import tempfile
from pathlib import Path

import fbv3
from fbv3.provenance import RUNTIME_RESOURCES


def files(root):
    resources = {*RUNTIME_RESOURCES, "sandbox/MOBY-LICENSE", "jvm/JAZZER-LICENSE", "jvm/JAZZER-NOTICE"}
    return {path.relative_to(root).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in root.rglob("*") if path.is_file() and
            (path.suffix == ".py" or path.relative_to(root).as_posix() in resources)}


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
    version = json.loads(invoke("version", "--json"))
    assert version["version"] == distribution.version
    assert len(version["code_sha256"]) == 64
    assert all(value != "uninstalled" for value in version["dependencies"].values())
    selected = json.loads(invoke("scan", "--project", "example", "--image", "example",
                                 "--function", "parse", "--profile", "small", "--dry-run"))
    assert selected["targets"][0]["function"] == "parse"
    assert selected["resource_profile"] == "small" and selected["agents"]["max_sessions"] == 1
    for command in ("setup", "summary", "findings", "export", "verify-bundle", "verify-report",
                    "reproduce", "verify-fix", "export-images", "import-images",
                    "resume", "cancel", "recover"):
        assert "usage:" in invoke(command, "--help")
print(f"Installed FBv3 {distribution.version}: {len(files(installed))} package files verified")
