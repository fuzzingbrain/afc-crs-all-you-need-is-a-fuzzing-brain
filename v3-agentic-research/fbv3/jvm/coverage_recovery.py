"""Retain fatal inputs while measuring the rest of a JVM corpus."""
from __future__ import annotations

import re
import shutil
from pathlib import Path

from fbv3.jvm.evidence import digest, fault, fault_format, save
from fbv3.jvm.resource_verdict import resource_verdict


def exclude_fatal_input(campaign: Path, label: str, output: str, recipe: dict,
                        excluded: list[dict], logname: str) -> str | None:
    """Copy the remaining corpus only when engine evidence identifies an exact seed."""
    resource = resource_verdict(output)
    native = recipe.get("native_sanitizers") and re.search(
        r"ERROR: (?:AddressSanitizer|UndefinedBehaviorSanitizer)|runtime error:", output)
    if not resource and not native:
        return None
    observed = fault(output, recipe.get("target_class", ""), format=fault_format(recipe))
    prefix = {"timeout": "timeout", "out-of-memory": "oom"}.get(resource, "crash")
    matches = re.findall(r"Test unit written to /campaign/crashes/(" + prefix + r"-[0-9a-f]+)(?:\s|$)", output)
    if (not observed and not resource) or not matches:
        return None
    artifact = campaign / "crashes" / matches[-1]
    if not artifact.is_file() or artifact.is_symlink():
        return None
    sha = digest(artifact)
    removed = {row["input_sha256"] for row in excluded}
    files = [(digest(path), path) for path in sorted((campaign / "corpus").iterdir())
             if path.is_file() and not path.is_symlink()]
    if sha in removed or sha not in {value for value, _ in files}:
        return None
    excluded.append({"input_sha256": sha, "artifact": "crashes/" + artifact.name,
                     "log": logname, "fault": observed,
                     **({"resource_verdict": resource} if resource else {})})
    save(campaign / (label + "-exclusions.json"), excluded)
    removed.add(sha)
    remaining = [(value, path) for value, path in files if value not in removed]
    if not remaining:
        return None
    name = label + "-inputs-" + str(len(excluded))
    directory = campaign / name
    directory.mkdir()
    for value, path in remaining:
        shutil.copyfile(path, directory / value)
    return "/campaign/" + name
