"""Carry verified third-party JVM dependencies into offline reproductions."""
from __future__ import annotations

import shutil
from pathlib import Path, PurePosixPath

from fbv3.jvm.evidence import contains_class, digest, relative, save
from fbv3.jvm.launch import resolve_class_path


def dependency_inventory(runtime: Path, manifest: dict) -> dict[str, str]:
    """List recorded classpath JARs that do not contain project or harness classes."""
    recipe = manifest.get("recipe") or {}
    known = manifest.get("files") or {}
    project = [PurePosixPath(name) for name in recipe.get("project_classes", [])]
    result = {}
    for name in resolve_class_path(recipe, runtime):
        path = runtime / name
        item = PurePosixPath(name)
        if (not known.get(name) or item.suffix.lower() != ".jar"
                or any(item == parent or parent in item.parents for parent in project)
                or not path.is_file() or path.is_symlink()
                or not path.resolve().is_relative_to(runtime.resolve())
                or contains_class(path, recipe.get("target_class", ""))):
            continue
        result[name] = known[name]
    return result


def copy_dependencies(bundle: Path, runtime: Path, manifest: dict, names: list[str]) -> dict:
    """Copy only recorded dependency JARs; project and harness must be rebuilt."""
    known = dependency_inventory(runtime, manifest)
    selected = {}
    for name in names:
        name = relative(name)
        if name not in known:
            raise ValueError("not a recorded third-party runtime JAR: " + name)
        expected = known.get(name)
        if digest(runtime / name) != expected:
            raise ValueError("runtime dependency differs from its recorded SHA-256: " + name)
        selected[name] = expected
    destination = bundle / "dependencies"
    if destination.exists() or destination.is_symlink():
        raise ValueError("reproducer dependencies directory is reserved for verified runtime files")
    for name, expected in selected.items():
        target = destination / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(runtime / name, target)
        if digest(target) != expected:
            raise ValueError("runtime dependency changed while being copied: " + name)
    result = {"format": "fbv3-jvm-reproduction-dependencies-v1",
              "source_sha256": manifest.get("source_sha256", ""), "files": selected}
    save(bundle / ".fbv3-runtime-dependencies.json", result)
    return result
