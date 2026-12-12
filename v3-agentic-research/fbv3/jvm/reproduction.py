"""Carry verified third-party JVM dependencies into offline reproductions."""
from __future__ import annotations

import shutil
import re
import zipfile
from pathlib import Path, PurePosixPath

from fbv3.jvm.evidence import contains_class, digest, relative, save
from fbv3.jvm.launch import resolve_class_path, resolve_build_dependencies


def _class_names(path: Path) -> set[str]:
    if path.is_dir():
        names = (p.relative_to(path).as_posix() for p in path.rglob("*.class") if p.is_file())
    else:
        with zipfile.ZipFile(path) as archive:
            names = archive.namelist()
    return {re.sub(r"^META-INF/versions/[0-9]+/", "", name) for name in names
            if name.endswith(".class") and not name.endswith("/module-info.class") and name != "module-info.class"}


def dependency_inventory(runtime: Path, manifest: dict) -> dict[str, str]:
    """List recorded third-party runtime/build JARs, excluding target classes."""
    recipe = manifest.get("recipe") or {}
    known = manifest.get("files") or {}
    project = [PurePosixPath(name) for name in recipe.get("project_classes", [])]
    project_names = set().union(*(_class_names(runtime / str(name)) for name in project)) if project else set()
    result = {}
    for name in dict.fromkeys([*resolve_class_path(recipe, runtime), *resolve_build_dependencies(recipe, runtime)]):
        path = runtime / name
        item = PurePosixPath(name)
        if (not known.get(name) or item.suffix.lower() != ".jar"
                or any(item == parent or parent in item.parents for parent in project)
                or not path.is_file() or path.is_symlink()
                or not path.resolve().is_relative_to(runtime.resolve())
                or not zipfile.is_zipfile(path)
                or _class_names(path) & project_names
                or contains_class(path, recipe.get("target_class", ""))):
            continue
        result[name] = known[name]
    return result


def copy_dependencies(bundle: Path, runtime: Path, manifest: dict, names: list[str]) -> dict:
    """Copy only recorded dependency JARs; project and harness must be rebuilt."""
    names = [relative(name) for name in names]
    recorded = manifest.get("files") or {}
    for name in names:
        path = runtime / name
        if (path.is_file() and not path.is_symlink() and path.resolve().is_relative_to(runtime.resolve())
                and recorded.get(name) and digest(path) != recorded[name]):
            raise ValueError("runtime dependency differs from its recorded SHA-256: " + name)
    known = dependency_inventory(runtime, manifest)
    selected = {}
    for name in names:
        if name not in known:
            raise ValueError("not a recorded third-party runtime or build JAR: " + name)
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
