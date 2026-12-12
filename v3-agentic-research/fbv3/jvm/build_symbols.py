"""Source-bound symbol lookup for an incomplete, real JVM build."""
from __future__ import annotations

import hashlib
import os
import re
import zipfile
from pathlib import Path

from fbv3.budget import BudgetExpired, remaining_timeout
from fbv3.jvm.evidence import bundle_manifest, digest

FORMAT = "fbv3-jvm-build-symbols-v1"
MAX_ENTRIES = 250000
MAX_MATCHES = 40
MAX_CLASS_BYTES = 4 * 1024 * 1024
MAX_ARCHIVE_BYTES = 256 * 1024 * 1024
CLASS = r"[\w$]+(?:\.[\w$]+)*"


def class_path(recipe, output):
    """Keep the existing declared outputs when compilation stopped partway."""
    names = [*recipe.get("class_path", []), *recipe.get("project_classes", []),
             *recipe.get("build_dependencies", [])]
    for name in [*recipe.get("class_path_dirs", []), *recipe.get("build_dependency_dirs", [])]:
        directory = output / name
        if directory.is_dir() and not directory.is_symlink() and directory.resolve().is_relative_to(output.resolve()):
            names.extend(p.relative_to(output).as_posix() for p in sorted(directory.glob("*.jar")))
    return [name for name in dict.fromkeys(names) if not (output / name).is_symlink()
            and (output / name).resolve().is_relative_to(output.resolve())
            and ((output / name).is_dir() or ((output / name).is_file() and name.lower().endswith(".jar")))][:4096]


def missing_classes(log, recipe):
    names = re.findall(r"(?m)^\s*import\s+(" + CLASS + r");\s*$", log)
    missing = set(re.findall(r"\bsymbol:\s+class\s+([\w$]+)", log))
    for code in [recipe.get("harness_code", ""), *recipe.get("harness_sources", {}).values()]:
        names.extend(name for name in re.findall(r"\bimport\s+(" + CLASS + r");", code)
                     if name.rsplit(".", 1)[-1] in missing)
    names.extend(sorted(missing - {name.rsplit(".", 1)[-1] for name in names}))
    return list(dict.fromkeys(names))[:12]


def candidates(output, paths, requests, *, deadline=None):
    """Return bounded, hashed candidates; JAR presence is not class resolution."""
    wanted = {name.rsplit(".", 1)[-1] for name in requests}
    found, warnings, count, truncated = [], [], 0, False
    def selected(name):
        base = name.rsplit("/", 1)[-1]
        return base.endswith(".class") and (base[:-6] in wanted or base[:-6].rsplit("$", 1)[-1] in wanted)
    def row(path, name, data, container_sha=""):
        # Multi-release entries are retained as candidates with their actual
        # location; the target JVM inspector decides which version is loaded.
        logical = re.sub(r"^META-INF/versions/[0-9]+/", "", name)
        binary = logical.removesuffix(".class").replace("/", ".")
        if not re.fullmatch(CLASS, binary) or not data.startswith(b"\xca\xfe\xba\xbe"):
            return
        found.append({"class_name": binary, "class_path": path, "entry": name,
                      "class_sha256": hashlib.sha256(data).hexdigest(),
                      **({"container_sha256": container_sha} if container_sha else {})})
    for relative in paths:
        if not wanted:
            break
        remaining_timeout(1, deadline)
        path = output / relative
        if path.is_symlink() or not path.resolve().is_relative_to(output.resolve()):
            continue
        try:
            if path.is_file():
                if path.stat().st_size > MAX_ARCHIVE_BYTES:
                    warnings.append(relative + ": archive size limit")
                    truncated = True
                    continue
                with zipfile.ZipFile(path) as archive:
                    entries = archive.infolist()
                    if count + len(entries) > MAX_ENTRIES:
                        truncated = True
                        break
                    count += len(entries)
                    matches = [item for item in entries if selected(item.filename) and item.file_size <= MAX_CLASS_BYTES]
                    container_sha = digest(path) if matches else ""
                    for item in matches:
                        row(relative, item.filename, archive.read(item), container_sha)
                        if len(found) >= MAX_MATCHES:
                            truncated = True
                            break
            elif path.is_dir():
                for parent, dirs, files in os.walk(path, followlinks=False):
                    remaining_timeout(1, deadline)
                    dirs[:] = sorted(d for d in dirs if not (Path(parent) / d).is_symlink())
                    for name in sorted(files):
                        count += 1
                        p = Path(parent) / name
                        if selected(name) and not p.is_symlink() and p.stat().st_size <= MAX_CLASS_BYTES:
                            row(relative, p.relative_to(path).as_posix(), p.read_bytes())
                        if count >= MAX_ENTRIES or len(found) >= MAX_MATCHES:
                            truncated = True
                            break
                    if truncated:
                        break
        except BudgetExpired:
            raise
        except (OSError, ValueError, zipfile.BadZipFile, RuntimeError) as exc:
            warnings.append(relative + ": " + str(exc)[:200])
        if truncated:
            break
    return {"requests": requests, "candidates": found, "truncated": truncated,
            "entries_examined": count, "warnings": warnings[:8],
            "note": "Candidates exist in the recorded build outputs. Inspect a fully qualified class to resolve its actual compiler-JVM signatures."}


def inspect(ctx, class_name, timeout, *, include_private=False):
    import time
    from fbv3.jvm.class_info import execute
    if not re.fullmatch(CLASS, class_name) or len(class_name) > 1024:
        raise ValueError("select a JVM simple or fully qualified binary class name")
    cfg = ctx.get("jvm_build")
    if not cfg:
        return {"ok": False, "error": "No real failed-build output is available yet."}
    output = Path(cfg["build_out"])
    if bundle_manifest(output) != cfg["runtime_files"]:
        raise ValueError("JVM build output changed before symbol inspection")
    deadline = time.monotonic() + timeout
    matches = candidates(output, cfg["recipe"]["class_path"], [class_name], deadline=deadline)
    if "." not in class_name:
        return {"ok": True, **matches}
    names = {row["class_name"] for row in matches["candidates"]}
    resolved_name = class_name
    if class_name not in names:
        nested = {name for name in names if name.replace("$", ".") == class_name}
        if nested and matches["truncated"]:
            return {"ok": False, "error": "The nested-class inventory was truncated; select the exact binary class_name.", **matches}
        if len(nested) > 1:
            return {"ok": False, "error": "The source name matches multiple binary classes; select the exact binary class_name.", **matches}
        if nested:
            resolved_name = next(iter(nested))
    value = execute(ctx, resolved_name, remaining_timeout(timeout, deadline), include_private=include_private, build=True)
    return {**value, **({"requested_class_name": class_name} if resolved_name != class_name else {}),
            "candidates": matches["candidates"], "candidates_truncated": matches["truncated"]}
