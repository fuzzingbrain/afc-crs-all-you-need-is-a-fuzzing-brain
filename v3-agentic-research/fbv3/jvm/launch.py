"""Portable, pinned JVM launchers for libraries and initialized applications."""
from __future__ import annotations

import shlex
import re

from fbv3.config import ConfigError
from fbv3.jvm.evidence import vm_options


def sources(recipe):
    return {recipe["harness_path"]: recipe["harness_code"], **recipe.get("harness_sources", {})}


def quoted(value):
    """Expand only the documented runtime placeholder, never shell syntax."""
    return '"$here"'.join(shlex.quote(part) for part in value.split("{runtime}"))


def separated(values, separator=":"):
    return separator.join(value.replace("\\", "\\\\").replace(separator, "\\" + separator) for value in values)


def _resolve_jars(paths, directories, output):
    result = list(paths)
    for name in directories:
        directory = output / name
        if not directory.is_dir() or not directory.resolve().is_relative_to(output.resolve()):
            raise ConfigError("missing or escaping dependency directory: " + name)
        jars = sorted(p.relative_to(output).as_posix() for p in directory.glob("*.jar")
                      if p.is_file() and not p.is_symlink())
        if not jars:
            raise ConfigError("dependency directory contains no JARs: " + name)
        result.extend(jars)
    return list(dict.fromkeys(result))


def resolve_class_path(recipe, output):
    from fbv3.jvm.properties import API_DIR
    return _resolve_jars(([API_DIR] if recipe.get("semantic_properties") else []) + recipe["class_path"],
                         recipe.get("class_path_dirs", []), output)


def resolve_build_dependencies(recipe, output):
    result = _resolve_jars(recipe.get("build_dependencies", []), recipe.get("build_dependency_dirs", []), output)
    for name in result:
        path = output / name
        if (path.suffix.lower() != ".jar" or not path.is_file() or path.is_symlink()
                or not path.resolve().is_relative_to(output.resolve())):
            raise ConfigError("missing or escaping build dependency JAR: " + name)
    return result


def resolve_analysis_class_path(recipe, output):
    """Resolve compiler symbols, including projects launched as named modules."""
    return list(dict.fromkeys([*resolve_class_path(recipe, output), *recipe["project_classes"],
                               *resolve_build_dependencies(recipe, output)]))


def launcher(recipe, rss_limit_mb, cpus, *, class_path=None):
    if class_path is None and recipe.get("semantic_properties"):
        from fbv3.jvm.properties import API_DIR
        class_path = [API_DIR, *recipe["class_path"]]
    cp = ":".join('"$here"/' + shlex.quote(p) for p in (class_path or recipe["class_path"]))
    user_vm = list(recipe.get("jvm_args", []))
    collectors = [arg for arg in user_vm if re.fullmatch(r"-XX:\+Use\w+GC", arg)]
    if collectors and "-XX:+UseParallelGC" not in collectors:
        user_vm.insert(0, "-XX:-UseParallelGC")
    args = ["--target_class=" + recipe["target_class"],
            "--instrumentation_includes=" + ":".join(recipe["instrumentation_includes"]),
            "--jvm_args=" + (separated(user_vm) + ":" if user_vm else "") + vm_options(rss_limit_mb, cpus, gc_configured=bool(collectors))]
    if recipe.get("target_method"):
        args.append("--target_method=" + recipe["target_method"])
    if recipe.get("target_args"):
        args.append("--target_args=" + separated(recipe["target_args"], " "))
    for sanitizer in recipe.get("native_sanitizers", []):
        args.append({"address": "--asan", "undefined": "--ubsan"}[sanitizer])
    lines = ['#!/bin/bash', 'set -euo pipefail', 'here="$(cd -- "$(dirname -- "$0")" && pwd)"',
             'export FBV3_JVM_RUNTIME="$here"', 'classpath=' + cp]
    for key, value in sorted(recipe.get("runtime_env", {}).items()):
        lines.append("export " + key + "=" + quoted(value))
    if recipe.get("runtime_setup_sh") or recipe.get("workdir_files"):
        lines += ['work="$(mktemp -d /tmp/fbv3-jvm.XXXXXXXX)"', 'trap \'rm -rf -- "$work"\' EXIT',
                  'export FBV3_JVM_WORKDIR="$work"']
        for name in recipe.get("workdir_files", []):
            lines += ['mkdir -p -- "$work"/' + shlex.quote(name.rpartition("/")[0] or "."),
                      'cp -a -- "$here"/' + shlex.quote(name) + ' "$work"/' + shlex.quote(name)]
        lines.append('cd -- "$work"')
        if recipe.get("runtime_setup_sh"):
            lines.append('bash "$here/fbv3-jvm-setup.sh"')
        prefix = ""
    else:
        prefix = "exec "
    lines.append(prefix + '/opt/jazzer/jazzer --cp="$classpath" ' + " ".join(quoted(a) for a in args) + ' "$@"')
    return "\n".join(lines) + "\n"
