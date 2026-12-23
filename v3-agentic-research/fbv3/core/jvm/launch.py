"""Portable, pinned JVM launchers for libraries and initialized applications."""
from __future__ import annotations

import shlex
import re

from fbv3.core.jvm.evidence import vm_options


def quoted(value):
    """Expand only the documented runtime placeholder, never shell syntax."""
    return '"$here"'.join(shlex.quote(part) for part in value.split("{runtime}"))


def separated(values, separator=":"):
    return separator.join(value.replace("\\", "\\\\").replace(separator, "\\" + separator) for value in values)


def environment(recipe, binary):
    """The shell lines before Java starts, and whether they leave something to clean up."""
    lines = ['export FBV3_JVM_RUNTIME="$here"']
    lines += ["export " + key + "=" + quoted(value) for key, value in sorted(recipe.get("runtime_env", {}).items())]
    if not recipe.get("runtime_setup_sh") and not recipe.get("workdir_files"):
        return lines, False
    lines += ['work="$(mktemp -d /tmp/fbv3-java.XXXXXXXX)"', 'trap \'rm -rf -- "$work"\' EXIT',
              'export FBV3_JVM_WORKDIR="$work"']
    for name in recipe.get("workdir_files", []):
        lines += ['mkdir -p -- "$work"/' + shlex.quote(name.rpartition("/")[0] or "."),
                  'cp -a -- "$here"/' + shlex.quote(name) + ' "$work"/' + shlex.quote(name)]
    lines.append('cd -- "$work"')
    if recipe.get("runtime_setup_sh"):
        lines.append('bash "$here/' + binary + '-setup.sh"')
    return lines, True


def launcher(recipe, binary, rss_limit_mb, cpus):
    cp = ":".join('"$here"/' + shlex.quote(p) for p in recipe["class_path"])
    user_vm = list(recipe.get("jvm_args", []))
    collectors = [arg for arg in user_vm if re.fullmatch(r"-XX:\+Use\w+GC", arg)]
    if collectors and "-XX:+UseParallelGC" not in collectors:
        user_vm.insert(0, "-XX:-UseParallelGC")
    args = ["--target_class=" + recipe["target_class"],
            "--instrumentation_includes=" + ":".join(recipe["instrumentation_includes"]),
            "--jvm_args=" + (separated(user_vm) + ":" if user_vm else "") + vm_options(rss_limit_mb, cpus, gc_configured=bool(collectors))]
    for sanitizer in recipe.get("native_sanitizers", []):
        args.append({"address": "--asan", "undefined": "--ubsan"}[sanitizer])
    prepared, cleanup = environment(recipe, binary)
    lines = ['#!/bin/bash', 'set -euo pipefail', 'here="$(cd -- "$(dirname -- "$0")" && pwd)"', *prepared,
             'classpath=' + cp]
    prefix = "" if cleanup else "exec "
    lines.append(prefix + '/opt/jazzer/jazzer --cp="$classpath" ' + " ".join(quoted(a) for a in args) + ' "$@"')
    return "\n".join(lines) + "\n"
