"""Run analysis helpers on a modern JDK without changing the target JVM."""
from __future__ import annotations

import re


def versions(output: str) -> dict[str, int]:
    values = {}
    for name, key in (("fbv3.targetJavaVersion", "target"), ("java.specification.version", "analysis")):
        found = re.search(r"(?m)^\s*" + re.escape(name) + r"\s*=\s*(?:1\.)?(\d+)\s*$", output)
        if not found:
            raise ValueError("Java version properties are missing: " + name)
        values[key] = int(found.group(1))
    return values


def jar_view_args(recipe: dict) -> list[str]:
    """Forward only target properties that alter ordinary JAR class selection."""
    prefixes = ("-Djdk.util.jar.version=", "-Djdk.util.jar.enableMultiRelease=")
    return [value for value in recipe.get("jvm_args", []) if value.startswith(prefixes)]


def command(arguments: list[str], *, target_version: bool = False, tool: str = "java") -> list[str]:
    """Keep shell data in positional arguments and preserve the target JDK."""
    if tool not in ("java", "javac") or tool == "javac" and target_version:
        raise ValueError("unsupported Java analysis tool or launcher properties")
    script = '''set -eu
feature() {
  value=$("$1" -XshowSettings:properties -version 2>&1 | sed -n 's/^[[:space:]]*java.specification.version = //p')
  value=${value#1.}
  case "$value" in ''|*[!0-9]*) echo "Cannot determine Java version: $1" >&2; return 2;; esac
  printf '%s' "$value"
}
target_java=$(command -v java || true)
if [ -n "${JAVA_HOME:-}" ]; then target_java="$JAVA_HOME/bin/java"; fi
tools_java="$target_java"
if [ -n "${FBV3_JAVA_TOOLS_HOME:-}" ]; then
  tools_java="$FBV3_JAVA_TOOLS_HOME/bin/java"
fi
if [ ! -x "$tools_java" ]; then
  echo "FBv3 Java analysis JDK is unavailable: $tools_java" >&2
  exit 2
fi
target_feature=$(feature "$target_java")
tools_feature=$(feature "$tools_java")
if [ "$target_feature" -lt 8 ]; then
  echo "FBv3 Jazzer needs target JDK 8 or newer" >&2
  exit 2
fi
minimum=17
if [ "$target_feature" -gt "$minimum" ]; then minimum=$target_feature; fi
if [ "$tools_feature" -lt "$minimum" ]; then
  echo "FBv3 Java analysis needs JDK $minimum or newer; set FBV3_JAVA_TOOLS_HOME in the image (target JDK $target_feature, analysis JDK $tools_feature)" >&2
  exit 2
fi
'''
    if tool == "javac":
        script += 'exec "${tools_java%/java}/javac" "$@"\n'
    elif target_version:
        script += '''exec "$tools_java" "-Dfbv3.targetJavaVersion=$target_feature" "-Djdk.util.jar.version=$target_feature" "$@"
'''
    else:
        script += 'exec "$tools_java" "$@"\n'
    return ["bash", "-c", script, "fbv3-java-analysis", *arguments]
