"""Read Java project requirements without executing its build scripts."""
from __future__ import annotations

import json
import os
import re
import xml.etree.ElementTree as ET
from pathlib import Path

SKIP = {".git", ".gradle", ".idea", "node_modules", "target", "build", "out"}
DESCRIPTORS = {"pom.xml": "maven", "build.gradle": "gradle", "build.gradle.kts": "gradle",
    "settings.gradle": "gradle", "settings.gradle.kts": "gradle", "build.xml": "ant",
    "BUILD": "bazel", "BUILD.bazel": "bazel", "WORKSPACE": "bazel", "MODULE.bazel": "bazel"}


def inspect(source: Path) -> dict:
    source = source.resolve(strict=True)
    modules, entries, jdks, errors = [], [], [], []
    count = 0
    def files():
        for directory, children, names in os.walk(source, followlinks=False):
            children[:] = sorted(name for name in children if name not in SKIP and not (Path(directory) / name).is_symlink())
            for name in sorted(names):
                yield Path(directory) / name
    for path in files():
        rel = path.relative_to(source)
        if any(part in SKIP for part in rel.parts) or path.is_symlink() or not path.is_file():
            continue
        if path.name in DESCRIPTORS:
            row = {"path": rel.as_posix(), "directory": rel.parent.as_posix(), "build_system": DESCRIPTORS[path.name]}
            with path.open(errors="replace") as stream:
                text = stream.read(2_000_000)
            if path.name == "pom.xml":
                try:
                    root = ET.fromstring(text)
                    row["modules"] = [e.text.strip() for e in root.findall("./{*}modules/{*}module") if e.text]
                    row["packaging"] = root.findtext("./{*}packaging", "jar")
                    for node in root.iter():
                        name = node.tag.rsplit("}", 1)[-1]
                        if name in ("maven.compiler.release", "maven.compiler.source", "java.version") and node.text:
                            jdks.append({"file": rel.as_posix(), "property": name, "value": node.text.strip()})
                except ET.ParseError as exc:
                    errors.append({"file": rel.as_posix(), "error": str(exc)})
            elif row["build_system"] == "gradle":
                pattern = r'''(?:JavaLanguageVersion\.of\s*\(\s*|(?:sourceCompatibility|targetCompatibility)\s*=?\s*(?:(?:JavaVersion\.)?VERSION_)?["']?)((?:1[._])?\d+)'''
                for match in re.finditer(pattern, text):
                    version = re.sub(r"^1[._]", "", match.group(1))
                    jdks.append({"file": rel.as_posix(), "property": "java", "value": version})
            modules.append(row)
        if path.suffix != ".java":
            continue
        count += 1
        with path.open(errors="replace") as stream:
            text = stream.read(2_000_000)
        for kind, pattern in (("main", r"\bstatic\s+void\s+main\s*\("),
                              ("jazzer", r"\bfuzzerTestOneInput\s*\("),
                              ("junit_fuzz", r"@(?:[\w.]+\.)?FuzzTest\b"),
                              ("spring", r"@(?:SpringBootApplication|RestController|Controller)\b")):
            for match in re.finditer(pattern, text):
                entries.append({"kind": kind, "file": rel.as_posix(), "line": text.count("\n", 0, match.start()) + 1})
    return {"format": "fbv3-jvm-project-v1", "source": str(source), "java_source_files": count,
        "build_systems": sorted({m["build_system"] for m in modules}) or (["javac"] if count else []),
        "modules": modules, "jdk_requirements": jdks, "entry_candidates": entries,
        "wrappers": [name for name in ("mvnw", "gradlew") if (source / name).is_file()], "errors": errors}


def prompt_inventory(value: dict, *, targeted: bool = False) -> dict:
    """Keep discovery prompts bounded while retaining the complete inventory."""
    result = dict(value)
    omitted = {}
    limits = (("modules", 40), ("jdk_requirements", 20), ("entry_candidates", 20), ("errors", 5)) if targeted else (
        ("modules", 80), ("jdk_requirements", 40), ("entry_candidates", 120), ("errors", 10))
    for key, limit in limits:
        rows = value.get(key, [])
        if key == "entry_candidates":
            priority = {"jazzer": 0, "junit_fuzz": 1, "spring": 2, "main": 3}
            rows = sorted(rows, key=lambda row: priority.get(row.get("kind"), 4))
        result[key] = rows[:limit]
        if len(rows) > limit:
            omitted[key] = len(rows) - limit
    result["omitted"] = omitted
    result["complete_inventory"] = "/ws/jvm-project.json"
    return result


def command(args):
    value = inspect(Path(args.source))
    if args.json:
        print(json.dumps(value, indent=2))
    else:
        print(f"Java sources: {value['java_source_files']}; builds: {', '.join(value['build_systems']) or 'not detected'}")
        for row in value["modules"]:
            print(f"  {row['build_system']}: {row['path']}")
        for row in value["jdk_requirements"]:
            print(f"  JDK {row['value']}: {row['file']} ({row['property']})")
        for row in value["entry_candidates"]:
            print(f"  {row['kind']}: {row['file']}:{row['line']}")
    return 0
