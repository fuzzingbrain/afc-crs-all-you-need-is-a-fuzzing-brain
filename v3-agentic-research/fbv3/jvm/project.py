"""Read Java project requirements without executing its build scripts."""
from __future__ import annotations

import json
import codecs
import os
import re
import tomllib
import xml.etree.ElementTree as ET
from pathlib import Path

SKIP = {".git", ".gradle", ".m2", ".idea", "node_modules", "target", "build", "out"}
DESCRIPTORS = {"pom.xml": "maven", "build.gradle": "gradle", "build.gradle.kts": "gradle",
    "settings.gradle": "gradle", "settings.gradle.kts": "gradle", "build.xml": "ant",
    "BUILD": "bazel", "BUILD.bazel": "bazel", "WORKSPACE": "bazel", "MODULE.bazel": "bazel",
    "CMakeLists.txt": "cmake"}


def inspect(source: Path, *, deadline: float | None = None, stopped=None) -> dict:
    from fbv3.budget import remaining_timeout
    remaining_timeout(1, deadline, stopped)
    source = source.resolve(strict=True)
    modules, entries, jdks, versions, wrappers, errors = [], [], [], [], [], []
    encodings, non_utf8 = [], []
    non_utf8_count = 0
    counts, scripts, native_count, native_examples, native_entries = {"java": 0, "kotlin": 0}, 0, 0, [], []
    def files():
        for directory, children, names in os.walk(source, followlinks=False):
            remaining_timeout(1, deadline, stopped)
            children[:] = sorted(name for name in children if name not in SKIP and not (Path(directory) / name).is_symlink())
            for name in sorted(names):
                yield Path(directory) / name
    for path in files():
        remaining_timeout(1, deadline, stopped)
        rel = path.relative_to(source)
        if any(part in SKIP for part in rel.parts) or path.is_symlink() or not path.is_file():
            continue
        if path.suffix in (".c", ".cc", ".cpp", ".cxx"):
            native_count += 1
            if len(native_examples) < 40:
                native_examples.append(rel.as_posix())
        if (path.name in ("mvnw", "mvnw.cmd", "gradlew", "gradlew.bat")
                or rel.as_posix() in ("tools/bazel", "tools/bazelisk")
                or path.name == "bootstrap.sh" and (path.parent / "build.xml").is_file()):
            wrappers.append(rel.as_posix())
        if path.name.endswith(".versions.toml"):
            try:
                with path.open(errors="replace") as stream:
                    catalog = tomllib.loads(stream.read(2_000_000))
                java_keys = {"java", "jdk", "minjava", "minimumjava", "minjdk", "minimumjdk",
                             "javaversion", "jdkversion", "minimumjavaversion", "minimumjdkversion"}
                for name, declared in catalog.get("versions", {}).items():
                    if re.sub(r"[^a-z0-9]", "", name.lower()) not in java_keys:
                        continue
                    value = (next((declared[k] for k in ("strictly", "require", "prefer") if k in declared), "")
                             if isinstance(declared, dict) else declared)
                    if isinstance(value, str) and value.strip():
                        jdks.append({"file": rel.as_posix(), "property": "versions." + name, "value": value.strip()})
            except (tomllib.TOMLDecodeError, AttributeError) as exc:
                errors.append({"file": rel.as_posix(), "error": str(exc)})
        if path.name in (".bazelversion", ".bazelrc", "gradle-wrapper.properties", "maven-wrapper.properties", "gradle-daemon-jvm.properties"):
            with path.open(errors="replace") as stream:
                settings = stream.read(100_000)
            if path.name == ".bazelversion":
                value = settings.strip().splitlines()
                if value:
                    versions.append({"file": rel.as_posix(), "tool": "bazel", "value": value[0]})
            elif path.name == ".bazelrc":
                for match in re.finditer(r"--((?:tool_)?java_(?:language|runtime)_version)=([^\s#]+)", settings):
                    jdks.append({"file": rel.as_posix(), "property": match[1], "value": match[2]})
            elif path.name == "gradle-daemon-jvm.properties":
                match = re.search(r"^\s*toolchainVersion\s*=\s*(\S+)", settings, re.M)
                if match:
                    jdks.append({"file": rel.as_posix(), "property": "gradle.daemon.java", "value": match[1]})
            else:
                match = re.search(r"^\s*distributionUrl\s*=\s*(.+)$", settings, re.M)
                if match:
                    versions.append({"file": rel.as_posix(), "tool": "gradle" if path.name.startswith("gradle") else "maven",
                                     "value": match[1].replace("\\:", ":").strip()})
        if path.name in DESCRIPTORS:
            row = {"path": rel.as_posix(), "directory": rel.parent.as_posix(), "build_system": DESCRIPTORS[path.name]}
            with path.open(errors="replace") as stream:
                text = stream.read(2_000_000)
            if path.name == "pom.xml":
                try:
                    root = ET.fromstring(text)
                    row["modules"] = [e.text.strip() for e in root.findall("./{*}modules/{*}module") if e.text]
                    row["packaging"] = root.findtext("./{*}packaging", "jar")
                    props = {node.tag.rsplit("}", 1)[-1]: node.text.strip() for node in root.findall("./{*}properties/*")
                             if node.text}
                    def expanded(value):
                        for _ in range(8):
                            changed = re.sub(r"\$\{([^}]+)\}", lambda m: props.get(m[1], m[0]), value)
                            if changed == value:
                                break
                            value = changed
                        return value
                    for node in root.iter():
                        name = node.tag.rsplit("}", 1)[-1]
                        if name in ("maven.compiler.release", "maven.compiler.source", "java.version") and node.text:
                            jdks.append({"file": rel.as_posix(), "property": name, "value": expanded(node.text.strip())})
                        if name in ("project.build.sourceEncoding", "maven.compiler.encoding") and node.text:
                            encodings.append({"file": rel.as_posix(), "property": name, "value": expanded(node.text.strip())})
                        if name == "requireJavaVersion":
                            value = node.findtext("./{*}version")
                            if value:
                                jdks.append({"file": rel.as_posix(), "property": "maven.enforcer.java", "value": expanded(value.strip())})
                    for plugin in root.iter():
                        if (plugin.tag.rsplit("}", 1)[-1] != "plugin"
                                or plugin.findtext("./{*}artifactId") != "maven-compiler-plugin"):
                            continue
                        for name in ("release", "source", "target"):
                            value = plugin.findtext("./{*}configuration/{*}" + name)
                            if value:
                                jdks.append({"file": rel.as_posix(), "property": "maven.compiler." + name,
                                             "value": expanded(value.strip())})
                        value = plugin.findtext("./{*}configuration/{*}encoding")
                        if value:
                            encodings.append({"file": rel.as_posix(), "property": "maven.compiler.encoding",
                                              "value": expanded(value.strip())})
                except ET.ParseError as exc:
                    errors.append({"file": rel.as_posix(), "error": str(exc)})
            elif row["build_system"] == "gradle":
                for match in re.finditer(r'''\boptions\.encoding\s*=\s*["']([^"']+)["']''', text):
                    encodings.append({"file": rel.as_posix(), "property": "javac.encoding", "value": match[1]})
                pattern = r'''(?:JavaLanguageVersion\.of\s*\(\s*|(?:sourceCompatibility|targetCompatibility)\s*=?\s*(?:(?:JavaVersion\.)?VERSION_)?["']?)((?:1[._])?\d+)'''
                for match in re.finditer(pattern, text):
                    version = re.sub(r"^1[._]", "", match.group(1))
                    jdks.append({"file": rel.as_posix(), "property": "java", "value": version})
            elif row["build_system"] == "ant":
                try:
                    root = ET.fromstring(text)
                    row["default_target"] = root.get("default", "")
                    props = {e.get("name"): e.get("value") for e in root.iter("property")
                             if e.get("name") and e.get("value") is not None}
                    def expanded(value):
                        for _ in range(8):
                            changed = re.sub(r"\$\{([^}]+)\}", lambda m: props.get(m[1], m[0]), value)
                            if changed == value:
                                break
                            value = changed
                        return value
                    seen = set()
                    for node in root.iter("javac"):
                        if node.get("encoding"):
                            encodings.append({"file": rel.as_posix(), "property": "javac.encoding",
                                              "value": expanded(node.get("encoding"))})
                        for name in ("release", "source", "target"):
                            if node.get(name):
                                value = expanded(node.get(name))
                                if (name, value) not in seen:
                                    jdks.append({"file": rel.as_posix(), "property": "javac." + name, "value": value})
                                    seen.add((name, value))
                except ET.ParseError as exc:
                    errors.append({"file": rel.as_posix(), "error": str(exc)})
            modules.append(row)
        if path.suffix == ".kts":
            scripts += 1
        language = {".java": "java", ".kt": "kotlin"}.get(path.suffix)
        if language is None:
            continue
        counts[language] += 1
        with path.open("rb") as stream:
            raw = stream.read(2_000_001)
        prefix = raw[:2_000_000]
        try:
            text = codecs.getincrementaldecoder("utf-8")().decode(prefix, final=len(raw) <= 2_000_000)
        except UnicodeDecodeError:
            non_utf8_count += 1
            if len(non_utf8) < 20:
                non_utf8.append(rel.as_posix())
            text = prefix.decode("utf-8", errors="replace")
        for match in re.finditer(r"\bSystem\s*\.\s*(?:loadLibrary|load)\s*\(|\bnative\s+[\w.$<>\[\]]+\s+[\w$]+\s*\(|\bexternal\s+fun\s+[\w$]+\s*\(", text):
            native_entries.append({"file": rel.as_posix(), "line": text.count("\n", 0, match.start()) + 1})
        for kind, pattern in (("main", r"\b(?:static\s+void|fun)\s+main\s*\("),
                              ("jazzer", r"\bfuzzerTestOneInput\s*\("),
                              ("junit_fuzz", r"@(?:[\w.]+\.)?FuzzTest\b"),
                              ("spring", r"@(?:[\w.]+\.)?(?:SpringBootApplication|RestController|Controller)\b")):
            for match in re.finditer(pattern, text):
                entries.append({"kind": kind, "file": rel.as_posix(), "line": text.count("\n", 0, match.start()) + 1})
    return {"format": "fbv3-jvm-project-v1", "source": str(source), "java_source_files": counts["java"],
        "jvm_source_files": counts, "kotlin_script_files": scripts,
        "native_source_files": native_count, "native_source_examples": native_examples, "native_entry_candidates": native_entries,
        "build_systems": sorted({m["build_system"] for m in modules}) or (["javac"] if counts["java"] else ["kotlinc"] if counts["kotlin"] else []),
        "modules": modules, "jdk_requirements": jdks, "source_encoding_requirements": encodings,
        "non_utf8_source_prefixes": {"count": non_utf8_count, "examples": non_utf8, "prefix_bytes": 2_000_000},
        "build_versions": versions, "entry_candidates": entries,
        "wrappers": wrappers, "errors": errors}


def prompt_inventory(value: dict, *, targeted: bool = False) -> dict:
    """Keep discovery prompts bounded while retaining the complete inventory."""
    result = dict(value)
    omitted = {}
    limits = (("modules", 40), ("jdk_requirements", 20), ("source_encoding_requirements", 20), ("build_versions", 20), ("wrappers", 20), ("entry_candidates", 20),
              ("native_source_examples", 10), ("native_entry_candidates", 20), ("errors", 5)) if targeted else (
        ("modules", 80), ("jdk_requirements", 40), ("source_encoding_requirements", 40), ("build_versions", 40), ("wrappers", 40), ("entry_candidates", 120),
        ("native_source_examples", 40), ("native_entry_candidates", 60), ("errors", 10))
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
        print(f"Java sources: {value['java_source_files']}; Kotlin sources: {value['jvm_source_files']['kotlin']}; "
              f"builds: {', '.join(value['build_systems']) or 'not detected'}")
        for row in value["modules"]:
            print(f"  {row['build_system']}: {row['path']}")
        for row in value["jdk_requirements"]:
            print(f"  JDK {row['value']}: {row['file']} ({row['property']})")
        for row in value["source_encoding_requirements"]:
            print(f"  Encoding {row['value']}: {row['file']} ({row['property']})")
        if value["non_utf8_source_prefixes"]["count"]:
            print(f"  Non-UTF-8 source prefixes: {value['non_utf8_source_prefixes']['count']}")
        for row in value["build_versions"]:
            print(f"  {row['tool']} {row['value']}: {row['file']}")
        for row in value["entry_candidates"]:
            print(f"  {row['kind']}: {row['file']}:{row['line']}")
    return 0
