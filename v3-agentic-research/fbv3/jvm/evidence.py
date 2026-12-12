"""Jazzer build contracts, JVM fault identities, and measured JaCoCo coverage."""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import stat
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path, PurePosixPath

from fbv3.config import ConfigError
from fbv3.files import atomic_text

MAX_INPUT = 4 * 1024 * 1024
FAULT_V1 = "fbv3-jvm-fault-v1"
FAULT_V2 = "fbv3-jvm-fault-v2"
FAULT_V3 = "fbv3-jvm-fault-v3"
FAULT_V4 = "fbv3-jvm-fault-v4"
UNKNOWN_THROWABLE = "jvm.unknown-throwable"


def fault_format(recipe: dict) -> str:
    value = recipe.get("fault_format", FAULT_V1)
    if value not in (FAULT_V1, FAULT_V2, FAULT_V3, FAULT_V4):
        raise ConfigError("unsupported JVM fault signature format")
    return value


def read_input(path: Path) -> bytes:
    """Read a regular input through one descriptor, within the JVM probe bound."""
    if path.is_symlink():
        raise ValueError("JVM probe input is a symbolic link")
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_INPUT:
            raise ValueError("JVM probe input must be a regular file of at most 4 MiB")
        data = stream.read(MAX_INPUT + 1)
        if len(data) > MAX_INPUT:
            raise ValueError("JVM probe input grew beyond 4 MiB")
        return data


def vm_options(rss_limit_mb: int, cpus: float, *, gc_configured: bool = False) -> str:
    """Leave room for Jazzer, class metadata, code cache and JVM native stacks."""
    heap = max(64, min(int(rss_limit_mb * .65), rss_limit_mb - 384))
    options = ["-Xms16m", f"-Xmx{heap}m", f"-XX:ActiveProcessorCount={max(1, math.ceil(cpus))}",
               "-XX:-OmitStackTraceInFastThrow"]
    if rss_limit_mb < 1024:
        if not gc_configured:
            # Jazzer enables ParallelGC before user options.
            options += ["-XX:-UseParallelGC", "-XX:+UseSerialGC"]
        options += ["-XX:ReservedCodeCacheSize=96m"]
    # Jazzer's native launcher splits on unescaped colons. A bare -XX: flag
    # is silently split at startup and breaks its ASan subprocess relaunch.
    return ":".join(option.replace("\\", "\\\\").replace(":", "\\:") for option in options)


def save(path: Path, value) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_text(path, json.dumps(value, indent=2, ensure_ascii=False) + "\n")


def digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def relative(value: str) -> str:
    p = PurePosixPath(value)
    if not value or p.is_absolute() or any(x in ("", "..", ".") for x in value.split("/")) or any(c in value for c in '\\:*?"<>|') or any(ord(c) < 32 for c in value):
        raise ConfigError(f"expected a relative JVM bundle path: {value!r}")
    return str(p)


def validate_recipe(value: dict) -> dict:
    if not isinstance(value, dict):
        raise ConfigError("JVM build recipe must be a JSON object")
    fault_format(value)
    for key in ("build_sh", "target_class", "harness_path", "harness_code"):
        if not isinstance(value.get(key), str) or not value[key].strip():
            raise ConfigError("missing JVM build field: " + key)
    if not re.fullmatch(r"[\w$]+(?:\.[\w$]+)*", value["target_class"], re.ASCII):
        raise ConfigError("invalid JVM target_class")
    harness = PurePosixPath(relative(value["harness_path"]))
    if harness.suffix == ".java" and value["target_class"].rsplit(".", 1)[-1].split("$", 1)[0] != harness.stem:
        raise ConfigError("target_class must name the generated Jazzer harness or selected JUnit test class, "
                          "not the upstream library API; harness_path is " + str(harness))
    for key in ("class_path", "project_classes"):
        if not isinstance(value.get(key), list) or not value[key]:
            raise ConfigError("JVM build needs " + key)
        for item in value[key]:
            if not isinstance(item, str):
                raise ConfigError(key + " must contain relative paths")
            relative(item)
    if not value.get("class_path_dirs") and set(value["class_path"]).issubset(value["project_classes"]):
        raise ConfigError("class_path must include the separately compiled harness directory or JAR; "
                          "project_classes contains only upstream classes")
    patterns = value.get("instrumentation_includes")
    if not isinstance(patterns, list) or not patterns or any(not isinstance(p, str) or not re.fullmatch(r"[\w.$*]+", p, re.ASCII) for p in patterns):
        raise ConfigError("JVM build needs explicit instrumentation_includes")
    for key in ("runtime_files", "workdir_files", "source_roots", "source_excludes", "class_path_dirs", "build_dependencies", "build_dependency_dirs"):
        items = value.get(key, [])
        if not isinstance(items, list) or any(not isinstance(item, str) for item in items):
            raise ConfigError(key + " must be a list of relative paths")
        for item in items:
            relative(item)
    source_extensions(value.get("source_languages", ["java"]))
    from fbv3.jvm.source_map import PATH_MAPPING, validate_mapping
    validate_mapping(value.get("source_mapping", PATH_MAPPING))
    from fbv3.jvm.source_encoding import source as source_encoding, harness as harness_encoding
    source_encoding(value)
    harness_encoding(value)
    extra = value.get("harness_sources", {})
    if not isinstance(extra, dict) or any(not isinstance(k, str) or not isinstance(v, str) for k, v in extra.items()):
        raise ConfigError("harness_sources must map relative Java paths to source text")
    normalized = {relative(value["harness_path"])}
    for name in extra:
        path = relative(name)
        if not path.endswith(".java") or path in normalized:
            raise ConfigError("additional harness source must be a distinct Java file")
        normalized.add(path)
    for key in ("jvm_args", "target_args", "native_sanitizers"):
        if not isinstance(value.get(key, []), list) or any(not isinstance(x, str) or any(ord(c) < 32 for c in x) for x in value.get(key, [])):
            raise ConfigError(key + " must be a list of strings without control characters")
    if set(value.get("native_sanitizers", [])) - {"address", "undefined"}:
        raise ConfigError("native_sanitizers supports address and undefined")
    if "" in value.get("target_args", []):
        raise ConfigError("Jazzer target_args cannot represent empty arguments; supply them in harness initialization")
    for arg in value.get("jvm_args", []):
        if not arg.startswith("-") or arg.startswith(("-Djazzer.", "-javaagent", "-agentlib", "-agentpath", "-Xbootclasspath")):
            raise ConfigError("JVM argument changes fuzzing instrumentation: " + arg)
    environment = value.get("runtime_env", {})
    if not isinstance(environment, dict) or any(not isinstance(k, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", k) or not isinstance(v, str) or "\0" in v for k, v in environment.items()):
        raise ConfigError("runtime_env must map environment names to strings")
    if any(k.startswith("JAZZER_") or k in ("JAVA_HOME", "JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS", "JAVA_OPTS", "CLASSPATH", "FBV3_JVM_RUNTIME", "FBV3_JVM_WORKDIR", "here", "work", "classpath") for k in environment):
        raise ConfigError("runtime_env cannot override the pinned JVM launcher")
    if not isinstance(value.get("runtime_setup_sh", ""), str) or "\0" in value.get("runtime_setup_sh", ""):
        raise ConfigError("runtime_setup_sh must be shell source without NUL bytes")
    if not isinstance(value.get("target_method", ""), str) or (value.get("target_method") and not re.fullmatch(r"[\w$]+", value["target_method"], re.ASCII)):
        raise ConfigError("target_method must name one JUnit fuzz test")
    if not isinstance(value.get("original_harness_path", ""), str):
        raise ConfigError("original_harness_path must be a relative path")
    if value.get("original_harness_path"):
        relative(value["original_harness_path"])
    from fbv3.jvm.properties import API_DIR, declarations
    if declarations(value):
        if any(name == API_DIR or name.startswith(API_DIR + "/") for name in normalized):
            raise ConfigError(API_DIR + " is reserved for the checked JVM property API source")
        for key in ("class_path", "project_classes", "runtime_files", "workdir_files", "class_path_dirs"):
            if any(name == API_DIR or name.startswith(API_DIR + "/") for name in value.get(key, [])):
                raise ConfigError(API_DIR + " is provided by FBv3; omit it from " + key)
    return value


def build_script(recipe: dict) -> str:
    from fbv3.jvm.source_encoding import source, harness
    import shlex
    return ("#!/bin/bash\nset -euo pipefail\nexport SRC=/work/project OUT=/out HARNESS=/harness JAZZER_HOME=/opt/jazzer\n"
            + ("export FBV3_JVM_SOURCE_ENCODING=" + shlex.quote(source(recipe)) + "\n" if "source_encoding" in recipe else "")
            + ("export FBV3_JVM_HARNESS_ENCODING=" + shlex.quote(harness(recipe)) + "\n" if "harness_encoding" in recipe else "")
            + ("export FBV3_PROPERTY_CLASSPATH=/fbv3-property-api\n" if recipe.get("semantic_properties") else "")
            + "cd \"$SRC\"\n" + recipe["build_sh"] + "\n")


def recipe_artifacts_match(group: Path, recipe: dict) -> bool:
    try:
        from fbv3.jvm.launch import sources
        from fbv3.jvm.source_encoding import harness
        return (bundle_manifest(group / "harness") == {
                    name: hashlib.sha256(code.encode(harness(recipe))).hexdigest() for name, code in sources(recipe).items()}
                and (group / "build.sh").read_bytes() == build_script(recipe).encode("utf-8"))
    except (OSError, ConfigError, UnicodeError):
        return False


def bundle_manifest(root: Path) -> dict[str, str]:
    if root.is_symlink():
        raise ConfigError("JVM runtime bundle root must not be a symlink: " + str(root))
    result = {}
    for p in sorted(root.rglob("*")):
        if p.is_symlink():
            raise ConfigError("JVM runtime bundles must not contain symlinks: " + str(p))
        if p.is_file():
            result[p.relative_to(root).as_posix()] = digest(p)
    return result


def contains_class(path: Path, name: str) -> bool:
    member = name.replace(".", "/") + ".class"
    if path.is_dir():
        return (path / member).is_file()
    if path.is_file() and zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as archive:
            return member in archive.namelist()
    return False


_EXCEPTION = re.compile(r"(?:Java Exception:|Exception in thread \"[^\"]+\"|^Caused by:)\s*([\w.$]+)(?::[^\n]*)?", re.M)
_EXCEPTION_HEADER = re.compile(r'(?:Java Exception:|Exception in thread "[^"]+"|^Caused by:)[ \t]*([^\r\n]*)', re.M)
_THROWABLE_NAME = re.compile(r"((?:(?:[^\W\d]|\$)[\w$]*\.)+(?:[^\W\d]|\$)[\w$]*|[A-Z_$][\w$]*)(?::[^\r\n]*)?$")
_FRAME = re.compile(r"^\s*at\s+(?:(?:[\w.@+-]+/)?[\w.@+-]*/)?([\w.$<>-]+)\(([^():]+\.(?:java|kt|kts)):(\d+)\)", re.M)


def unclassified_exception(output: str, exit_code: int) -> dict | None:
    """Retain a reported Jazzer exception without inventing a source signature."""
    from fbv3.fuzz.replay_status import failure_reason
    if type(exit_code) is not int or not exit_code or failure_reason(output, exit_code):
        return None
    headers = list(re.finditer(r"^== Java Exception:[ \t]*([^\r\n]*)", output, re.M))
    if not headers:
        return None
    final = headers[-1]
    from fbv3.jvm.throwable import parse
    structured = parse(output[final.start():])
    name = _THROWABLE_NAME.fullmatch(final.group(1))
    return {"class": structured["class"] if structured else name.group(1) if name else UNKNOWN_THROWABLE,
        "exception_class_status": "runtime" if structured else "reported" if name else "unavailable",
        "reason": "no source-located fault signature",
        **({"exception_chain": structured["chain"], "exception_chain_complete": structured["complete"]}
           if structured else {})}


def fault(output: str, target_class: str = "", *, format: str = FAULT_V1) -> dict | None:
    fault_format({"fault_format": format})
    modern = format in (FAULT_V3, FAULT_V4)
    matches = list((_EXCEPTION_HEADER if modern else _EXCEPTION).finditer(output))
    if not matches:
        if "Java Exception:" not in output and "Exception in thread" not in output:
            from fbv3.fuzz.signature import compute_signature
            native = compute_signature(output)
            if native.crash_class and native.frames:
                frames = [list(frame) for frame in native.frames]
                return {"class": native.crash_class, "frames": frames, "source_frames": frames,
                        "signature": native.key, "signature_short": native.short}
        return None
    header = matches[-1].group(1)
    name = _THROWABLE_NAME.fullmatch(header) if modern else None
    kind = (name.group(1) if name else UNKNOWN_THROWABLE) if modern else header
    frames = [[m.group(1), m.group(2), int(m.group(3))] for m in _FRAME.finditer(output[matches[-1].start():])]
    structured = None
    if modern:
        from fbv3.jvm.throwable import parse
        structured = parse(output[matches[-1].start():])
        if structured:
            kind = structured["class"]
            if structured["frames"]:
                frames = structured["frames"]
    from fbv3.jvm.properties import API_CLASS, PROPERTY_CLASS, violation
    property_id = violation(kind, output[matches[-1].start():])
    exception_class = kind
    if property_id and frames and frames[0][:2] == [API_CLASS + ".check", "PropertyChecks.java"]:
        kind = PROPERTY_CLASS + property_id
    else:
        property_id = ""
    runtime = ("java.", "javax.", "jdk.", "sun.", "com.code_intelligence.jazzer.", target_class + ".")
    canaries = ("jaz.Zer.", "jaz.Ter.") if format in (FAULT_V2, FAULT_V3, FAULT_V4) else ()
    project = [f for f in frames if not f[0].startswith((*runtime, *canaries))]
    located = project or [f for f in frames if not canaries or not f[0].startswith(canaries)]
    chosen = located[:3]
    recursive = []
    if format == FAULT_V4 and kind == "java.lang.StackOverflowError":
        from fbv3.jvm.recursion import cycle
        recursive = cycle(project)
        if recursive:
            chosen = recursive
    if not chosen:
        return None
    from fbv3.fuzz.signature import CrashSignature
    signature = CrashSignature(kind, tuple(tuple(f) for f in chosen), exact_locations=bool(recursive))
    return {"class": kind, "frames": chosen, "source_frames": located, "signature": signature.key,
            **({"fault_format": format} if format != FAULT_V1 else {}),
            **({"exception_class_status": "runtime" if structured else "unavailable" if kind == UNKNOWN_THROWABLE else "reported"} if modern else {}),
            **({"recursion_cycle": recursive} if recursive else {}),
            **({"exception_chain": structured["chain"], "exception_chain_complete": structured["complete"],
                "exception_frames_status": "runtime" if structured["frames"] else "reported"} if structured else {}),
            **({"property_id": property_id, "exception_class": exception_class} if property_id else {}),
            "signature_short": signature.short}


SOURCE_LANGUAGES = {"java": (".java",), "kotlin": (".kt", ".kts")}


def source_extensions(languages) -> set[str]:
    if (not isinstance(languages, (list, tuple)) or not languages
            or any(not isinstance(language, str) or language not in SOURCE_LANGUAGES for language in languages)
            or len(set(languages)) != len(languages)):
        raise ConfigError("source_languages must select distinct supported JVM source languages: java, kotlin")
    return {extension for language in languages for extension in SOURCE_LANGUAGES[language]}


def source_index(source: Path, *, selected=(), languages=("java",), excluded=(), mapping="path-v1", encoding=None) -> dict[str, list[str]]:
    from fbv3.jvm.source_map import SourceIndex
    extensions = source_extensions(languages)
    resolved_source = source.resolve()
    exclusions = []
    for name in excluded:
        path = source / relative(name)
        if (path.is_symlink() or not path.resolve().is_relative_to(resolved_source)
                or not (path.is_file() or path.is_dir())):
            raise ConfigError("JVM source exclusion is missing or escapes the project: " + str(path))
        exclusions.append(Path(name))
    roots = SourceIndex(mapping, encoding)
    def omitted(path):
        return any(path.relative_to(source).is_relative_to(item) for item in exclusions)
    for root in ([source / relative(name) for name in selected] if selected else [source]):
        if not root.resolve().is_relative_to(resolved_source) or not root.is_dir():
            raise ConfigError("JVM source root is missing or escapes the project: " + str(root))
        if omitted(root):
            continue
        for directory, children, names in os.walk(root, followlinks=False):
            parent = Path(directory)
            children[:] = sorted(name for name in children if name != ".git"
                                 and not (parent / name).is_symlink() and not omitted(parent / name))
            for filename in sorted(names):
                p = parent / filename
                if p.suffix not in extensions or not p.is_file() or p.is_symlink() or omitted(p):
                    continue
                name = p.relative_to(source).as_posix()
                roots.add(p, name)
    return roots


def recipe_sources(source: Path, recipe: dict) -> dict[str, list[str]]:
    """A saved recipe without a language selection retains Java-only mapping."""
    return source_index(source, selected=recipe.get("source_roots", []),
                        languages=recipe.get("source_languages", ["java"]), excluded=recipe.get("source_excludes", []),
                        mapping=recipe.get("source_mapping", "path-v1"), encoding=recipe.get("source_encoding"))


def coverage_xml(path: Path, source: Path, *, sources=None, covered_lines_only=False) -> dict:
    """Only count classes with one selected source in the frozen project."""
    roots = source_index(source) if sources is None else sources
    from fbv3.jvm.source_map import PACKAGE_MAPPINGS, SourceIndex
    classes, methods, lines, line_counts = [], [], {}, {}
    totals = {k: {"covered": 0, "total": 0} for k in ("METHOD", "LINE", "BRANCH", "INSTRUCTION")}
    for package in ET.parse(path).getroot().iter("package"):
        def matched_source(filename):
            if isinstance(roots, SourceIndex):
                return roots.matched(package.get("name", ""), filename)
            suffix = "/".join(filter(None, (package.get("name", ""), filename)))
            matches = [p for p in roots.get(filename, []) if p == suffix or p.endswith("/" + suffix)]
            return matches[0] if len(matches) == 1 else ""
        for cls in package.findall("class"):
            source_file = matched_source(cls.get("sourcefilename", ""))
            if not source_file:
                continue
            counters = {c.get("type"): (int(c.get("covered", "0")), int(c.get("missed", "0"))) for c in cls.findall("counter")}
            for key, dest in totals.items():
                covered, missed = counters.get(key, (0, 0))
                dest["covered"] += covered
                dest["total"] += covered + missed
            classes.append(cls.get("name"))
            for m in cls.findall("method"):
                # METHOD is normally the last counter in JaCoCo XML. Keep
                # last-counter semantics while avoiding conversion of the
                # instruction, line, branch, and complexity counts here.
                covered = next((int(c.get("covered", "0")) for c in reversed(m.findall("counter"))
                                if c.get("type") == "METHOD"), 0)
                methods.append({"name": cls.get("name", "").replace("/", ".") + "." + m.get("name", "") + m.get("desc", ""),
                                "file": source_file, "line": int(m.get("line", "0")), "covered": covered > 0})
        for item in package.findall("sourcefile"):
            source_file = matched_source(item.get("name", ""))
            if source_file:
                if not covered_lines_only:
                    lines[source_file] = [{"line": int(line.get("nr", "0")),
                        "instructions_covered": int(line.get("ci", "0")), "instructions_missed": int(line.get("mi", "0")),
                        "branches_covered": int(line.get("cb", "0")), "branches_missed": int(line.get("mb", "0"))}
                        for line in item.findall("line")]
                    continue
                rows, covered_count, total_count = [], 0, 0
                for line in item.findall("line"):
                    number = int(line.get("nr", "0"))
                    ci, mi = int(line.get("ci", "0")), int(line.get("mi", "0"))
                    cb, mb = int(line.get("cb", "0")), int(line.get("mb", "0"))
                    covered_count += ci > 0
                    total_count += 1
                    if ci or cb:
                        rows.append({"line": number, "instructions_covered": ci, "instructions_missed": mi,
                                     "branches_covered": cb, "branches_missed": mb})
                lines[source_file] = rows
                line_counts[source_file] = covered_count, total_count
    if lines:
        totals["LINE"] = ({"covered": sum(value[0] for value in line_counts.values()),
                           "total": sum(value[1] for value in line_counts.values())} if covered_lines_only else
                          {"covered": sum(line["instructions_covered"] > 0 for value in lines.values() for line in value),
                           "total": sum(len(value) for value in lines.values())})
    return {"format": "jacoco-xml", "xml_sha256": digest(path), "classes": classes, "counters": totals,
            "methods": methods, "lines": lines,
            **({"source_mapping": roots.summary()} if isinstance(roots, SourceIndex) and roots.mapping in PACKAGE_MAPPINGS else {})}


INPUT_COVERAGE_FORMAT = "fbv3-jvm-input-coverage-v2"


def input_coverage(measured: dict, *, measurement_format: str = INPUT_COVERAGE_FORMAT) -> dict:
    """Keep complete covered features while sharing the unexecuted inventory."""
    if measurement_format not in ("", INPUT_COVERAGE_FORMAT):
        raise ValueError("unsupported JVM input coverage format")
    lines = measured["lines"]
    if measurement_format:
        lines = {file: covered for file, rows in lines.items()
                 if (covered := [row for row in rows if row["instructions_covered"] or row["branches_covered"]])}
    value = {"counters": measured["counters"],
        "covered_methods": [row["name"] for row in measured["methods"] if row["covered"]],
        "lines": lines, "xml_sha256": measured["xml_sha256"]}
    if measurement_format:
        value["format"] = measurement_format
    for field in ("classfile_selection", "bytecode_branches", "source_mapping"):
        if field in measured:
            value[field] = measured[field]
    return value
