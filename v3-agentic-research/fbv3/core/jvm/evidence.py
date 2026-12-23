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

from fbv3.common.config import ConfigError
from fbv3.common.files import atomic_text

MAX_INPUT = 4 * 1024 * 1024
UNKNOWN_THROWABLE = "jvm.unknown-throwable"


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


def read_saved(root: Path, path: Path, limit: int) -> bytes:
    """Read a bounded regular file below ``root`` without following any symlink."""
    current = root
    for part in path.relative_to(root).parts:
        current = current / part
        if current.is_symlink():
            raise ValueError("saved JVM evidence path contains a symlink")
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise ValueError("saved JVM evidence is not a bounded regular file")
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("saved JVM evidence is too large")
    return raw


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
    for key in ("build_sh", "target_class", "harness_path", "harness_code"):
        if not isinstance(value.get(key), str) or not value[key].strip():
            raise ConfigError("missing JVM build field: " + key)
    if not re.fullmatch(r"[\w$]+(?:\.[\w$]+)*", value["target_class"], re.ASCII):
        raise ConfigError("invalid JVM target_class")
    harness = PurePosixPath(relative(value["harness_path"]))
    if harness.suffix == ".java" and value["target_class"].rsplit(".", 1)[-1].split("$", 1)[0] != harness.stem:
        raise ConfigError("target_class must name the Jazzer harness, "
                          "not the upstream library API; harness_path is " + str(harness))
    for key in ("class_path", "project_classes"):
        if not isinstance(value.get(key), list) or not value[key]:
            raise ConfigError("JVM build needs " + key)
        for item in value[key]:
            if not isinstance(item, str):
                raise ConfigError(key + " must contain relative paths")
            relative(item)
    if set(value["class_path"]).issubset(value["project_classes"]):
        raise ConfigError("class_path must include the separately compiled harness directory or JAR; "
                          "project_classes contains only upstream classes")
    patterns = value.get("instrumentation_includes")
    if not isinstance(patterns, list) or not patterns or any(not isinstance(p, str) or not re.fullmatch(r"[\w.$*]+", p, re.ASCII) for p in patterns):
        raise ConfigError("JVM build needs explicit instrumentation_includes")
    for key in ("runtime_files", "workdir_files", "source_roots", "source_excludes"):
        items = value.get(key, [])
        if not isinstance(items, list) or any(not isinstance(item, str) for item in items):
            raise ConfigError(key + " must be a list of relative paths")
        for item in items:
            relative(item)
    source_extensions(value["source_languages"])
    from fbv3.core.jvm.source_encoding import source as source_encoding
    source_encoding(value)
    for key in ("jvm_args", "native_sanitizers"):
        if not isinstance(value.get(key, []), list) or any(not isinstance(x, str) or any(ord(c) < 32 for c in x) for x in value.get(key, [])):
            raise ConfigError(key + " must be a list of strings without control characters")
    if set(value.get("native_sanitizers", [])) - {"address", "undefined"}:
        raise ConfigError("native_sanitizers supports address and undefined")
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
    return value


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


_EXCEPTION_HEADER = re.compile(r'(?:Java Exception:|Exception in thread "[^"]+"|^Caused by:)[ \t]*([^\r\n]*)', re.M)
_THROWABLE_NAME = re.compile(r"((?:(?:[^\W\d]|\$)[\w$]*\.)+(?:[^\W\d]|\$)[\w$]*|[A-Z_$][\w$]*)(?::[^\r\n]*)?$")
_FRAME = re.compile(r"^\s*at\s+(?:(?:[\w.@+-]+/)?[\w.@+-]*/)?([\w.$<>-]+)\(([^():]+\.(?:java|kt|kts)):(\d+)\)", re.M)


def unclassified_exception(output: str, exit_code: int) -> dict | None:
    """Retain a reported Jazzer exception without inventing a source signature."""
    from fbv3.core.fuzz.replay_status import failure_reason
    if type(exit_code) is not int or not exit_code or failure_reason(output, exit_code):
        return None
    headers = list(re.finditer(r"^== Java Exception:[ \t]*([^\r\n]*)", output, re.M))
    if not headers:
        return None
    final = headers[-1]
    from fbv3.core.jvm.throwable import parse
    structured = parse(output[final.start():])
    name = _THROWABLE_NAME.fullmatch(final.group(1))
    return {"class": structured["class"] if structured else name.group(1) if name else UNKNOWN_THROWABLE,
        "exception_class_status": "runtime" if structured else "reported" if name else "unavailable",
        "reason": "no source-located fault signature",
        **({"exception_chain": structured["chain"], "exception_chain_complete": structured["complete"]}
           if structured else {})}


def fault(output: str, target_class: str = "") -> dict | None:
    """The located failure a Jazzer run reported, or None."""
    from fbv3.core.fuzz.signature import CrashSignature, compute_signature
    matches = list(_EXCEPTION_HEADER.finditer(output))
    if not matches:
        if "Java Exception:" not in output and "Exception in thread" not in output:
            native = compute_signature(output)
            if native.crash_class and native.frames:
                frames = [list(frame) for frame in native.frames]
                return {"class": native.crash_class, "frames": frames, "source_frames": frames,
                        "signature": native.key, "signature_short": native.short}
        return None
    text = output[matches[-1].start():]
    name = _THROWABLE_NAME.fullmatch(matches[-1].group(1))
    kind = name.group(1) if name else UNKNOWN_THROWABLE
    frames = [[m.group(1), m.group(2), int(m.group(3))] for m in _FRAME.finditer(text)]
    from fbv3.core.jvm.throwable import parse
    structured = parse(text)
    if structured:
        kind = structured["class"]
        frames = structured["frames"] or frames
    canaries = ("jaz.Zer.", "jaz.Ter.")
    runtime = ("java.", "javax.", "jdk.", "sun.", "com.code_intelligence.jazzer.", target_class + ".", *canaries)
    project = [f for f in frames if not f[0].startswith(runtime)]
    located = project or [f for f in frames if not f[0].startswith(canaries)]
    chosen, recursive = located[:3], []
    if kind == "java.lang.StackOverflowError":
        from fbv3.core.jvm.recursion import cycle
        recursive = cycle(project)
        chosen = recursive or chosen
    if not chosen:
        return None
    signature = CrashSignature(kind, tuple(tuple(f) for f in chosen), exact_locations=bool(recursive))
    return {"class": kind, "frames": chosen, "source_frames": located, "signature": signature.key,
            "exception_class_status": ("runtime" if structured else "unavailable" if kind == UNKNOWN_THROWABLE
                                       else "reported"),
            **({"recursion_cycle": recursive} if recursive else {}),
            **({"exception_chain": structured["chain"], "exception_chain_complete": structured["complete"],
                "exception_frames_status": "runtime" if structured["frames"] else "reported"} if structured else {}),
            "signature_short": signature.short}


SOURCE_LANGUAGES = {"java": (".java",), "kotlin": (".kt", ".kts")}


def source_extensions(languages) -> set[str]:
    if (not isinstance(languages, (list, tuple)) or not languages
            or any(not isinstance(language, str) or language not in SOURCE_LANGUAGES for language in languages)
            or len(set(languages)) != len(languages)):
        raise ConfigError("source_languages must select distinct supported JVM source languages: java, kotlin")
    return {extension for language in languages for extension in SOURCE_LANGUAGES[language]}


def source_index(source: Path, *, selected=(), languages=("java",), excluded=(), encoding=None) -> dict[str, list[str]]:
    from fbv3.core.jvm.source_map import SourceIndex
    extensions = source_extensions(languages)
    resolved_source = source.resolve()
    exclusions = []
    for name in excluded:
        path = source / relative(name)
        if (path.is_symlink() or not path.resolve().is_relative_to(resolved_source)
                or not (path.is_file() or path.is_dir())):
            raise ConfigError("JVM source exclusion is missing or escapes the project: " + str(path))
        exclusions.append(Path(name))
    roots = SourceIndex(encoding)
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
    return source_index(source, selected=recipe.get("source_roots", []),
                        languages=recipe["source_languages"], excluded=recipe.get("source_excludes", []),
                        encoding=recipe.get("source_encoding"))


def coverage_xml(path: Path, source: Path, *, sources=None, covered_lines_only=False) -> dict:
    """Only count classes with one selected source in the frozen project."""
    roots = source_index(source) if sources is None else sources
    classes, methods, lines, line_counts = [], [], {}, {}
    totals = {k: {"covered": 0, "total": 0} for k in ("METHOD", "LINE", "BRANCH", "INSTRUCTION")}
    for package in ET.parse(path).getroot().iter("package"):
        def matched_source(filename):
            return roots.matched(package.get("name", ""), filename)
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
            "methods": methods, "lines": lines, "source_mapping": roots.summary()}


INPUT_COVERAGE_FORMAT = "fbv3-jvm-input-coverage-v2"


def input_coverage(measured: dict) -> dict:
    """Keep complete covered features while sharing the unexecuted inventory."""
    lines = {file: covered for file, rows in measured["lines"].items()
             if (covered := [row for row in rows if row["instructions_covered"] or row["branches_covered"]])}
    value = {"format": INPUT_COVERAGE_FORMAT, "counters": measured["counters"],
        "covered_methods": [row["name"] for row in measured["methods"] if row["covered"]],
        "lines": lines, "xml_sha256": measured["xml_sha256"]}
    for field in ("classfile_selection", "bytecode_branches", "source_mapping"):
        if field in measured:
            value[field] = measured[field]
    return value
