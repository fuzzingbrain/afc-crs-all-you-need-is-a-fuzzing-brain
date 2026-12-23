"""Ordinary public-API observations in the exact, read-only target runtime."""
from __future__ import annotations

import hashlib
import json
import math
import re
import shlex
import time
import uuid
from pathlib import Path

from fbv3.common.time_limit import remaining_timeout
from fbv3.common.files import atomic_bytes, atomic_text
from fbv3.core.jvm.evidence import bundle_manifest, contains_class, digest, read_input, save
from fbv3.core.jvm.launch import environment, quoted

FORMAT = "fbv3-jvm-api-observation-v1"
MAIN_CLASS = "fbv3.observe.Observation"
MAX_SOURCE_BYTES = 64 * 1024
MAX_LOG_BYTES = 16 * 1024 * 1024


def checked(directory, runtime_sha256, image):
    """Revalidate a completed observation before delivering its evidence."""
    from fbv3.core.jvm.evidence import read_saved
    directory = Path(directory)
    if directory.is_symlink() or (directory / "classes").is_symlink():
        raise ValueError("saved Java API observation contains a directory symlink")
    value = json.loads(read_saved(directory, directory / "witness.json", 1024 * 1024))
    if not isinstance(value, dict) or not isinstance(value.get("error"), str):
        raise ValueError("saved Java API observation has invalid witness fields")
    executed = type(value.get("exit_code")) is int
    names = {"input": 4 * 1024 * 1024, "source/Observation.java": MAX_SOURCE_BYTES,
             "run.sh": 1024 * 1024, "compile.log": MAX_LOG_BYTES}
    if executed:
        names.update({"output/stdout.log": MAX_LOG_BYTES, "output/stderr.log": MAX_LOG_BYTES,
                      "container.log": MAX_LOG_BYTES})
    if (value.get("format") != FORMAT or value.get("runtime_sha256") != runtime_sha256
            or value.get("image") != image or value.get("main_class") != MAIN_CLASS
            or type(value.get("compile_exit_code")) is not int
            or not executed and value.get("exit_code") is not None
            or value.get("execution_complete") is not (executed and value["exit_code"] != 124)
            or not isinstance(value.get("files"), dict) or set(value["files"]) != set(names) or not isinstance(value.get("classes"), dict)
            or len(value["classes"]) > 128):
        raise ValueError("saved Java API observation identity changed")
    for name, limit in names.items():
        if hashlib.sha256(read_saved(directory, directory / name, limit)).hexdigest() != value["files"][name]:
            raise ValueError("saved Java API observation file changed: " + name)
    if value["files"]["input"] != value.get("input_sha256"):
        raise ValueError("saved Java API observation input changed")
    actual_names = set()
    for path in (directory / "classes").rglob("*"):
        if path.is_symlink():
            raise ValueError("saved Java API observation contains a class symlink")
        if path.is_file():
            actual_names.add(path.relative_to(directory / "classes").as_posix())
            if len(actual_names) > 128:
                raise ValueError("saved Java API observation contains too many classes")
    if actual_names != set(value["classes"]):
        raise ValueError("saved Java API observation class inventory changed")
    total = 0
    for name, sha in value["classes"].items():
        if (not isinstance(name, str) or "\\" in name or not name.endswith(".class")
                or any(part in ("", ".", "..") for part in name.split("/"))
                or executed and not re.fullmatch(r"fbv3/observe/Observation(?:\$[^/]+)?\.class", name)):
            raise ValueError("saved Java API observation class escaped its namespace")
        raw = read_saved(directory, directory / "classes" / name, 8 * 1024 * 1024)
        total += len(raw)
        if total > 8 * 1024 * 1024 or hashlib.sha256(raw).hexdigest() != sha:
            raise ValueError("saved Java API observation class changed")
    if executed and (value["compile_exit_code"] != 0 or "fbv3/observe/Observation.class" not in value["classes"]):
        raise ValueError("saved Java API observation did not compile its main class")
    return value


def launcher(recipe, binary, class_path, memory_mb, cpus):
    cp = ":".join([*("/out/" + name for name in class_path), "/observer/classes"])
    heap = max(64, min(512, int(memory_mb * .5)))
    prepared, _ = environment(recipe, binary)
    lines = ["#!/bin/bash", "set -euo pipefail", "here=/out", *prepared]
    lines.append("java " + " ".join(quoted(arg) for arg in recipe.get("jvm_args", []))
        + f" -Xms16m -Xmx{heap}m -XX:ActiveProcessorCount={max(1, math.ceil(cpus))} -cp "
        + shlex.quote(cp) + " " + MAIN_CLASS + " /input")
    return "\n".join(lines) + "\n"


def execute(ctx, java_source, input_path, timeout):
    """Compile one helper; never promote its output into Jazzer crash evidence."""
    from fbv3.core.jvm.evidence import read_saved
    from fbv3.common.sandbox import docker
    if not isinstance(java_source, str) or not 1 <= len(java_source.encode("utf-8")) <= MAX_SOURCE_BYTES:
        raise ValueError("provide at most 64 KiB of Java source for fbv3.observe.Observation")
    started = time.monotonic()
    deadline = started + timeout
    cfg = ctx["jvm"]
    build, workspace = Path(cfg["build_out"]), Path(ctx["ws_root"])
    data = read_input(input_path)
    if bundle_manifest(build) != cfg["runtime_files"]:
        raise ValueError("JVM runtime changed before API observation")
    input_sha = hashlib.sha256(data).hexdigest()
    source_sha = hashlib.sha256(java_source.encode("utf-8")).hexdigest()
    root = Path(cfg["campaign"]) / "api-observations" / uuid.uuid4().hex
    for part in (root / "source", root / "classes", root / "output"):
        part.mkdir(parents=True)
    atomic_bytes(root / "input", data)
    atomic_text(root / "source/Observation.java", java_source)
    class_path = cfg["recipe"]["class_path"]
    script = launcher(cfg["recipe"], cfg["binary"], class_path, cfg["memory_mb"], cfg["cpus"])
    atomic_text(root / "run.sh", script)

    def run(args, mounts):
        return docker.run_container(["docker", "run", "--rm", *docker.label_args(ctx.get("run_id", ""), "jvm-observation"),
            "--network", "none", "--user", docker.uid_gid(), "-e", "HOME=/tmp", "-w", "/tmp",
            "--entrypoint", args[0], *docker.resource_args(cfg["memory_mb"], cfg["cpus"]),
            *docker.bind_mount(build, "/out", "ro"),
            *(arg for host, guest, mode in mounts for arg in docker.bind_mount(host, guest, mode)),
            cfg["image"], *args[1:]], timeout=remaining_timeout(120, deadline))

    cp = ":".join("/out/" + name for name in class_path)
    compile_args = ["bash", "-c", 'if [ -n "${JAVA_HOME:-}" ]; then exec "$JAVA_HOME/bin/javac" "$@"; else exec javac "$@"; fi',
        "fbv3-target-javac", "-encoding", "UTF-8", "-g", "-proc:none", "-implicit:none", "-sourcepath", "",
        "-cp", cp, "-d", "/observer/classes", "/observer/source/Observation.java"]
    compiled = run(compile_args, [(root / "source", "/observer/source", "ro"), (root / "classes", "/observer/classes", "rw")])
    atomic_bytes(root / "compile.log", compiled.stdout + compiled.stderr)
    files = bundle_manifest(root / "classes")
    error = ""
    if compiled.returncode:
        error = "Java observation compilation failed: " + (compiled.stdout + compiled.stderr).decode(errors="replace")[-3000:]
    elif ("fbv3/observe/Observation.class" not in files or len(files) > 128
          or any(not re.fullmatch(r"fbv3/observe/Observation(?:\$[^/]+)?\.class", name) for name in files)
          or sum((root / "classes" / name).stat().st_size for name in files) > 8 * 1024 * 1024):
        error = "Java observation must compile only fbv3.observe.Observation and its nested classes"
    elif any(contains_class(build / entry, name.removesuffix(".class").replace("/", "."))
             for name in files for entry in class_path):
        error = "Java observation classes collide with the pinned target runtime"
    result, output, stderr = None, b"", b""
    if not error:
        # Limit each retained stream before execution so an accidental verbose
        # helper cannot exhaust host memory through docker's captured pipes.
        result = run(["bash", "-c", 'ulimit -f 16384; exec bash /observer/run.sh > /observation-output/stdout.log 2> /observation-output/stderr.log'],
            [(root / "classes", "/observer/classes", "ro"), (root / "run.sh", "/observer/run.sh", "ro"),
             (root / "input", "/input", "ro"), (root / "output", "/observation-output", "rw")])
        for name in ("stdout.log", "stderr.log"):
            if not (root / "output" / name).exists() and not (root / "output" / name).is_symlink():
                atomic_bytes(root / "output" / name, b"")
                error = "Java observation did not create its output streams: " + (result.stdout + result.stderr).decode(errors="replace")[-1000:]
        output = read_saved(root, root / "output/stdout.log", MAX_LOG_BYTES)
        stderr = read_saved(root, root / "output/stderr.log", MAX_LOG_BYTES)
        atomic_bytes(root / "container.log", result.stdout + result.stderr)
    if bundle_manifest(build) != cfg["runtime_files"]:
        raise ValueError("JVM runtime changed during API observation")
    if bundle_manifest(root / "classes") != files:
        raise ValueError("Java observation classes changed during execution")
    if (digest(root / "input") != input_sha or digest(root / "source/Observation.java") != source_sha
            or digest(root / "run.sh") != hashlib.sha256(script.encode()).hexdigest()):
        raise ValueError("Java observation input or program changed during execution")
    names = ["input", "source/Observation.java", "run.sh", "compile.log"]
    if result is not None:
        names += ["output/stdout.log", "output/stderr.log", "container.log"]
    witness = {"format": FORMAT, "runtime_sha256": cfg["runtime_sha256"], "image": cfg["image"],
        "session_id": ctx.get("session_id", ""), "role": ctx.get("role", ""),
        "input_sha256": input_sha, "class_path": class_path,
        "compile_class_path": class_path, "main_class": MAIN_CLASS,
        "compile_exit_code": compiled.returncode, "exit_code": result.returncode if result is not None else None,
        "execution_complete": result is not None and result.returncode != 124, "error": error,
        "elapsed_seconds": round(time.monotonic() - started, 6), "classes": files,
        "files": {name: digest(root / name) for name in names}}
    save(root / "witness.json", witness)
    visible = "/ws/" + (root / "witness.json").relative_to(workspace).as_posix()
    return {"ok": not error and witness["execution_complete"], "error": error, "witness": visible,
        "witness_sha256": digest(root / "witness.json"),
        "runtime_sha256": cfg["runtime_sha256"], "input_sha256": witness["input_sha256"],
        "compile_exit_code": compiled.returncode, "exit_code": witness["exit_code"],
        "stdout": output[:8000].decode(errors="replace"), "stderr": stderr[-8000:].decode(errors="replace"),
        "stdout_bytes": len(output), "stderr_bytes": len(stderr),
        "note": "Ordinary Java program output; review the retained helper source. This does not establish harness reachability, coverage, or a confirmed security finding."}
