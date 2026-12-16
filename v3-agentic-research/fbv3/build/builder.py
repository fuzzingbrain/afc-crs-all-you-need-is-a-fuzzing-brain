"""Build a harness inside the project's OSS-Fuzz builder image.

The candidate harness *replaces* one existing build-target source (the
"overlay", e.g. ``/src/compress_fuzzer.c``): it is bind-mounted over that
path and the image's own ``compile`` runs, so the project's ``build.sh``
builds it exactly as it builds its own fuzzers. No image rebuild, no
Dockerfile edits: one ``docker run`` per build.

A marker is injected so the build can tell which produced binary came from
the candidate (a ``build.sh`` that ignores the overlay must not pass as a
success). ``#line 1`` follows the marker so compiler errors keep the line
numbers of the file the agent wrote.
"""

from __future__ import annotations

import logging
import re
import hashlib
import shutil
import uuid
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from fbv3.sandbox import docker

logger = logging.getLogger(__name__)

INFRA_PATTERNS = (
    ("docker_daemon", r"Cannot connect to the Docker daemon"),
    ("disk_full", r"No space left on device"),
    ("image_missing", r"Unable to find image|pull access denied|No such image"),
    ("network", r"Could not resolve host|Temporary failure in name resolution"),
    ("oom_killed", r"(?:fatal error: Killed signal terminated program|unable to execute command: Killed|"
                   r"LLVM ERROR: out of memory|virtual memory exhausted: Cannot allocate memory|"
                   r"terminated with signal 9 \[Killed\])"),
)

LOG_BUDGET = 6000
# Compiler / linker diagnostics (not flags like -Wno-error=...).
DIAG = re.compile(r"(: (fatal )?error:|undefined reference to|ld(\.lld)?: error|error: linker command"
                  r"|: No such file or directory|^ERROR:|make: \*\*\*)")


@dataclass
class BuildResult:
    ok: bool
    sanitizer: str
    out_dir: str
    binary: str = ""  # the fuzz target built from the candidate source
    binaries: list[str] = field(default_factory=list)  # every fuzz target in /out
    error: str = ""
    infra: str = ""  # set when the failure is not the harness's fault
    log_excerpt: str = ""
    log_path: str = ""

    def feedback(self) -> str:
        if self.ok:
            return f"build ok ({self.sanitizer}): {self.binary}"
        head = f"build failed ({self.sanitizer}): {self.error}"
        if self.infra:
            head += "\n" + infra_guidance(self.infra)
        return head + ("\n\n" + self.log_excerpt if self.log_excerpt else "")


def infra_guidance(kind: str) -> str:
    if kind == "oom_killed":
        return ("The compiler or linker exceeded the available memory. Build with one job and disable only "
                "unneeded optional targets using supported build options. Keep the selected API and sanitizer "
                "instrumentation intact. If that still cannot fit, report the resource requirement.")
    return "This failure is infrastructure; retrying once is reasonable."


def inject_marker(source: str, marker: str) -> str:
    return (f'__attribute__((used)) static const char fbv3_build_marker[] = "{marker}";\n'
            f"#line 1\n{source}")


def strip_marker(source: str) -> str:
    lines = source.split("\n", 2)
    if len(lines) == 3 and lines[0].startswith("__attribute__((used)) static const char fbv3_build_marker"):
        return lines[2]
    return source


def excerpt(log: str, budget: int = LOG_BUDGET) -> str:
    """The lines that explain a failed build: diagnostics first, then the tail."""
    lines = log.splitlines()
    diag = [line for line in lines if DIAG.search(line)]
    head = "\n".join(dict.fromkeys(diag))[: budget // 2]
    tail = "\n".join(lines[-80:])[-(budget - len(head)):]
    return (head + "\n...\n" + tail) if head else tail


def classify_infra(log: str, rc: int) -> str:
    for name, pat in INFRA_PATTERNS:
        if re.search(pat, log):
            return name
    if rc in (137, -9):
        return "oom_killed"
    if rc == 124:
        return "timeout"
    return ""


def fuzz_targets(out_dir: Path) -> list[str]:
    """Executables in /out that are libFuzzer/AFL targets."""
    names = []
    for p in sorted(out_dir.iterdir()) if out_dir.is_dir() else []:
        if not p.is_file() or p.suffix or not (p.stat().st_mode & 0o111):
            continue
        try:
            with p.open("rb") as fh:
                if fh.read(4) != b"\x7fELF":
                    continue
            if b"LLVMFuzzerTestOneInput" in p.read_bytes():
                names.append(p.name)
        except OSError:
            continue
    return names


def _contains(path: Path, needle: bytes) -> bool:
    try:
        return needle in path.read_bytes()
    except OSError:
        return False


def prune_out(out_dir: Path, keep: str | set[str]) -> int:
    """Delete the fuzz targets this run will never fuzz. Returns bytes freed.

    A project's build.sh builds *all* of its targets. ImageMagick's builds 154,
    each 110 MB of statically linked ASan, and a run keeps that whole directory
    twice over (address and coverage) for every round of every target: 96 GB
    for a two-target run whose four binaries come to 440 MB. Nothing reads the
    others -- the fuzzers, the coverage export and the symbol dump all name one
    binary -- and everything that is not a fuzz target weighs 7 MB, so only the
    executables are pruned.
    """
    retained = {keep} if isinstance(keep, str) else keep
    freed = 0
    for name in fuzz_targets(out_dir):
        if name in retained:
            continue
        path = out_dir / name
        try:
            size = path.stat().st_size
            path.unlink()
        except OSError as exc:  # a build output we cannot tidy is not a build failure
            logger.debug("pruning %s: %s", path, exc)
            continue
        freed += size
    if freed:
        logger.info("pruned %.1f GB of fuzz targets %s does not use from %s",
                    freed / 1e9, keep, out_dir)
    return freed


def choose_binary(marked: list[str], overlay: str, expected_binary: str = "") -> tuple[str, str]:
    """Which built target is *the* one for this harness, and what to say about it.

    One overlay can compile into many targets: ImageMagick builds 150
    encoder_<format>_fuzzer binaries from a single encoder_fuzzer.cc with a
    per-format macro, so the marker is in all of them. Taking the first by
    name silently hands back encoder_aai_fuzzer while the agent believes it is
    fuzzing the generic decoder. The name is used when it identifies one, and
    otherwise the ambiguity is reported rather than resolved by luck.
    """
    if expected_binary and expected_binary in marked:
        return expected_binary, ""
    stem = Path(overlay).stem
    if stem in marked:
        return stem, ""
    if len(marked) == 1:
        return marked[0], ""
    shown = ", ".join(sorted(marked)[:8]) + (" ..." if len(marked) > 8 else "")
    return "", (f"{overlay} is compiled into {len(marked)} fuzz targets ({shown}), so which one is "
                "this harness cannot be told from the build. That happens when build.sh compiles one "
                "source many times with different macros. Pick a source that produces a single target, "
                "or name the one you mean.")


def build_harness(
    *,
    builder_image: str,
    overlay: str,
    source: str,
    build_dir: Path,
    sanitizer: str = "address",
    engine: str = "libfuzzer",
    context_guidance: bool = False,
    language: str = "c",
    run_id: str = "",
    session_id: str = "",
    timeout_s: int = 1800,
    memory_mb: int = 8192,
    cpus: float = 4.0,
    expected_binary: str = "",
    prune: bool = True,
    stopped=None,
) -> BuildResult:
    """Compile ``source`` as ``overlay`` in ``builder_image`` into ``build_dir/out``.

    ``prune`` deletes the other fuzz targets build.sh produced; see ``prune_out``.
    """
    if stopped is not None:
        from fbv3.budget import remaining_timeout
        remaining_timeout(timeout_s, stopped=stopped)
    if not overlay.startswith("/src/") or ".." in PurePosixPath(overlay).parts or ":" in overlay or "\0" in overlay:
        return BuildResult(False, sanitizer, "", error=f"overlay {overlay!r} must be a path under /src/")
    build_dir = Path(build_dir).resolve()
    out_dir, work_dir = build_dir / "out", build_dir / "work"
    shutil.rmtree(out_dir, ignore_errors=True)
    out_dir.mkdir(parents=True, exist_ok=True)
    work_dir.mkdir(parents=True, exist_ok=True)
    marker = "FBV3MARK-" + uuid.uuid4().hex
    src_file = build_dir / ("harness" + (Path(overlay).suffix or ".c"))
    from fbv3.build.context_engine import instrument
    src_file.write_text(inject_marker(instrument(source, enabled=context_guidance, engine=engine), marker))
    script = (docker.BUILD_PREFIX + 'if [ -f "$SRC/build.sh" ]; then cp "$SRC/build.sh" /out/.fbv3_build_recipe; fi\n'
              + "compile > /out/.fbv3_build.log 2>&1; rc=$?; "
              f"chown -R {docker.uid_gid()} /out /work 2>/dev/null; exit $rc")
    argv = [
        "docker", "run", "--rm", "--entrypoint", "bash",
        *docker.label_args(run_id, "build", session_id),
        *docker.resource_args(memory_mb, cpus, 4096),
        *docker.build_environment(memory_mb, cpus),
        "-e", f"FUZZING_ENGINE={engine}", "-e", f"SANITIZER={sanitizer}",
        "-e", "ARCHITECTURE=x86_64", "-e", f"FUZZING_LANGUAGE={'c++' if language == 'c++' else 'c'}",
        *docker.bind_mount(src_file, overlay, "ro"),
        *docker.bind_mount(out_dir, "/out"), *docker.bind_mount(work_dir, "/work"),
        builder_image, "-c", script,
    ]
    proc = docker.run_container(argv, timeout=timeout_s, **({"stopped": stopped} if stopped is not None else {}))
    log_file = out_dir / ".fbv3_build.log"
    log = log_file.read_text(errors="replace") if log_file.is_file() else ""
    log += proc.stderr.decode("utf-8", "replace")
    (build_dir / "build.log").write_text(log)
    log_file.unlink(missing_ok=True)
    recipe_file = out_dir / ".fbv3_build_recipe"
    recipe = recipe_file.read_text(errors="replace") if recipe_file.is_file() else None
    recipe_file.unlink(missing_ok=True)
    targets = fuzz_targets(out_dir)
    res = BuildResult(False, sanitizer, str(out_dir), binaries=targets, log_path=str(build_dir / "build.log"))
    if proc.returncode != 0:
        res.infra = classify_infra(log, proc.returncode)
        res.error = (f"infrastructure failure ({res.infra}), not a harness defect" if res.infra
                     else f"compile exited {proc.returncode}")
        res.log_excerpt = excerpt(log)
        return res
    marked = [t for t in targets if _contains(out_dir / t, marker.encode())]
    if not marked:
        res.error = ("the build succeeded but no fuzz target contains the candidate harness: "
                     f"{overlay} is not compiled by build.sh into any target (targets: {targets})")
        res.log_excerpt = excerpt(log, 2000)
        return res
    res.binary, ambiguity = choose_binary(marked, overlay, expected_binary)
    if ambiguity:
        res.error = ambiguity
        res.binaries = sorted(marked)
        return res
    if prune:
        prune_out(out_dir, res.binary)
    from fbv3.build.evidence import record, sha256
    record(out_dir,res.binary,log=log,recipe=recipe,image=builder_image,sanitizer=sanitizer,
           engine=engine,language=language,marker=marker,
           provided_sources={overlay:hashlib.sha256(source.encode()).hexdigest()},
           staged_sources={overlay:sha256(src_file)})
    res.ok = True
    return res
