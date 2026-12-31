"""What every containerised build shares: its directory, its log and how it failed.

A marker is put into each harness source, so a build can prove that a produced
binary contains that harness. ``#line 1`` follows the marker so compiler errors
keep the line numbers of the submitted file.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from pathlib import Path

logger = logging.getLogger(__name__)

INFRA_PATTERNS = (
    ("docker_daemon", r"Cannot connect to the Docker daemon"),
    ("disk_full", r"(?i)no space left on device"),
    ("image_missing", r"Unable to find image|pull access denied|No such image"),
    ("network", r"Could not resolve host|Temporary failure (?:in name resolution|resolving)"),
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
    binary: str = ""  # the fuzz target built from the harness source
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
    # ``used`` keeps the marker through the compiler, ``retain`` through a linker that drops unused data.
    return ("#if defined(__has_attribute)\n#if __has_attribute(retain)\n__attribute__((retain))\n#endif\n#endif\n"
            f'__attribute__((used)) static const char fbv3_build_marker[] = "{marker}";\n'
            f"#line 1\n{source}")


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
