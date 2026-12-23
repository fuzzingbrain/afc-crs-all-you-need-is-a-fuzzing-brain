# Ported from FuzzingBrain v2 (fuzzingbrain/fuzzer/signature.py); stdlib only.
"""What makes two crashes the same crash.

Deduplicating on the input's bytes counts distinct inputs, not distinct bugs: a
fuzzer that finds one overflow ten ways files ten crashes, and a PoC count built
on that says ten when the answer is one.

A signature is the sanitizer's class plus the innermost project frames -- the
place the program broke and how it broke. Two things it deliberately leaves out:

  * harness frames, which every crash on a given target shares and which
    therefore carry no information about which bug this is;
  * the outer call chain, which varies with the input that got there. Two inputs
    reaching the same overflow through different callers are the same bug.

The frame count is the whole tradeoff. Too few and separate bugs in one function
collapse together; too many and one bug splits, because -O1 inlining moves the
boundary between frames -- in wireshark's json dissector the faulting frame and
its caller share a program counter outright. It is configurable for that reason,
and the default was chosen by running every bug in the corpus through it.
"""

from __future__ import annotations

import hashlib
import posixpath
import re
from dataclasses import dataclass, field
from typing import List, Optional, Sequence

# ASan/UBSan/LSan report the class in different places and spellings.
# MemorySanitizer prints "WARNING: MemorySanitizer: use-of-uninitialized-value"
# (WARNING, not ERROR) -- under MSAN_OPTIONS=halt_on_error=1 (what the verifier
# uses) that still aborts the process, so it IS a crash.
# The SUMMARY line carries the same class as the ERROR line, and it is the one
# that survives: a deep stack trace pushes the ERROR line out of any bounded
# capture, and a crash with no class is not counted as a crash at all.
_ASAN_ERROR = re.compile(r"(?:ERROR|WARNING|SUMMARY): \w*Sanitizer: ([a-zA-Z0-9_-]+)")
_UBSAN_LINE = re.compile(r"runtime error: (.+?)(?:\s*\(|$)", re.MULTILINE)
_LSAN_LEAK = re.compile(r"(?:ERROR: LeakSanitizer|SUMMARY: .*LeakSanitizer)")
# libFuzzer prints "==N== ERROR: libFuzzer: deadly signal" (and a matching
# SUMMARY line) for a fault it caught via its own signal handler -- SIGABRT
# (abort()/assert), SIGSEGV, SIGFPE, etc. -- when no sanitizer report was
# emitted. The message is lowercase with a space, unlike ASan's DEADLYSIGNAL. "fuzz target exited" is deliberately NOT here:
# a target calling exit() on its own is not a fault.
# libFuzzer says so itself before it ends the process, and it may end it by
# aborting; these are resource verdicts about the environment, not faults.
_NOT_A_FAULT = re.compile(r"libFuzzer: (?:timeout|out-of-memory)|ERROR: libFuzzer: deadly signal \(timeout\)")

_LIBFUZZER_DEADLY = re.compile(
    r"(?:DEADLYSIGNAL|SEGV on unknown address|libFuzzer:\s*deadly signal)",
    re.IGNORECASE,
)

# How the process died, for a process that printed nothing at all. A fatal
# signal IS a crash: a sanitizer report is evidence of one, not the definition
# of one. A stack overflow deep enough to fault *inside* the sanitizer's own
# interceptor kills the process before any handler can print -- libyaml's
# recursive composer does that on 200k '[' and exits 139 under a four-line
# libFuzzer banner, which a text-only gate discarded as "not a crash" after
# two agents had verified the bug at 0.90 and 0.95.
#
# SIGKILL is deliberately absent: that is the memory cap or the OOM killer,
# which is the environment and not the code. So are SIGTERM and SIGXCPU (the
# timeout), and so is any ordinary non-zero exit -- a target that returns 1
# has not crashed.
FATAL_SIGNALS = {
    4: "deadly-signal",   # SIGILL
    6: "deadly-signal",   # SIGABRT: assert(), abort(), _FORTIFY_SOURCE
    7: "segv",            # SIGBUS
    8: "deadly-signal",   # SIGFPE
    11: "segv",           # SIGSEGV
    31: "deadly-signal",  # SIGSYS
}

# "#3 0x55f0 in mg_vxprintf /src/mongoose/mongoose.c:1234:9"
# The function is everything between "in " and the path, because a demangled
# C++ frame contains spaces: "operator new(unsigned long)" truncated at the
# first word becomes "operator", which then slips past the runtime-frame filter
# and lands in the signature.
_FRAME = re.compile(
    r"#\d+\s+0x[0-9a-fA-F]+\s+in\s+(.+?)\s+(/[^\s:]+|[^\s:/]+\.[a-zA-Z]+)"
    r"(?::(\d+))?(?=[\s:]|$)"
)
_LOCATED_FRAME = re.compile(
    r"#\d+\s+0x[0-9a-fA-F]+\s+in\s+(.+?)\s+"
    r"((?:/|[A-Za-z]:[\\/]).+?|[^\s:/]+\.[a-zA-Z]+):(\d+)"
    r"(?::\d+)?(?:\s+\(.*\))?\s*$"
)


def _frames(output: str):
    """Prefer the trailing source location, which may contain spaces or colons."""
    for line in output.splitlines():
        match = _LOCATED_FRAME.search(line) or _FRAME.search(line)
        if match:
            yield match.group(1), (match.group(2) or "").replace("\\", "/"), match.group(3)

# ASan spells the same fault differently on the ERROR line and the SUMMARY line.
_CLASS_ALIASES = {
    "requested": "allocation-size-too-big",
    "detected": "memory-leak",
    "SEGV": "segv",
    "DEADLYSIGNAL": "segv",
    # "AddressSanitizer: out of memory: allocator is trying to allocate ..."
    # The spelling has spaces, so only the first word is captured and the class
    # came out as the bare word "out".
    "out": "out-of-memory",
}

# Frames belonging to the fuzzing machinery rather than the program under test.
_RUNTIME_FRAME = re.compile(
    # _Z is the Itanium ABI prefix for ordinary project functions too. Keep
    # those frames when a symbolizer leaves C++ names mangled; only known
    # allocation/standard-library names belong to the runtime by spelling.
    r"^(?:__|_Z(?:n[aw]|d[al]|St|N[KVR]*St)|fuzzer::|LLVMFuzzerTestOneInput$|main$|__libc_start_main$"
    r"|start_thread$|clone$|__asan|__lsan|__ubsan|__sanitizer|operator new"
    r"|operator delete|std::)"
)
_RUNTIME_PATH = ("/llvm-project/", "/compiler-rt/", "/usr/lib/", "/lib/x86_64")


@dataclass(frozen=True)
class CrashSignature:
    """The identity of a crash: how it broke, and where."""

    crash_class: str
    frames: tuple = field(default_factory=tuple)  # (func, file, line) innermost first
    exact_locations: bool = False  # versioned JVM recursion identities retain every callsite

    @property
    def key(self) -> str:
        """A stable string two crashes share exactly when they are the same.

        The faulting frame carries its line; the frames behind it do not. One
        function often holds several distinct bugs -- shadowsocks has five
        separate overflows inside json_parse_ex -- and without the line they
        collapse into one, which is exactly the undercount this class exists to
        prevent. Deduplication happens within a run, against one binary, so the
        line is stable; the callers' lines are dropped because they move with
        whatever input reached them.
        """
        parts = [self.crash_class or "unknown"]
        for i, (fn, fl, ln) in enumerate(self.frames):
            parts.append(f"{fn}@{fl}:{ln}" if (i == 0 or self.exact_locations) and ln > 0 else f"{fn}@{fl}")
        return "|".join(parts)

    @property
    def short(self) -> str:
        """A hash for storage and comparison, and for logging without noise."""
        return hashlib.sha1(self.key.encode()).hexdigest()[:16]

    def describe(self) -> str:
        if not self.frames:
            return self.crash_class or "unknown"
        top = self.frames[0]
        return f"{self.crash_class or 'unknown'} in {top[0]}" + (f" ({top[1]}:{top[2]})" if top[2] > 0 else "")

    def __bool__(self) -> bool:
        return bool(self.crash_class or self.frames)


def _canonical_class(raw: str) -> str:
    raw = (raw or "").strip()
    return _CLASS_ALIASES.get(raw, raw)


def _is_runtime_frame(func: str, path: str, harness_names: Sequence[str]) -> bool:
    """Whether this frame belongs to the fuzzing machinery, not the program.

    The harness names are passed in rather than pattern-matched: AIxCC harnesses
    are called handler_telnet, TestFuzzCoreServer, customfuzz3 and
    avif_fuzztest_yuvrgb@YuvRgbFuzzTest.Convert, and no pattern covers that set.
    Knowing the name is both cheaper and correct.
    """
    if _RUNTIME_FRAME.match(func):
        return True
    if any(seg in path for seg in _RUNTIME_PATH):
        return True
    base = path.rsplit("/", 1)[-1]
    for h in harness_names:
        if not h:
            continue
        stem = h.split("@")[0]
        if stem and (stem == base or stem == base.rsplit(".", 1)[0] or stem == func):
            return True
    return bool(re.search(r"(?:_fuzzer|_fuzz|fuzz_target)\.(?:c|cc|cpp)$", base))


def in_harness(output: str, harness_names: Sequence[str]) -> bool:
    """Is the innermost frame that is not sanitizer, library or engine code the harness's own?"""
    if "Java Exception:" in output or "Exception in thread" in output:
        from fbv3.core.jvm.evidence import fault
        frames = (fault(output) or {}).get("frames") or []
        return bool(frames) and any(frames[0][0].startswith(name + ".") or frames[0][1] in (name, name + ".java")
                                    for name in harness_names)
    for func, path, _ in _frames(output):
        if not _is_runtime_frame(func, path, ()):
            return _is_runtime_frame(func, path, harness_names)
    return any("LLVMFuzzerTestOneInput" in func for func, _, _ in _frames(output))


def java_cycle(output: str) -> dict:
    """The exact repeating frames of a Java stack overflow, as a crash record keeps them."""
    if "Java Exception:" not in output and "Exception in thread" not in output:
        return {}
    from fbv3.core.jvm.evidence import fault
    cycle = (fault(output) or {}).get("recursion_cycle")
    return {"jvm_recursion_cycle": cycle} if cycle else {}


def recursion_cycle(output: str, harness_names: Optional[Sequence[str]] = None) -> List[str]:
    """The functions that repeat in the stack: the cycle an unbounded recursion runs in.

    A stack overflow's top frames are wherever the stack happened to run out,
    so they do not identify the defect -- two overflows in one recursive
    scanner come out as different signatures. What identifies it is the cycle.
    """
    harness_names = list(harness_names or [])
    seen: dict = {}
    for func, path, _ in _frames(output):
        if _is_runtime_frame(func, path, harness_names):
            continue
        key = (func, path)
        seen[key] = seen.get(key, 0) + 1
    return sorted({key[0] for key, count in seen.items() if count > 1})


def source_frames(output: str, harness_names: Sequence[str] = ()) -> list[list]:
    """Distinct source-located project frames for policy review, not deduplication."""
    frames, seen = [], set()
    for function, path, line in _frames(output):
        if not line or int(line) <= 0 or _is_runtime_frame(function, path, harness_names):
            continue
        frame = (function, path, int(line))
        if frame not in seen:
            seen.add(frame)
            frames.append(list(frame))
    if not frames and ("Java Exception:" in output or "Exception in thread" in output):
        from fbv3.core.jvm.evidence import fault
        java = fault(output)
        if java:
            return [f for f in java["source_frames"] if not any(f[0].startswith(name + ".") or
                    f[1] == name or f[1] == name + ".java" for name in harness_names)]
    return frames


def _cycle_path(path: str) -> str:
    value = posixpath.normpath(path.replace("\\", "/"))
    for prefix in ("/src/", "/source/"):
        if value.startswith(prefix):
            return value[len(prefix):]
    return value


def recursion_locations(record: dict) -> set[tuple[str, str]]:
    """Source identities for grouping cycles."""
    names = set(record.get("cycle") or record.get("recursion_cycle") or [])
    locations = {(str(row[0]), _cycle_path(str(row[1]))) for row in record.get("recursion_locations") or []
                 if isinstance(row, (list, tuple)) and len(row) == 2 and row[0] in names and row[1]}
    if "recursion_locations" in record:
        return locations
    counts = {}
    for fn, path, line in _frames(record.get("output_tail") or ""):
        if fn in names and path and line and int(line) > 0:
            key = (fn, _cycle_path(path))
            counts[key] = counts.get(key, 0) + 1
    locations.update(key for key, count in counts.items() if count > 1)
    located = {fn for fn, _ in locations}
    locations.update((fn, _cycle_path(path)) for fn, path, line in record.get("top_frames") or []
                     if fn in names - located and path and int(line) > 0)
    return locations


def cycles_overlap(left: dict, right: dict) -> bool:
    """Do not merge same-named recursive functions from different source files."""
    if left.get("crash_class") and right.get("crash_class") and left["crash_class"] != right["crash_class"]:
        return False
    common = set(left.get("cycle") or left.get("recursion_cycle") or []) & set(right.get("cycle") or right.get("recursion_cycle") or [])
    if not common:
        return False
    a, b = recursion_locations(left), recursion_locations(right)
    for fn in common:
        paths_a, paths_b = {path for name, path in a if name == fn}, {path for name, path in b if name == fn}
        if not paths_a or not paths_b:
            return True
        if any(x == y or ("/" not in x or "/" not in y) and posixpath.basename(x) == posixpath.basename(y)
               for x in paths_a for y in paths_b):
            return True
    return False


def located_recursion_cycle(output: str, harness_names: Sequence[str] = ()) -> tuple:
    """Repeated, source-located functions; independent of stack depth and rotation."""
    counts: dict[tuple[str, str], int] = {}
    for func, path, line in _frames(output):
        if not line or int(line) <= 0 or _is_runtime_frame(func, path, harness_names):
            continue
        key = (func, path.rsplit("/", 1)[-1])
        counts[key] = counts.get(key, 0) + 1
    return tuple(sorted(key for key, count in counts.items() if count > 1))


def replay_identity(output: str, harness_names: Sequence[str] = (),
                    exit_code: Optional[int] = None) -> tuple:
    """Keep exact frames except for a stack overflow's located recursion cycle."""
    signature = compute_signature(output, harness_names=harness_names, exit_code=exit_code)
    if signature.crash_class == "stack-overflow":
        cycle = located_recursion_cycle(output, harness_names)
        if cycle:
            return signature.crash_class, "recursion", cycle
    return signature.crash_class, signature.frames


def signal_class(exit_code: Optional[int]) -> str:
    """The crash class implied by how the process died, or "" if it did not die.

    Both spellings of a signal death are accepted: docker and the shell report
    128+N, a directly-killed subprocess reports -N.
    """
    if exit_code is None:
        return ""
    sig = -exit_code if exit_code < 0 else (exit_code - 128 if exit_code > 128 else 0)
    return FATAL_SIGNALS.get(sig, "")


def extract_class(output: str, exit_code: Optional[int] = None) -> str:
    """The sanitizer's name for what went wrong, or the signal that ended it."""
    m = _ASAN_ERROR.search(output)
    if m:
        return _canonical_class(m.group(1))
    if _LSAN_LEAK.search(output):
        return "memory-leak"
    m = _UBSAN_LINE.search(output)
    if m:
        return f"undefined-behavior: {m.group(1).strip()[:60]}"
    if _NOT_A_FAULT.search(output):
        # libFuzzer can end a timeout or an out-of-memory by aborting, and an
        # abort is a fatal signal. What it said it was outranks how it ended.
        return ""
    if _LIBFUZZER_DEADLY.search(output):
        return "segv"
    if "Java Exception:" in output or "Exception in thread" in output:
        from fbv3.core.jvm.evidence import fault
        java = fault(output)
        if java:
            return java["class"]
    return signal_class(exit_code)


def compute_signature(
    output: str,
    harness_names: Optional[Sequence[str]] = None,
    frame_depth: int = 3,
    exit_code: Optional[int] = None,
) -> CrashSignature:
    """The signature of the crash described by `output`.

    Args:
        output: the sanitizer's report, as printed.
        harness_names: harnesses whose frames are not part of the identity,
            unless the stack holds nothing else.
        frame_depth: how many project frames make up the identity.
        exit_code: how the process ended, when that is known. It decides the
            class for a crash that printed nothing (see ``FATAL_SIGNALS``).
            Such a crash has no frames either, so its identity is the class
            alone and every silent fault in a run collapses into one record --
            an undercount, which is the safe direction, and the ``vh_id`` on
            the record still says which hypothesis it came from.
    """
    harness_names = list(harness_names or [])
    if "Java Exception:" in output or "Exception in thread" in output:
        from fbv3.core.jvm.evidence import fault
        java = fault(output)
        if java:
            frames = [tuple(f) for f in java["frames"] if not any(
                f[0].startswith(name + ".") or f[1] == name or f[1] == name + ".java" for name in harness_names)]
            frames = frames or [tuple(f) for f in java["frames"]]  # the harness itself failed
            if java.get("recursion_cycle"):
                return CrashSignature(java["class"], tuple(frames), exact_locations=True)
            return CrashSignature(java["class"], tuple(frames[:max(1, frame_depth)]))
    stack = list(_frames(output))
    located = [f for f in stack if not _is_runtime_frame(*f[:2], harness_names)]
    if not located:  # the harness itself failed: its own frames tell two of its faults apart
        located = [f for f in stack if f[2] and (f[0] == "LLVMFuzzerTestOneInput" or not _is_runtime_frame(*f[:2], ()))]
    frames = [(func, path.rsplit("/", 1)[-1], int(line) if line else -1)
              for func, path, line in located[:max(1, frame_depth)]]
    return CrashSignature(crash_class=extract_class(output, exit_code), frames=tuple(frames))
