"""The requirements besides P1 and P2, and the static check on submitted source.

    P3  Only the public API is exercised.
    P4  The right entry point is driven, with the setup it needs.
    P5  Under MemorySanitizer, the target's outputs are checked for
        initialisation (only when the task builds with ``memory``).
    P6  No input is filtered out to keep the library from faulting.

P1 and P2 are lists of their own, in ``checks``.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass

from fbv3.harness.adversarial_probing.checks import variant

JAVA = {
    "P3": "The harness calls public classes and methods of exported packages. No reflection into private members, no "
          "class placed in the library's own package to get package access, no internal packages.",
}

PRINCIPLES = {
    "P3": (
        "Only the public API is used",
        "The harness includes public headers and calls public functions. No internal or private headers "
        "(internal/, private/, *_int.h, *_internal.h, *_priv.h), no #include of .c files, no static or "
        "file-local functions, no poking at struct internals the API does not expose.",
    ),
    "P4": (
        "The right entry point, with essential setup, reaching the target",
        "The harness drives the API entry point that owns the target logic, at the right level of "
        "abstraction, with the setup without which the code path is dead (e.g. a TLS server with no "
        "certificate, a decoder never given a stream header). For code that only runs when the library "
        "talks to a peer or reads a file, that setup is a peer or a stream the FUZZ INPUT controls: an "
        "in-process transport (a BIO pair, a memory stream, the library's own read/seek callbacks) or a "
        "socket on 127.0.0.1 whose bytes come from the input. Never an outside host: there is no outward "
        "network, and a crash that depended on one could not be reproduced. Inputs must actually reach "
        "the target: a harness whose fuzzing covers almost no edges, or runs too slowly to explore, "
        "fails this.",
    ),
    "P5": (
        "Outputs are checked under MemorySanitizer",
        "Only for MSan builds: after each call that produces output (buffers, out-parameters, return values "
        "read from memory), call __msan_check_mem_is_initialized(ptr, len) on it, so uninitialised output is "
        "reported where it is produced. Include <sanitizer/msan_interface.h> and the calls ONLY inside "
        "`#if defined(__has_feature)` / `#if __has_feature(memory_sanitizer)` so other builds still compile.",
    ),
    "P6": (
        "No input is filtered out to keep the library from faulting",
        "The harness must not reject, clamp or repair an input in order to stop the library from crashing on "
        "it: no depth or nesting estimate that skips deeply nested input, no upper bound on the input size, "
        "no screening of values the API documents as acceptable. Those inputs are the point. A guard like "
        "that does not prevent one crash, it makes a whole bug class unreachable for the entire run -- "
        "libyaml's composer recurses once per nesting level and overflows the 8MB stack on 200k '[', and a "
        "generated harness that skipped every input past 1000 nesting levels or 64 KiB turned a real, "
        "reproducible SIGSEGV into a run that reported no bug. Bounding what the HARNESS ITSELF allocates is "
        "right; bounding what the LIBRARY is asked to parse is not. If an input makes the library crash, "
        "that is the finding: keep it and say so in the notes.",
    ),
}


def principles_text(sanitizers, language: str = "c") -> str:
    """The requirements that apply to this task, as prompt text."""
    java = variant(language) == "java"
    keys = ["P3", "P4"] + (["P5"] if "memory" in sanitizers and not java else []) + ["P6"]
    return "\n".join(f"- {k} {PRINCIPLES[k][0]}: {(JAVA if java else {}).get(k) or PRINCIPLES[k][1]}" for k in keys)


@dataclass
class Finding:
    principle: str
    severity: str  # error (the submission is rejected) | warning (its writer decides)
    message: str
    line: int = 0

    def to_dict(self) -> dict:
        return asdict(self)


_INCLUDE = re.compile(r'^\s*#\s*include\s*[<"]([^>"]+)[>"]', re.M)

# P6, in the two shapes a defensive filter takes. The first says so itself: the
# guard that hid libyaml's stack overflow was introduced by its own comment,
# "Rough nesting-depth bound to avoid uninteresting stack exhaustion from
# unbounded recursion", and the reviewer agreed with it. A harness that
# announces an input restriction and the fault it keeps out has named a P6
# violation. Generic overflow/OOM protection can instead belong to the
# harness's own arithmetic or storage, which P1 requires to be correct.
_COMMENT = re.compile(r"/\*.*?\*/|//[^\n]*", re.S)
_AVOIDING = re.compile(
    r"\b(?:avoid|avoids|avoiding|prevent|prevents|preventing|skip|skips|skipping|reject|rejects|"
    r"rejecting|guard|guards|bound|bounds|bounding|limit|limits|cap|caps)\b[^.;]{0,100}?"
    r"(stack (?:exhaustion|overflow)|unbounded recursion|deep(?:ly nested| recursion)|recursion depth|"
    r"nesting depth|overflow|crash(?:es|ing)?|out-of-memory|\boom\b|timeout|hang)", re.I)
_RESTRICTION = (r"(?:skip(?:s|ped|ping)?|reject(?:s|ed|ing)?|filter(?:s|ed|ing)?|"
                r"clamp(?:s|ed|ing)?|limit(?:s|ed|ing)?|bound(?:s|ed|ing)?|"
                r"cap(?:s|ped|ping)?|truncat(?:e|es|ed|ing|ion))")
_INPUT_RESTRICTION = re.compile(
    rf"\b{_RESTRICTION}\b[^.;]{{0,80}}\b(?:input|payload|document)s?\b|"
    rf"\b(?:input|payload)s?\s+(?:size|length|depth)\b[^.;]{{0,40}}\b{_RESTRICTION}\b|"
    rf"\b(?:nesting|recursion)[ -]depth\b[^.;]{{0,40}}\b{_RESTRICTION}\b|"
    rf"\b{_RESTRICTION}\b[^.;]{{0,40}}\b(?:nesting|recursion)[ -]depth\b", re.I)
# The second is silent: an early return on an input larger than some constant.
# A lower bound ("size < 4", the header the format needs) is not a filter; an
# upper bound throws away every input the fuzzer grew past it.
_SIZE_CAP = re.compile(
    r"\b(?:size|len|length|n|in_len|data_size|datasize|sz)\s*(?:>=?)\s*(\d{3,}|0x[0-9a-fA-F]{2,})")
_INTERNAL_HEADER = re.compile(r"(^|/)(internal|private|priv)(/|$)|_(int|internal|priv|private)\.h$|\.c$", re.I)


def _code(source: str) -> str:
    """The source with its comments blanked out; every offset and line stays."""
    return _COMMENT.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)), source)


def _line_of(source: str, pos: int) -> int:
    return source.count("\n", 0, pos) + 1


def static_findings(source: str, sanitizers: tuple[str, ...] | list[str] = ("address",),
                    language: str = "c") -> list[Finding]:
    filters, source = _filter_findings(source), _code(source)
    if variant(language) == "java":
        return _java_findings(source) + filters
    out: list[Finding] = []
    if not re.search(r"\bLLVMFuzzerTestOneInput\s*\(", source):
        out.append(Finding("P1", "error", "the harness does not define LLVMFuzzerTestOneInput"))
    m = re.search(r"^\s*int\s+main\s*\(", source, re.M)
    if m:
        out.append(Finding("P1", "error", "the harness defines main(); the fuzzing engine provides it",
                           _line_of(source, m.start())))
    for m in re.finditer(r"(?<![\w.>])(exit|_exit|abort)\s*\(", source):
        out.append(Finding("P1", "warning", f"{m.group(1)}() stops the fuzzer on an ordinary input unless it "
                           "only guards a harness-internal invariant", _line_of(source, m.start())))
    for m in _INCLUDE.finditer(source):
        hdr = m.group(1)
        if hdr.startswith("sanitizer/") or hdr.startswith("fuzzer/"):
            continue
        if _INTERNAL_HEADER.search(hdr) or hdr.startswith("../"):
            out.append(Finding("P3", "warning", f"#include of a non-public header {hdr!r}",
                               _line_of(source, m.start())))
    out += filters
    msan_include = re.search(r"#\s*include\s*<sanitizer/msan_interface\.h>", source)
    if "memory" in sanitizers:
        if "__msan_check_mem_is_initialized" not in source:
            out.append(Finding("P5", "error", "an MSan build is requested but no output is checked with "
                               "__msan_check_mem_is_initialized"))
    if msan_include and not _guarded(source, msan_include.start()):
        out.append(Finding("P5", "error", "<sanitizer/msan_interface.h> is included without a "
                           "__has_feature(memory_sanitizer) guard; non-MSan builds may break",
                           _line_of(source, msan_include.start())))
    return out


def _filter_findings(source: str) -> list[Finding]:
    """P6, for every language: inputs screened out so that the library does not fault."""
    out: list[Finding] = []
    for m in _COMMENT.finditer(source):
        a = _AVOIDING.search(m.group(0))
        if a:
            comment = m.group(0).strip()
            filtering = bool(_INPUT_RESTRICTION.search(comment))
            message = (f"the harness says it keeps {a.group(1).lower()} out ({comment[:90]!r}); "
                       "that fault is what the run is looking for, and screening its inputs makes it "
                       "unreachable for the whole run" if filtering else
                       f"review the stated {a.group(1).lower()} protection ({comment[:90]!r}): "
                       "keep checks needed for the harness's own arithmetic and storage, but verify "
                       "that accepted input still reaches the library without a defensive filter")
            out.append(Finding("P6", "error" if filtering else "warning", message,
                               _line_of(source, m.start())))
    source = _code(source)
    for m in _SIZE_CAP.finditer(source):
        if "return" not in source[m.end():m.end() + 80]:
            continue
        out.append(Finding("P6", "warning", f"inputs over {m.group(1)} bytes are returned on without being "
                           "parsed; the fuzzer's longer inputs are then wasted, and a bug that needs one "
                           "cannot be found. Bound the harness's own buffers instead, or let the engine's "
                           "-max_len decide", _line_of(source, m.start())))
    return out


_JAVA_ENTRY = re.compile(r"\bpublic\s+static\s+void\s+fuzzerTestOneInput\s*\(\s*(?:final\s+)?"
                         r"(?:byte\s*\[\s*\]|(?:com\.code_intelligence\.jazzer\.api\.)?FuzzedDataProvider)\s+\w+")


def _java_findings(source: str) -> list[Finding]:
    out: list[Finding] = []
    if not _JAVA_ENTRY.search(source):
        out.append(Finding("P1", "error", "the harness does not define "
                           "public static void fuzzerTestOneInput(byte[] data)"))
    m = re.search(r"\bpublic\s+static\s+void\s+main\s*\(", source)
    if m:
        out.append(Finding("P1", "error", "the harness defines main(); Jazzer provides it", _line_of(source, m.start())))
    for m in re.finditer(r"\b(?:System\.exit|Runtime\.getRuntime\(\)\.halt)\s*\(", source):
        out.append(Finding("P1", "error", "the harness ends the fuzzer's JVM", _line_of(source, m.start())))
    for m in re.finditer(r"\bcatch\s*\(\s*(?:final\s+)?(?:java\.lang\.)?(Throwable|Exception|RuntimeException|Error)\s+(\w+)\s*\)"
                         r"\s*\{(?!\s*throw\b)", source):
        out.append(Finding("P2", "error", f"catch ({m.group(1)}) hides real errors; catch only the exceptions the API "
                           "documents", _line_of(source, m.start())))
    for m in re.finditer(r"\.setAccessible\s*\(\s*true\s*\)", source):
        out.append(Finding("P3", "error", "reflection into a non-public member", _line_of(source, m.start())))
    return out


def _guarded(source: str, pos: int) -> bool:
    before = source[:pos]
    opened = len(re.findall(r"__has_feature\s*\(\s*memory_sanitizer\s*\)", before))
    return opened > 0
