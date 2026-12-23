"""P1 and P2, item by item, and the check on an API research report.

The numbering is the same for every language; the content is not. The researcher
answers every P2 item for every entry function, the writer checks its own source
against both lists, and the Adversarial Probing single-point tests attack the most suspicious
items. All three read them from here.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

MAX_EVIDENCE_LINES = 100


@dataclass(frozen=True)
class Check:
    id: str
    title: str
    requirement: str
    attack: str  # the input that tests it; empty: read the source instead
    judge: str  # how the result is decided
    violation: str


def _table(prefix: str, rows) -> tuple[Check, ...]:
    return tuple(Check(f"{prefix}.{n}", *row) for n, row in enumerate(rows, 1))


READ = "read the source"
REACH, RUN = "reach check", "run check"

P1 = {
    "native": _table("P1", (
        ("Resource leaks", "memory, files, locks and handles are released on every exit path",
         "an input that takes an error path", "run check with leak detection", "a leak is reported"),
        ("Use after free", "a pointer is never read or passed on after it was freed",
         "an input that frees and then uses", RUN, "a crash is reported"),
        ("Leftover state", "no static or global state carries over into the next iteration",
         "two different inputs, one after the other", f"{RUN}, and {READ}",
         "a crash, or shared state in the source that is not intended"),
        ("Input flow", "the input bytes really reach the target API; the call is not decided by constants",
         "any input with marker bytes", REACH, "the API call is never executed"),
        ("Buffer safety", "input is never read out of bounds, C strings end in NUL, lengths are checked before indexing",
         "an overlong input", RUN, "a crash is reported"),
        ("Length check", "an input shorter than the API's minimum returns early",
         "a too short input", REACH, "the too short input still calls the API"),
        ("Undefined behaviour", "no out-of-bounds access, null dereference, signed overflow or misaligned cast",
         "", READ, "the source contains such code"),
        ("No reimplementation", "the real library code is called, not a local stub or copy",
         "", READ, "a local copy of the implementation"),
        ("Loop termination", "loops in the harness end on an error or when the library makes no progress",
         "an input on which the library makes no progress", f"{READ}, and {RUN}", "no exit condition, or a timeout"),
    )),
    "java": _table("P1", (
        ("Resource leaks", "streams, connections, thread pools and temporary files are closed on every exit path, "
         "also when an exception is thrown", "an input that takes an exception path, run repeatedly",
         f"{READ}, and {RUN}", "handles, threads or memory keep growing"),
        ("Use after close", "an object is never used after it was closed or finished",
         "an input that closes and then uses", RUN, "the harness itself causes IllegalStateException or similar"),
        ("Leftover state", "static fields, singletons, ThreadLocals and system properties do not carry over into the "
         "next iteration", "two different inputs, one after the other", f"{READ}, and {RUN}",
         "an input behaves differently alone and after another one"),
        ("Input flow", "the input bytes really reach the target API; the call is not decided by constants",
         "any input with marker bytes", REACH, "the API call is never executed"),
        ("Buffer safety", "the harness's own arrays and ByteBuffers stay in bounds; bytes become strings with an "
         "explicit charset", "an overlong input", RUN, "the harness itself throws an out-of-bounds exception"),
        ("Length check", "an input shorter than the API's minimum returns early",
         "a too short input", REACH, "the too short input still calls the API"),
        ("Language misuse", "no integer wrap-around, null reference or unsafe cast",
         "", READ, "the source contains such code"),
        ("No reimplementation", "the real library code is called, not a local stub class, mock or copy",
         "", READ, "a local copy of the implementation"),
        ("Loop termination", "loops end on an error or when the library makes no progress; threads the harness "
         "starts come to an end", "an input on which the library makes no progress", f"{READ}, and {RUN}",
         "no exit condition, or a timeout"),
    )),
}

P2 = {
    "native": _table("P2", (
        ("Initialisation order", "which calls must be complete before the target, and in what order",
         "any input", REACH, "initialisation did not run before the target"),
        ("Argument construction", "type, range, ownership and lifetime of every argument",
         "invalid arguments", RUN, "a crash is reported"),
        ("Object lifecycle", "opaque objects go through create, configure, use and destroy",
         "any input", REACH, "one of create, use or destroy is missing"),
        ("Return values", "return codes are checked, error branches can run, outputs are used only after success",
         "an input that makes the API fail", REACH, "the error branch did not run"),
        ("Cleanup order", "every exit path releases resources in the order the API requires",
         "an input that exits early", "run check with leak detection", "a leak is reported"),
        ("API exists", "every function called exists in this version and is offered publicly by the library",
         "", "static check", "the function is in no public header"),
        ("Pairing", "APIs that belong together appear together; mutually exclusive ones are not mixed",
         "", READ, "a missing counterpart or a conflict"),
        ("Outside state", "file descriptors, sockets, environment variables and threads are set up before the call "
         "and taken down after it", "any input", REACH, "the needed state was not there before the target"),
        ("Use of results", "the returned result is processed further with the related APIs, as real callers do",
         "an input on which the operation succeeds", f"{READ}, and {REACH}", "a follow-up on the result is missing"),
        ("Behaviour controls", "documented flags, options, modes and callback results are decided by the input",
         "several configurations", f"{READ}, and {RUN}", "an option is fixed without a stated reason"),
        ("Input expectations", "the input is built with the format, header, size and ending the documentation or "
         "implementation asks for", "a batch of valid and a batch of malformed structures", f"{READ}, and {RUN}",
         "the way inputs are built makes normal processing impossible"),
    )),
    "java": _table("P2", (
        ("Initialisation order", "which constructors, registrations or settings must be complete before the target, "
         "and in what order", "any input", REACH, "initialisation did not run before the target"),
        ("Argument construction", "type, range, nullability, charset and lifetime of every argument",
         "invalid arguments", RUN, "a wrong argument causes an exception"),
        ("Object lifecycle", "objects go through create, configure, use and close",
         "any input", REACH, "one of create, use or close is missing"),
        ("Return values and exceptions", "return values are checked; only documented exceptions are caught and every "
         "other one is thrown on", "an input that makes the API fail or throw", f"{READ}, and {RUN}",
         "the catch is too wide and swallows real errors"),
        ("Cleanup order", "every exit path closes resources in the order the API requires",
         "an input that exits early", f"{READ}, and {RUN}", "a resource stays open or is closed in the wrong order"),
        ("API exists", "every class and method called exists in this version, is public, and its package is exported",
         "", "static check", "an internal method is called by reflection or package access"),
        ("Pairing", "APIs that belong together appear together; mutually exclusive ones are not mixed",
         "", READ, "a missing counterpart or a conflict"),
        ("Outside state", "class path, system properties, files and threads are set up before the call and restored "
         "after it", "any input", REACH, "the needed state was not there before the target"),
        ("Use of results", "the returned result is processed further with the related APIs, as real callers do; lazy "
         "results are really read", "an input on which the operation succeeds", f"{READ}, and {REACH}",
         "a follow-up on the result is missing"),
        ("Behaviour controls", "documented options, modes and callback results are decided by the input",
         "several configurations", f"{READ}, and {RUN}", "an option is fixed without a stated reason"),
        ("Input expectations", "the input is built with the format, header, size and ending the documentation or "
         "implementation asks for", "a batch of valid and a batch of malformed structures", f"{READ}, and {RUN}",
         "the way inputs are built makes normal processing impossible"),
    )),
}


def variant(language: str) -> str:
    return "java" if language in ("java", "jvm") else "native"


def items(prefix: str, language: str) -> tuple[Check, ...]:
    return {"P1": P1, "P2": P2}[prefix][variant(language)]


def requirements_text(prefix: str, language: str) -> str:
    """What each item demands, for research and for writing."""
    return "\n".join(f"- {c.id} {c.title}: {c.requirement}." for c in items(prefix, language))


def attack_text(language: str) -> str:
    """How each item is tested once there is a build."""
    return "\n".join(f"- {c.id} {c.title}: {c.requirement}. "
                     + (f"Input: {c.attack}. " if c.attack else "No input. ")
                     + f"Decide by: {c.judge}. Violated when: {c.violation}."
                     for prefix in ("P1", "P2") for c in items(prefix, language))


# -- the API research report --------------------------------------------------------

_EVIDENCE = re.compile(r"(?P<path>[^:\0]+):(?P<start>\d+)(?:-(?P<end>\d+))?")


def _evidence_error(value, source: Path) -> str:
    match = _EVIDENCE.fullmatch(value.strip()) if isinstance(value, str) else None
    if match is None:
        return f"evidence {value!r} must be file:line or file:start-end"
    start = int(match["start"])
    end = int(match["end"] or start)
    if start < 1 or end < start or end - start + 1 > MAX_EVIDENCE_LINES:
        return f"evidence {value!r} must name 1 to {MAX_EVIDENCE_LINES} lines in ascending order"
    root = Path(source).resolve()
    path = (root / match["path"].removeprefix("/src/")).resolve()
    if not path.is_relative_to(root) or not path.is_file():
        return f"evidence {value!r}: there is no such file under /src"
    with path.open("rb") as stream:
        lines = sum(1 for _ in stream)
    return f"evidence {value!r}: the file has {lines} lines" if end > lines else ""


def merge_report(known: dict, part, entry_functions, source: Path) -> tuple[dict, list[str], dict]:
    """Add the sound answers of ``part`` to the ones already ``known``.

    A report is ``{entry: {P2.x: {claim, evidence}}}``. Returns the merged report, what is
    wrong with ``part``, and the items every entry still lacks.
    """
    wanted, numbers = list(dict.fromkeys(entry_functions)), [c.id for c in P2["native"]]
    merged = {entry: dict(known.get(entry) or {}) for entry in wanted}
    problems = []
    for entry, answers in part.items() if isinstance(part, dict) else ():
        if entry not in merged:
            problems.append(f"not an entry function of this logic group: {entry}")
        elif not isinstance(answers, dict):
            problems.append(f"{entry}: must map P2.1 to P2.11 to a claim with evidence")
        else:
            for number, answer in answers.items():
                found = ["unknown item"] if number not in numbers else _answer_errors(answer, source)
                problems += [f"{entry} {number}: {problem}" for problem in found]
                if not found:
                    merged[entry][number] = answer
    merged = {entry: {n: answers[n] for n in numbers if n in answers} for entry, answers in merged.items()}
    missing = {entry: left for entry, answers in merged.items() if (left := [n for n in numbers if n not in answers])}
    return merged, problems, missing


def _answer_errors(answer, source: Path) -> list[str]:
    if not isinstance(answer, dict):
        return ["must be a claim with evidence"]
    claim, evidence = answer.get("claim"), answer.get("evidence")
    errors = [] if isinstance(claim, str) and claim.strip() else ["the claim is empty; if nothing is required, say so and why"]
    if not isinstance(evidence, list) or not evidence:
        return [*errors, "give at least one piece of evidence"]
    return errors + [problem for value in evidence if (problem := _evidence_error(value, source))]


def report_text(report: dict, language: str) -> str:
    """An accepted report as the writer and the Adversarial Probing session read it."""
    titles = {c.id: c.title for c in items("P2", language)}
    lines = []
    for entry, answers in report.items():
        lines.append(f"### {entry}")
        lines += [f"- {number} {title}: {answers[number]['claim'].strip()} "
                  f"[{', '.join(answers[number]['evidence'])}]" for number, title in titles.items()]
    return "\n".join(lines)


# -- single-point tests and the review decision ----------------------------------------

RESULTS = ("passed", "harness_fault", "library_crash", "inconclusive")
DECISIONS = ("submit", "change", "continue")


def point_test_errors(tests, language: str) -> list[str]:
    """Everything wrong with a list of ``{item, result, observation, input?}``."""
    if not isinstance(tests, list) or not tests:
        return ["test at least one item"]
    known = {c.id: c for prefix in ("P1", "P2") for c in items(prefix, language)}
    errors = []
    for n, test in enumerate(tests, 1):
        test = test if isinstance(test, dict) else {}
        if test.get("item") not in known:
            errors.append(f"test {n}: item must be one of P1.1 to P1.9 or P2.1 to P2.11")
        if test.get("result") not in RESULTS:
            errors.append(f"test {n}: result must be one of {', '.join(RESULTS)}")
        if not isinstance(test.get("observation"), str) or not test["observation"].strip():
            errors.append(f"test {n}: say what was run or read, and what it showed")
        if test.get("result") == "library_crash" and not test.get("input"):
            errors.append(f"test {n}: give the /ws path of the input that crashed the library")
    return errors


def submission_gaps(coverage: dict, entries) -> list[str]:
    """Why a version may not be submitted yet; empty when it meets the threshold."""
    gaps = [f"{kind} coverage is 0" for kind, key in (("line", "lines_covered"), ("branch", "branches_covered"))
            if not coverage.get(key)]
    reached = coverage.get("entries") or {}
    return gaps + [f"entry function {name} was never executed" for name in entries if not reached.get(name)]
