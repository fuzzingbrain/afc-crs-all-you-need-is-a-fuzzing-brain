"""Distinguish an incomplete replay from a completed negative result."""

import re


def failure_reason(output: str, exit_code: int | None) -> str:
    codes = {124: "replay timed out", 125: "Docker could not start the replay",
             126: "replay command could not execute", 127: "replay command was not found",
             137: "replay was killed before a result (possible resource limit)",
             -9: "replay was killed before a result"}
    if exit_code in codes:
        return codes[exit_code]
    # Docker targets run in Linux. Shell-style 128+signal statuses and Python's
    # negative subprocess statuses both describe an interrupted execution, not
    # a completed negative replay. Memory-fault signals remain crash evidence.
    signal = (-exit_code if exit_code < 0 else exit_code - 128) if exit_code is not None else None
    interrupted = {1: "SIGHUP", 2: "SIGINT", 3: "SIGQUIT", 13: "SIGPIPE", 15: "SIGTERM",
                   24: "SIGXCPU", 25: "SIGXFSZ"}
    if signal in interrupted:
        return "replay was interrupted (" + interrupted[signal] + ")"
    for marker in ("Cannot connect to the Docker daemon", "No such container", "No such image",
                   "OCI runtime", "No space left on device", "error while loading shared libraries"):
        if marker in output:
            return marker
    if (re.search(r"MemorySanitizer: CHECK failed:.*personality", output) or
            "MemorySanitizer: unable to disable ASLR" in output or
            "MemorySanitizer can not mmap the shadow memory" in output):
        return "sanitizer could not initialize its address space"
    if re.search(r"(?m)^exec /[^\n]+: (?:no such file or directory|permission denied|exec format error)\s*$",
                 output, re.IGNORECASE):
        return "replay command could not execute in the selected image"
    if re.search(r"version [`'\"]GLIBC(?:XX)?_[^`'\"\n]+[`'\"] not found", output):
        return "replay runtime requires a different glibc version"
    return ""
