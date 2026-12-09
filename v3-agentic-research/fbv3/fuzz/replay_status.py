"""Distinguish an incomplete replay from a completed negative result."""


def failure_reason(output: str, exit_code: int) -> str:
    codes = {124: "replay timed out", 125: "Docker could not start the replay",
             126: "replay command could not execute", 127: "replay command was not found",
             137: "replay was killed before a result (possible resource limit)",
             -9: "replay was killed before a result"}
    if exit_code in codes:
        return codes[exit_code]
    for marker in ("Cannot connect to the Docker daemon", "No such container", "No such image",
                   "OCI runtime", "No space left on device", "error while loading shared libraries"):
        if marker in output:
            return marker
    return ""
