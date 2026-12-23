"""The mandatory fuzz run of one harness version. The model has no part in it.

libFuzzer runs in fork mode and keeps going after a crash, so the run always
lasts its full time and every crashing input is kept beside the corpus.
"""

from __future__ import annotations

import re
import shlex
import uuid
from typing import Callable

# Fork mode prints "exec/s 14244" (no colon) and some lines carry no rate at all,
# so edges/features and the rate are read separately.
COV = re.compile(r"\bcov:\s*(\d+)\s+ft:\s*(\d+)")
RATE = re.compile(r"\bexec/s:?\s*(\d+)")
RUN_ENV = {"ASAN_OPTIONS": "detect_leaks=0:symbolize=1:abort_on_error=0:handle_abort=1:allocator_may_return_null=1",
           "UBSAN_OPTIONS": "print_stacktrace=1:halt_on_error=1", "MSAN_OPTIONS": "halt_on_error=1"}
# docker itself failing is not a verdict on the harness.
INFRA_MARKERS = ("No such container", "Cannot connect to the Docker daemon",
                 "is not running", "No space left on device", "OCI runtime")
EXIT_MARK = "==FBV3-SMOKE-EXIT=="
MAX_SEED_BYTES = 8 * 1024 * 1024


def parse_stats(text: str) -> dict:
    """The last edge/feature counts and the last execution rate libFuzzer printed, if any."""
    stats: dict = {}
    for m in COV.finditer(text):
        stats["edges"], stats["features"] = int(m.group(1)), int(m.group(2))
    for m in RATE.finditer(text):
        stats["exec_s"] = int(m.group(1)) or stats.get("exec_s", 0)
    return stats


def script(binary: str, directory: str, seconds: int, seeds: str, rss_limit_mb: int) -> str:
    corpus, crashes, log = (shlex.quote(f"{directory}/{name}") for name in ("corpus", "crashes", "fuzzer.log"))
    return (f"mkdir -p {corpus} {crashes}; "
            f"find {shlex.quote(seeds)} -maxdepth 1 -type f -size -{MAX_SEED_BYTES}c -exec cp -t {corpus} -- {{}} + 2>/dev/null; "
            f"timeout {seconds + 30} {shlex.quote(binary)} -fork=1 -ignore_crashes=1 -ignore_timeouts=1 -ignore_ooms=1 "
            f"-max_total_time={seconds} -timeout=10 -rss_limit_mb={rss_limit_mb} -print_final_stats=1 "
            f"{shlex.quote('-artifact_prefix=' + directory + '/crashes/')} {corpus} > {log} 2>&1; "
            f"printf '\\n{EXIT_MARK}%s\\n' \"$?\"; grep -aE '\\bcov: [0-9]+' {log} | tail -3; tail -c 6000 {log}")


def infra_failure(text: str) -> str:
    return next((marker for marker in INFRA_MARKERS if marker in text), "")


def smoke(run: Callable[[str, int], tuple[int, str]], *, binary: str, work_dir: str, seconds: int,
          seeds: str, rss_limit_mb: int) -> dict:
    """``run(shell_script, timeout_s) -> (exit_code, output)`` executes in a workspace container."""
    directory = f"{work_dir}/smoke-{uuid.uuid4().hex[:8]}"
    code, text = run(script(binary, directory, seconds, seeds, rss_limit_mb), seconds + 60)
    marker = re.search(r"(?m)^" + re.escape(EXIT_MARK) + r"([0-9]+)$", text)
    infra = infra_failure(text) or ("" if marker else f"the smoke run did not complete (exit {code})")
    if marker and int(marker.group(1)) in (124, 125, 137):
        infra = infra or f"the fuzzer was killed (exit {marker.group(1)})"
    return {"seconds": seconds, "corpus_dir": directory + "/corpus", "crash_dir": directory + "/crashes",
            "infra": infra, "output_tail": text[-4000:],
            "edges": 0, "features": 0, "exec_s": 0, **parse_stats(text)}
