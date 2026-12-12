"""Supervise bounded Jazzer executions as the measured seed corpus grows."""
from __future__ import annotations

import re
import logging
import shutil
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError
from threading import Event

from fbv3.config import ConfigError
from fbv3.jvm.evidence import digest, save

MAX_INPUT = 2147483647
log = logging.getLogger(__name__)


def largest_input(corpus):
    largest = 0
    for path in corpus.iterdir():
        try:
            if path.is_file() and not path.is_symlink():
                largest = max(largest, path.stat().st_size)
        except FileNotFoundError:
            pass
    return largest


def input_limit(configured, largest, previous=0):
    value = configured or max(4096, largest, previous)
    if not 0 < value <= MAX_INPUT or (not configured and largest > MAX_INPUT):
        raise ConfigError("JVM corpus exceeds libFuzzer's input-size range; select a smaller corpus or set directed.libfuzzer_max_len")
    return value


class _Stopped:
    def __init__(self, local, global_stop):
        self.local, self.global_stop = local, global_stop

    def is_set(self):
        return self.local.is_set() or bool(self.global_stop and self.global_stop.is_set())


def run(campaign, execute, args, *, duration, configured_max_len, max_crashes, stopped=None, on_event=None):
    """Restart only the owned execution when a later seed exceeds its automatic cap."""
    deadline = time.monotonic() + duration
    largest = largest_input(campaign / "corpus")
    limit = input_limit(configured_max_len, largest)
    log.info("Jazzer input limit %d bytes; largest initial seed %d bytes", limit, largest)
    if largest > limit:
        log.warning("configured Jazzer input limit is smaller than a saved seed; the original bytes remain retained")
    segments, tokens = [], set()
    combined_log = campaign / "fuzzer.log"
    combined_log.write_bytes(b"")
    with ThreadPoolExecutor(max_workers=1, thread_name_prefix="jazzer-engine") as pool:
        while True:
            remaining = max(1, int(deadline - time.monotonic()))
            local = Event()
            selected = [*args, f"-max_total_time={remaining}", f"-max_len={limit}"]
            if tokens:
                selected.append("--ignore=" + ",".join(sorted(tokens)))
            logname = f"fuzzer-part-{len(segments) + 1}.log"
            future = pool.submit(execute, selected, logname, remaining + 120, _Stopped(local, stopped))
            enlarged = 0
            try:
                while True:
                    try:
                        result = future.result(timeout=5)
                        break
                    except TimeoutError:
                        if future.done():
                            raise
                        if configured_max_len or stopped and stopped.is_set() or deadline - time.monotonic() < 10:
                            continue
                        largest = largest_input(campaign / "corpus")
                        if largest > limit:
                            enlarged = input_limit(0, largest, min(MAX_INPUT, limit * 2))
                            local.set()
                            result = future.result()
                            break
            finally:
                if not future.done():
                    local.set()
            output = result.stdout + result.stderr
            tokens.update(value.lower() for value in re.findall(r"\bDEDUP_TOKEN: ([0-9a-fA-F]{16})\b", output.decode(errors="replace")))
            with combined_log.open("ab") as stream:
                stream.write(f"\n[FBv3 Jazzer execution {len(segments) + 1}; max_len={limit}]\n".encode())
                with (campaign / logname).open("rb") as source:
                    shutil.copyfileobj(source, stream)
            restarting = bool(enlarged and result.returncode == 124 and not (stopped and stopped.is_set())
                              and deadline - time.monotonic() >= 1 and len(tokens) < max_crashes)
            segments.append({"log": logname, "log_sha256": digest(campaign / logname), "exit_code": result.returncode,
                "input_limit": limit, "largest_observed_input": largest, "duration_limit_seconds": remaining,
                "dedup_tokens": len(tokens), "restart_reason": "larger corpus input" if restarting else ""})
            save(campaign / "fuzzer-segments.json", {"format": "fbv3-jvm-fuzzer-segments-v1",
                "configured_max_len": configured_max_len, "segments": segments})
            if not restarting:
                if enlarged and result.returncode == 124 and len(tokens) >= max_crashes and not (stopped and stopped.is_set()):
                    return subprocess.CompletedProcess(result.args, 0, result.stdout, result.stderr)
                return result
            if on_event:
                on_event(previous_limit=limit, input_limit=enlarged, largest_input=largest, previous_log=logname)
            limit = enlarged
