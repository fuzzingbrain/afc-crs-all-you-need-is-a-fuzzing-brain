"""Describe an actual corpus replay; executable in older toolchain images."""

from __future__ import annotations

import argparse
import json
from pathlib import Path


def report(selection: dict, *, selection_seconds: int, batch_status: str, batch_exit_code: int,
           batch_seconds: int, batch_log: Path, individual_counts: list[int], cumulative: bool,
           cache_reused: bool, cache_saved: bool, binary_sha256: str) -> dict:
    clean, timeouts, nonzero = individual_counts
    attempted = clean + timeouts + nonzero
    replayed = selection["selected"] if batch_status == "completed" else attempted
    batch = {"status": batch_status, "elapsed_seconds": batch_seconds}
    if batch_exit_code >= 0:
        batch["exit_code"] = batch_exit_code
    if batch_status in ("failed", "timeout"):
        try:
            with batch_log.open("rb") as stream:
                stream.seek(0, 2)
                stream.seek(max(0, stream.tell() - 4096))
                batch["output_tail"] = stream.read(4096).decode("utf-8", errors="replace")
        except OSError:
            pass
    return {**selection, "replayed": replayed, "replay_complete": replayed == selection["selected"],
            "selection_seconds": selection_seconds, "batch_replay": batch,
            "individual_replay": {"attempted": attempted, "clean_exits": clean,
                                  "timeouts": timeouts, "nonzero_exits": nonzero},
            "cumulative": cumulative, "cache_reused": cache_reused, "cache_saved": cache_saved,
            "binary_sha256": binary_sha256}


def boolean(value):
    if value not in ("true", "false"):
        raise argparse.ArgumentTypeError("expected true or false")
    return value == "true"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("selection", type=Path)
    parser.add_argument("batch_log", type=Path)
    parser.add_argument("--selection-seconds", type=int, required=True)
    parser.add_argument("--batch-status", choices=("no_driver", "budget_exhausted", "completed", "failed", "timeout"), required=True)
    parser.add_argument("--batch-exit-code", type=int, required=True)
    parser.add_argument("--batch-seconds", type=int, required=True)
    parser.add_argument("--individual-counts", type=int, nargs=3, required=True)
    for field in ("cumulative", "cache-reused", "cache-saved"):
        parser.add_argument("--" + field, type=boolean, required=True)
    parser.add_argument("--binary-sha256", required=True)
    args = vars(parser.parse_args())
    args["selection"] = json.loads(args["selection"].read_text())
    print("FBV3_COVERAGE_REPLAY=" + json.dumps(report(**args), separators=(",", ":")))


if __name__ == "__main__":
    main()
