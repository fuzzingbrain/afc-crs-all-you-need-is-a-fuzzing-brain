"""Replay a timeout discovered by ordinary fuzzing of unchanged Lucene."""
import json
import os
import time
from pathlib import Path

import pytest

from fbv3.config import Task
from fbv3.jvm.evidence import bundle_manifest, digest, save
from fbv3.jvm.runner import run
from fbv3.store import Store

pytestmark = pytest.mark.docker


def test_real_lucene_timeout_preserves_coverage_and_completes_collection(tmp_path):
    selected = os.environ.get("FBV3_TEST_JVM_TIMEOUT_RUN")
    if not selected:
        pytest.skip("set the retained Lucene fuzzing run containing the original timeout")
    previous = Path(selected).resolve()
    metadata = json.loads((previous / "results/source.json").read_text())
    assert metadata["source_commit"] == "eb7f67efc598ae69cdc795b97bcd04dfe2ff5128" and not metadata["source_dirty"]
    runtime = json.loads((previous / "lg/jvm/jvm-runtime.json").read_text())
    assert bundle_manifest(previous / "lg/jvm/out/address") == runtime["files"]
    original = next((previous / "shared/fuzz/jvm").glob("*/crashes/timeout-*"))
    sha = digest(original)
    seeds = tmp_path / "seeds"
    seeds.mkdir()
    (seeds / "ordinary").write_bytes(b"abc")
    (seeds / "discovered-timeout").write_bytes(original.read_bytes())
    root = tmp_path / "run"
    task = Task.from_dict({"name": "lucene-timeout-recovery", "project": "lucene", "language": "jvm",
        "source_dir": str(previous / "source"), "output": str(root), "resource_profile": "standard",
        "stages": ["integrate", "directed"], "jvm": {"image": runtime["image"],
            "initial_build": str(previous / "lg/jvm/jvm-build.json"), "initial_runtime": str(previous / "lg/jvm"),
            "max_crashes": 1}, "harness": {"review": False},
        "directed": {"mode": "baseline", "duration_seconds": 10, "corpus_dirs": [str(seeds)],
            "per_input_timeout_s": 3, "rss_limit_mb": 1024, "fuzzer_memory_mb": 2048, "fuzzer_cpus": 1},
        "triage": {"enabled": False, "replay_attempts": 2}})
    result = run(task, deadline=time.monotonic() + 300)
    assert result["status"] == "completed", result.get("end_reason")
    measured = json.loads((root / "results/jvm.json").read_text())
    assert measured["before"]["counters"]["METHOD"]["covered"] > 0
    assert measured["after"]["counters"]["METHOD"]["covered"] > 0
    for coverage in (measured["before"], measured["after"]):
        assert any(item["input_sha256"] == sha and item["resource_verdict"] == "timeout"
                   for item in coverage["excluded_fatal_inputs"])
    item = next(row for row in measured["findings"] if row["input_sha256"] == sha)
    assert item["status"] == "resource_limit" and item["resource_verdict"] == "timeout"
    assert not item["stable_replay"] and not item["reportable"] and item["fault"] is None
    store = Store(root)
    try:
        assert not store.crashes()
    finally:
        store.close()
    assert result["raw_crashes"]["pending"] == 0 and digest(original) == sha
    save(tmp_path / "control.json", {"source": metadata, "runtime": runtime["image"],
        "input_sha256": sha, "finding": item, "status": result["status"],
        "coverage_before": measured["before"]["counters"], "coverage_after": measured["after"]["counters"]})
