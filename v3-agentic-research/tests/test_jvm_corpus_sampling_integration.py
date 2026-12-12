"""Compare corpus traversal on actual retained Netty bytes, then replay one input."""
import hashlib
import importlib.util
import json
import os
import shutil
import time
import uuid
from pathlib import Path
from threading import Event
from types import SimpleNamespace

import pytest

from fbv3.jvm import worker
from fbv3.jvm.evidence import read_input, save
from fbv3.jvm.probe import execute as real_probe

pytestmark = pytest.mark.docker
RUNS = ("jvm-netty-http-qwen-94bb0d6", "jvm-netty-http-qwen-f4dd3ec",
        "jvm-netty-http-matched-qwen-c236225")


def test_real_netty_corpus_tail_is_sampled_and_replayed(tmp_path, monkeypatch):
    location = os.environ.get("FBV3_TEST_JVM_CORPUS_RUNS")
    baseline = os.environ.get("FBV3_TEST_JVM_CORPUS_BASELINE")
    if not location or not baseline:
        pytest.skip("set the retained Netty runs and frozen previous worker source")
    root, baseline = Path(location), Path(baseline)
    workspace = tmp_path / "shared"
    campaign = workspace / "fuzz/jvm/1"
    corpus = campaign / "corpus"
    corpus.mkdir(parents=True)
    (campaign / "crashes").mkdir()
    sources, inputs = [], set()
    for name in RUNS:
        run = root / name
        source = json.loads((run / "results/source.json").read_text())
        assert source["source_commit"] == "6416031822ea659beb0a684b16f15680b9282c78"
        before = len(inputs)
        for path in sorted((run / "shared/fuzz/jvm/1/corpus").iterdir()):
            if not path.is_file() or path.is_symlink():
                continue
            data = read_input(path)
            sha = hashlib.sha256(data).hexdigest()
            if sha not in inputs:
                shutil.copyfile(path, corpus / sha)
                inputs.add(sha)
        sources.append({"run": name, "source": source, "additional_inputs": len(inputs) - before})
    assert len(inputs) > 16384
    spec = importlib.util.spec_from_file_location("fbv3_previous_jvm_worker", baseline)
    previous = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(previous)
    assert previous.MAX_SAMPLE_CANDIDATES == worker.MAX_SAMPLE_CANDIDATES == 16384
    def traverse(module):
        known, order = set(), []
        ledger = SimpleNamespace(ctx={"jvm": {"campaign": str(campaign)}},
            seed_hashes=lambda: set(known), measured=lambda value: known.add(value["input_sha256"]), summary=lambda: {})
        def selected(ctx, path, timeout):
            sha = hashlib.sha256(read_input(path)).hexdigest()
            assert sha == path.name and sha in inputs
            order.append(sha)
            return {"input_sha256": sha}
        cfg = SimpleNamespace(context_seed_batch=4096, context_wall_share=.1)
        subject = module.RuntimeGuidance(ledger, None, cfg, time.monotonic() + 120, Event())
        started, rounds = time.monotonic(), 0
        with monkeypatch.context() as patch:
            patch.setattr(module, "execute", selected)
            for _ in range(12):
                before = len(known)
                subject.sample()
                rounds += 1
                if len(known) == len(inputs) or len(known) == before:
                    break
        subject.finish()
        assert len(order) == len(set(order))
        return known, order, {"inputs": len(known), "rounds": rounds, "elapsed_seconds": time.monotonic() - started}
    old, _, old_stats = traverse(previous)
    new, order, new_stats = traverse(worker)
    assert len(old) == 16384 and new == inputs and old < new
    selected = min(new - old, key=lambda sha: ((corpus / sha).stat().st_size, sha))
    run = root / RUNS[1]
    runtime = json.loads((run / "lg/jvm/jvm-runtime.json").read_text())
    identity = hashlib.sha256(json.dumps(runtime, sort_keys=True).encode()).hexdigest()
    context = {"ws_root": str(workspace), "run_id": "corpus-control-" + uuid.uuid4().hex,
        "jvm": {"campaign": str(campaign), "source": str(run / "source"),
            "build_out": str(run / "lg/jvm/out/address"), "recipe": runtime["recipe"],
            "runtime_files": runtime["files"], "runtime_sha256": identity,
            "image": runtime["image"], "memory_mb": 4096, "cpus": 2, "context_guidance": False}}
    witness = real_probe(context, corpus / selected, 90)
    assert witness["input_sha256"] == selected and witness["execution_complete"]
    assert witness["coverage"]["counters"]["METHOD"]["covered"] > 0
    save(tmp_path / "control.json", {"scope": "Traversal of unchanged recorded Netty corpus bytes plus one actual JVM replay; no discovery claim.",
        "baseline_source_sha256": hashlib.sha256(baseline.read_bytes()).hexdigest(), "sources": sources,
        "corpus_inputs": len(inputs), "corpus_sha256": hashlib.sha256("\n".join(sorted(inputs)).encode()).hexdigest(),
        "before": old_stats, "after": new_stats, "selected_order_sha256": hashlib.sha256("\n".join(order).encode()).hexdigest(),
        "runtime_sha256": identity, "tail_input_sha256": selected, "tail_replay": witness})
