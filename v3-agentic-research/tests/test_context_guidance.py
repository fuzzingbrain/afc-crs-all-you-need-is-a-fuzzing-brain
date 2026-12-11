import gzip
import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from fbv3.directed.context import ContextStore, canonical, digest
from fbv3.fuzz.seed_coverage import location_hit, summarize
from fbv3.tools.container import mutator_runner


def measurement(branch=0):
    export = {"type": "llvm.coverage.json.export", "data": [{
        "files": [{"filename": "/src/a.c", "segments": [
            [1, 1, 1, True, True, False], [3, 1, 0, True, True, False],
            [5, 1, 1, True, True, False], [7, 1, 0, False, False, False]]}],
        "functions": [{"name": "parse", "filenames": ["/src/a.c"], "count": 1,
            "regions": [[1, 1, 7, 1, 1, 0, 0, 0]],
            "branches": [[2, 1, 2, 9, 1 - branch, branch, 0, 0, 4]]}]}]}
    raw = json.dumps(export).encode()
    return {"export": raw, "evidence": {**summarize(export), "export_sha256": digest(raw)}}


def test_single_input_evidence_preserves_branch_direction():
    first, second = measurement(0)["evidence"], measurement(1)["evidence"]
    assert set(first["features"]) != set(second["features"])
    assert location_hit(first, {"file": "/src/a.c", "line": 2})
    assert not location_hit(first, {"file": "a.c", "line": 4})
    assert not location_hit(first, {"file": "other.c", "line": 2})


def test_context_store_binds_evidence_and_deduplicates_attempts(tmp_path):
    manifest = {"binary": "one", "source": "revision"}
    store = ContextStore(tmp_path, digest(canonical(manifest).encode()))
    store.initialize(manifest)
    seed = store.add_seed(b"input", measurement())
    store.add_seed(b"input", measurement(1))
    assert store.seed(seed)["evidence"] == measurement()["evidence"]
    assert gzip.decompress((store.root / "exports" / (seed + ".json.gz")).read_bytes()) == measurement()["export"]
    assert not store.seeds({"file": "a.c", "line": 4})
    context = store.add_context({"condition": "branch is false"})
    mutator = store.add_mutator(context, {"code": "def mutate(seed): return seed"})
    result = {"new_features": 1, "child": "next"}
    store.record_attempt(mutator, seed, result)
    store.record_attempt(mutator, seed, result)
    assert store.summary()["attempts"] == 1
    assert store.mutators()[0]["status"] == "active"
    assert ContextStore(tmp_path, store.identity).seed(seed)
    with pytest.raises(ValueError, match="manifest"):
        store.initialize({"binary": "changed"})
    with pytest.raises(ValueError, match="SHA-256"):
        store.input_path("../../escape")
    with pytest.raises(ValueError, match="digest mismatch"):
        store.add_seed(b"bad", {"export": b"wrong", "evidence": measurement()["evidence"]})


def test_mutator_runner_transforms_bytes_and_rejects_host_access(tmp_path):
    source, seed, result = (tmp_path / name for name in ("mutate.py", "seed", "result"))
    seed.write_bytes(b"abcd")
    source.write_text("import struct\ndef mutate(seed: bytes) -> bytes:\n return struct.pack('<I', len(seed)) + seed\n")
    command = [sys.executable, mutator_runner.__file__, str(source), str(seed), str(result)]
    proc = subprocess.run(command, capture_output=True, text=True, check=True)
    assert json.loads(proc.stdout)["ok"]
    assert result.read_bytes() == b"\x04\0\0\0abcd"
    for code in ("import os\ndef mutate(seed): return seed", "def mutate(seed): return seed.__class__"):
        with pytest.raises(ValueError):
            mutator_runner.validate_code(code)


def test_context_submission_requires_measured_seed_and_real_source(tmp_path):
    from fbv3.tools import context_guidance as api
    source = tmp_path / "src"
    source.mkdir()
    (source / "a.c").write_text("int parse(void) {\n return 0;\n}\n")
    manifest = {"binary": "test"}
    store = ContextStore(tmp_path, digest(canonical(manifest).encode()))
    store.initialize(manifest)
    sha = store.add_seed(b"input", measurement())
    server = SimpleNamespace(CTX={"context_identity": store.identity, "session_id": "s"}, _ws_root=lambda: tmp_path)
    with pytest.raises(ValueError, match="first measure"):
        api.submit_context(server, "a.c:2", "value == 0", "check", "0" * 64, [], ["a.c:2"], "key_condition")
    result = api.submit_context(server, "a.c:2", "value == 0", "check", sha, ["a.c:1"], ["a.c:2"], "key_condition")
    assert result["target_line_reached"] and result["condition_status"] == "unproven"
    with pytest.raises(ValueError, match="trace"):
        api.submit_mutator(server, result["context_id"], "def mutate(seed): return seed", [])
    accepted = api.submit_mutator(server, result["context_id"], "def mutate(seed): return seed", [
        {"function": "parse", "variable": "value", "source": "input byte 0", "citation": "a.c:2"}])
    assert accepted["status"] == "pending"
    assert store.summary()["gains"] == 0
