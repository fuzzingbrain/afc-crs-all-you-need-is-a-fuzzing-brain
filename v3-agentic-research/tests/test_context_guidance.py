import gzip
import json

import pytest

from fbv3.directed.context import ContextStore, canonical, digest
from fbv3.fuzz.seed_coverage import location_hit, summarize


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
