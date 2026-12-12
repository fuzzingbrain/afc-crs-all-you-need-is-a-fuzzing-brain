import hashlib
import threading

import pytest

from fbv3.budget import BudgetExpired
from fbv3.jvm.fuzz_corpus import FilteredCorpus


def sha(value):
    return hashlib.sha256(value).hexdigest()


def test_filtered_engine_corpus_preserves_evidence_and_syncs_both_ways(tmp_path):
    original = tmp_path / "corpus"
    original.mkdir()
    (original / "ordinary").write_bytes(b"abc")
    (original / "fatal").write_bytes(b"fatal")
    (original / "link").symlink_to(original / "ordinary")
    corpus = FilteredCorpus(tmp_path, {sha(b"fatal")})
    corpus.sync()
    assert [p.read_bytes() for p in corpus.path.iterdir()] == [b"abc"]
    first_stamp = next(corpus.path.iterdir()).stat().st_mtime_ns
    (corpus.path / "engine-generated").write_bytes(b"new")
    (original / "model-late").write_bytes(b"late")
    corpus.sync()
    assert (original / ("import-" + sha(b"new"))).read_bytes() == b"new"
    assert (corpus.path / ("import-" + sha(b"late"))).read_bytes() == b"late"
    corpus.exclude(sha(b"new"))
    assert b"new" not in [p.read_bytes() for p in corpus.path.iterdir()]
    corpus.sync()
    assert (original / "fatal").read_bytes() == b"fatal"
    assert (original / ("import-" + sha(b"new"))).read_bytes() == b"new"
    assert (corpus.path / ("import-" + sha(b"abc"))).stat().st_mtime_ns == first_stamp


def test_changed_seed_is_not_skipped_by_the_sync_cache(tmp_path):
    (tmp_path / "corpus").mkdir()
    seed = tmp_path / "corpus/model"
    seed.write_bytes(b"one")
    corpus = FilteredCorpus(tmp_path, set())
    corpus.sync()
    seed.write_bytes(b"two")
    corpus.sync()
    assert {p.read_bytes() for p in corpus.path.iterdir()} == {b"one", b"two"}


def test_recovery_publishes_inputs_left_by_an_interrupted_engine(tmp_path):
    from fbv3.jvm.recovery import publish_campaign
    campaign = tmp_path / "shared/fuzz/jvm/1"
    (campaign / "corpus").mkdir(parents=True)
    (campaign / "crashes").mkdir()
    (campaign / "fuzzer-inputs").mkdir()
    (campaign / "corpus/original").write_bytes(b"fatal")
    (campaign / "fuzzer-inputs/late").write_bytes(b"late")
    publish_campaign(tmp_path, campaign)
    publish_campaign(tmp_path, campaign)
    assert {p.read_bytes() for p in (campaign / "corpus").iterdir()} == {b"fatal", b"late"}


def test_filtered_sync_respects_cancellation(tmp_path):
    (tmp_path / "corpus").mkdir()
    (tmp_path / "corpus/seed").write_bytes(b"abc")
    stopped = threading.Event()
    corpus = FilteredCorpus(tmp_path, set(), stopped=stopped)
    stopped.set()
    with pytest.raises(BudgetExpired):
        corpus.sync()
    assert (tmp_path / "corpus/seed").read_bytes() == b"abc"
