import hashlib
import os
from threading import Event
from types import SimpleNamespace

import pytest

from fbv3.common import constants
from fbv3.core.jvm import worker


def sampler(tmp_path, monkeypatch, *, batch=2):
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    known, measured = set(), []
    ledger = SimpleNamespace(ctx={"jvm": {"campaign": str(tmp_path)}}, seed_hashes=lambda: set(known),
                             measured=lambda value: known.add(value["input_sha256"]), summary=lambda: {})
    subject = worker.RuntimeGuidance(ledger, None, 10000, Event())
    monkeypatch.setattr(constants, "CONTEXT_SEED_BATCH", batch)
    now = [0.0]
    monkeypatch.setattr(worker.time, "monotonic", lambda: now[0])
    def execute(ctx, path, timeout):
        data = path.read_bytes()
        measured.append(data)
        return {"input_sha256": hashlib.sha256(data).hexdigest()}
    monkeypatch.setattr(worker, "execute", execute)
    return subject, corpus, measured, now


def add(corpus, number):
    path = corpus / str(number)
    path.write_bytes(str(number).encode())
    os.utime(path, ns=(number * 10**9, number * 10**9))
    return path


def test_jvm_sampling_keeps_older_inputs_moving_while_new_ones_arrive(tmp_path, monkeypatch):
    subject, corpus, measured, _ = sampler(tmp_path, monkeypatch)
    for number in range(1, 5):
        add(corpus, number)
    subject.sample()
    assert measured == [b"4", b"1"]
    add(corpus, 5)
    subject.sample()
    assert measured == [b"4", b"1", b"5", b"2"]
    subject.sample()
    assert measured[-1] == b"3" and len(measured) == 5


def test_jvm_sampling_bounds_pending_inputs_and_reaches_directory_tail(tmp_path, monkeypatch):
    subject, corpus, measured, _ = sampler(tmp_path, monkeypatch)
    for number in range(15):
        add(corpus, number)
    monkeypatch.setattr(worker, "MAX_SAMPLE_CANDIDATES", 4)
    for _ in range(8):
        subject.sample()
        assert len(subject.sample_candidates) <= 4
    assert len(measured) == len(set(measured)) == 15
    assert set(measured) == {str(number).encode() for number in range(15)}
    subject.finish()
    assert subject.sample_scan is None


def test_jvm_sampling_resumes_a_slow_scan_and_closes_it_when_stopped(tmp_path, monkeypatch):
    subject, corpus, measured, _ = sampler(tmp_path, monkeypatch, batch=96)
    for number in range(96):
        add(corpus, number)
    real_scandir, visits, scans = os.scandir, [], []
    class Scan:
        def __init__(self, path):
            self.entries, self.closed = real_scandir(path), False
            scans.append(self)
        def __next__(self):
            entry = next(self.entries)
            visits.append(entry.name)
            return entry
        def close(self):
            self.closed = True
            self.entries.close()
    monkeypatch.setattr(worker.os, "scandir", Scan)
    subject.left = lambda: 0 if len(visits) >= 32 else 100
    subject.sample()
    assert len(visits) == 32 and not measured and not scans[0].closed
    subject.left = lambda: 100
    subject.sample()
    assert len(scans) == 1 and scans[0].closed
    assert len(measured) == len(set(measured)) == 96
    subject.left = lambda: 100 if len(visits) < 128 else 0
    subject.sample()
    assert subject.sample_scan is not None
    subject.finish()
    assert subject.sample_scan is None and scans[-1].closed


def test_jvm_measurement_failures_do_not_starve_other_inputs(tmp_path, monkeypatch):
    subject, corpus, measured, now = sampler(tmp_path, monkeypatch)
    for number in range(1, 4):
        add(corpus, number)
    execute, failures = worker.execute, []
    def unavailable(ctx, path, timeout):
        if path.name == "3":
            failures.append(now[0])
            raise RuntimeError("temporary coverage replay failure")
        return execute(ctx, path, timeout)
    monkeypatch.setattr(worker, "execute", unavailable)
    subject.sample()
    subject.sample()
    assert measured == [b"1", b"2"] and len(failures) == 1
    for _ in range(4):
        now[0] += 120
        subject.sample()
    assert len(failures) == 3 and subject.errors == 3
    assert subject.measurement_retries["3"][1] == 3
    # Replacing a file with the same name and mtime permits a new measurement.
    path = corpus / "3"
    path.unlink()
    path.write_bytes(b"replacement")
    os.utime(path, ns=(3 * 10**9, 3 * 10**9))
    monkeypatch.setattr(worker, "execute", execute)
    subject.sample()
    assert measured[-1] == b"replacement" and not subject.measurement_retries


@pytest.mark.parametrize("replacement", ["symlink", "oversized"])
def test_jvm_sampling_rechecks_input_after_enumeration(tmp_path, monkeypatch, replacement):
    subject, corpus, measured, _ = sampler(tmp_path, monkeypatch, batch=1)
    path = add(corpus, 1)
    read = worker.read_input
    def changed(selected):
        path.unlink()
        if replacement == "symlink":
            path.symlink_to(tmp_path / "outside")
        else:
            with path.open("wb") as stream:
                stream.truncate(worker.MAX_INPUT + 1)
        return read(selected)
    monkeypatch.setattr(worker, "read_input", changed)
    subject.sample()
    assert not measured and subject.errors == 1
