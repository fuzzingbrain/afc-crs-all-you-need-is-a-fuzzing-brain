"""Large customer corpora must not permanently hide later inputs."""

import json
import os
import subprocess
import sys
from importlib import resources

import pytest

from fbv3.core.fuzz.corpus_selection import finish, select

pytestmark = pytest.mark.skipif(os.name == "nt", reason="selector executes inside a Linux toolchain container")


def test_bounded_replays_eventually_visit_the_entire_corpus_and_prioritize_changes(tmp_path):
    corpus = tmp_path / "customer corpus"
    corpus.mkdir()
    names = ["first", "white space", "comma,colon:", "line\nbreak", "日本語", "last"]
    for number, name in enumerate(names):
        (corpus / name).write_bytes(bytes([number]) * 12)
    state = tmp_path / "selection.json"
    seen = set()
    for number in range(3):
        destination = tmp_path / str(number)
        report = select(corpus, destination, state, 2)
        assert report["selected"] == 2 and report["available"] == 6
        seen.update(path.read_bytes() for path in destination.iterdir())
    assert seen == {bytes([number]) * 12 for number in range(6)}
    # A new input and a replaced input retain their old modification times.
    # Neither may wait for the next rotation of already measured files.
    changed = corpus / names[0]
    prior = changed.stat()
    replacement = tmp_path / "replacement"
    replacement.write_bytes(b"changed data")
    os.utime(replacement, ns=(prior.st_atime_ns, prior.st_mtime_ns))
    replacement.replace(changed)
    late = corpus / "late"
    late.write_bytes(b"later")
    os.utime(late, (1, 1))
    destination = tmp_path / "updated"
    report = select(corpus, destination, state, 2)
    assert report["available"] == 7
    assert {path.read_bytes() for path in destination.iterdir()} == {b"changed data", b"later"}
    (corpus / names[1]).unlink()
    select(corpus, tmp_path / "deleted", state, 2)
    assert names[1] not in json.loads(state.read_text())["files"]


def test_container_selector_is_standalone_and_keeps_full_large_inputs(tmp_path):
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    payload = b"large production input" * 1000
    (corpus / "input").write_bytes(payload)
    (tmp_path / "outside").write_bytes(b"outside")
    (corpus / "external link").symlink_to(tmp_path / "outside")
    state, destination = tmp_path / "state.json", tmp_path / "selected"
    script = resources.files("fbv3.core.fuzz").joinpath("corpus_selection.py").read_text()
    result = subprocess.run([sys.executable, "-I", "-c", script, "select", str(corpus), str(destination), str(state), "4", ""],
                            capture_output=True, text=True, timeout=10, check=True, cwd=tmp_path)
    assert json.loads(result.stdout)["max_size"] == len(payload)
    assert [path.read_bytes() for path in destination.iterdir()] == [payload]


def test_rebuilt_coverage_binary_starts_its_own_corpus_rotation(tmp_path):
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    for number in range(4):
        (corpus / str(number)).write_bytes(bytes([number]))
    state = tmp_path / "state.json"
    assert select(corpus, tmp_path / "first", state, 2, "binary-one")["generation"] == 1
    assert select(corpus, tmp_path / "second", state, 2, "binary-one")["generation"] == 2
    assert select(corpus, tmp_path / "rebuilt", state, 2, "binary-two")["generation"] == 1
    assert json.loads(state.read_text())["identity"] == "binary-two"


def test_time_limited_replays_do_not_starve_the_unfinished_part_of_a_small_corpus(tmp_path):
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    for number in range(7):
        (corpus / str(number)).write_bytes(bytes([number]))
    state = tmp_path / "state.json"
    seen = []
    for number in range(4):
        destination = tmp_path / f"round-{number}"
        report = select(corpus, destination, state, 4000, "same-binary", track_replay=True)
        attempted = sorted(destination.iterdir())[:2]
        seen.extend(path.read_bytes() for path in attempted)
        finish(state, report["generation"], {int(path.name) for path in attempted}, reservation=report["reservation"])
    assert len(set(seen[:7])) == 7, "selecting the whole corpus must not repeatedly favor its same prefix"
    assert "pending" not in json.loads(state.read_text())


def test_interrupted_replay_retries_inputs_and_ignores_stale_completion(tmp_path):
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    for number in range(5):
        (corpus / str(number)).write_bytes(bytes([number]))
    state = tmp_path / "state.json"
    first = select(corpus, tmp_path / "first", state, 2, "binary", track_replay=True)
    second = select(corpus, tmp_path / "second", state, 2, "binary", track_replay=True)
    assert {p.read_bytes() for p in (tmp_path / "first").iterdir()} == {p.read_bytes() for p in (tmp_path / "second").iterdir()}
    before = state.read_bytes()
    finish(state, first["generation"], {0, 1}, reservation=first["reservation"], complete=True)
    assert state.read_bytes() == before
    finish(state, second["generation"], set(), reservation=second["reservation"], complete=True)
    select(corpus, tmp_path / "third", state, 2, "binary", track_replay=True)
    assert not ({p.read_bytes() for p in (tmp_path / "second").iterdir()} & {p.read_bytes() for p in (tmp_path / "third").iterdir()})


def test_missing_selected_input_does_not_acknowledge_the_wrong_file(tmp_path):
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    for number in range(4):
        (corpus / str(number)).write_bytes(bytes([number]))
    state = tmp_path / "state.json"
    first = select(corpus, tmp_path / "first", state, 4, "binary", track_replay=True)
    selected = sorted((tmp_path / "first").iterdir())
    selected[0].resolve().unlink()
    attempted = selected[1].read_bytes()
    finish(state, first["generation"], {1}, reservation=first["reservation"])
    select(corpus, tmp_path / "second", state, 2, "binary", track_replay=True)
    assert attempted not in {path.read_bytes() for path in (tmp_path / "second").iterdir()}
    # A rebuilt binary restarts generation numbering, but an older process
    # must not accidentally acknowledge this new binary's reservation.
    fresh = select(corpus, tmp_path / "rebuilt", state, 2, "new-binary", track_replay=True)
    assert fresh["generation"] == first["generation"]
    before = state.read_bytes()
    finish(state, first["generation"], {0, 1}, reservation=first["reservation"], complete=True)
    assert state.read_bytes() == before
