"""A customer continuation should spend its replay budget on unfinished input."""

import hashlib
import json
import os
import shutil

import pytest

from fbv3.core.fuzz.corpus import import_directories
from fbv3.core.fuzz.corpus_history import ImportHistory, stage
from fbv3.core.fuzz.corpus_selection import finish, select
from fbv3.core.fuzz.coverage import measurement_key

pytestmark = pytest.mark.skipif(os.name == "nt", reason="coverage scheduling executes in Linux containers")


def previous(tmp_path, *, interrupted=False):
    root = tmp_path / "previous"
    group = root / "harnesses/parser"
    binary = group / "out/coverage/fuzz"
    binary.parent.mkdir(parents=True)
    binary.write_bytes(b"the same instrumented executable")
    identity = hashlib.sha256(binary.read_bytes()).hexdigest()
    corpus = group / "fuzz/global/corpus"
    corpus.mkdir(parents=True)
    for number in range(6):
        (corpus / str(number)).write_bytes(bytes([number]))
    key = measurement_key("/ws/out/coverage/fuzz", "/ws/fuzz/global/corpus")
    state = group / "coverage" / ("selection-" + key + ".json")
    report = select(corpus, tmp_path / "batch", state, 6, identity, track_replay=True)
    attempted = sorted((tmp_path / "batch").iterdir())[:2]
    if not interrupted:
        finish(state, report["generation"], {int(path.name) for path in attempted}, reservation=report["reservation"])
    return root, group, corpus, key, identity, {path.read_bytes() for path in attempted}


def test_continued_import_preserves_only_acknowledged_replay_order(tmp_path):
    root, group, corpus, key, identity, completed = previous(tmp_path)
    current = tmp_path / "continued/harnesses/parser"
    shutil.copytree(group / "out", current / "out")
    metadata = stage(group, current / "coverage", run_root=root, key=key, identity=identity)
    assert metadata["schedule_generation"] == 1
    history = ImportHistory(current, "fuzz")
    copied = current / "fuzz/global/corpus"
    assert import_directories([corpus], copied, observed=history.observe) == 6
    assert import_directories([corpus], copied, observed=history.observe) == 0
    assert history.publish() == 2
    state = current / "coverage" / ("selection-" + key + ".json")
    report = select(copied, tmp_path / "next", state, 4, identity, track_replay=True)
    assert report["generation"] == 2
    assert not completed & {path.read_bytes() for path in (tmp_path / "next").iterdir()}
    assert history.publish() == 0, "an already active scheduler must not be overwritten"


@pytest.mark.parametrize("change", ["binary", "input", "interrupted", "format"])
def test_changed_or_unconfirmed_history_is_not_carried_forward(tmp_path, change):
    root, group, corpus, key, identity, completed = previous(tmp_path, interrupted=change == "interrupted")
    current = tmp_path / "continued/harnesses/parser"
    shutil.copytree(group / "out", current / "out")
    if change == "format":
        path = group / "coverage" / ("selection-" + key + ".json")
        state = json.loads(path.read_text())
        state.pop("format")
        path.write_text(json.dumps(state))
    stage(group, current / "coverage", run_root=root, key=key, identity=identity)
    if change == "binary":
        (current / "out/coverage/fuzz").write_bytes(b"rebuilt executable")
    if change == "input":
        for path in corpus.iterdir():
            if path.read_bytes() in completed:
                path.write_bytes(b"changed")
    history = ImportHistory(current, "fuzz")
    import_directories([corpus], current / "fuzz/global/corpus", observed=history.observe)
    assert history.publish() == 0
