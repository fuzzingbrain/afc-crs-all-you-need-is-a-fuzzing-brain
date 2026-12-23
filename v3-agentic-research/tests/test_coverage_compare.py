import hashlib
import json
from pathlib import Path

import pytest

from fbv3 import summary_ui, terminal_summary
from fbv3.directed import coverage_compare as compare
from fbv3.fuzz import coverage
from test_directed_loop import make


def row(name, hit=1, source="a.c", branches=0):
    return coverage.FunctionRow(name, source, 1, 10, hit, branches_covered=branches)


def state(*rows):
    return coverage.exploration_state(rows)


def test_coverage_delta_counts_reached_code_independently_of_analysis_queue(tmp_path):
    run, _, store = make(tmp_path)
    earlier = state(row("parse"), row("parse", 0, "b.c"))
    run.breakthroughs.submitted("session", 123.0, 2)
    run._record_coverage_push("session", earlier, [row("parse", 4, branches=2), row("parse", 1, "b.c")], 0)
    record, = json.loads(run.ws.path("coverage/breakthroughs.json").read_text())
    assert record["functions"]["delta"] == 1 and record["branches"]["delta"] == 2
    assert record["newly_covered"] == [{"name": "parse", "file": "b.c"}]
    assert record["started_at"] == 123.0 and record["seed_count"] == 2
    assert record["gained"]
    store.close()


@pytest.mark.parametrize("start,finish,delta,pct", [(0, 2, 2, None), (2, 1, -1, -50.0), (4, 4, 0, 0)])
def test_growth(start, finish, delta, pct):
    stats = compare.growth(start, finish, 10)
    assert stats["delta"] == delta and stats["relative_pct"] == pct
    assert stats["percentage_points"] == delta * 10


def test_fresh_seed_replay_separates_provenance_and_preserves_live_corpus(tmp_path, monkeypatch):
    run, _, store = make(tmp_path)
    corpus = run.ws.path("fuzz/global/corpus")
    corpus.mkdir(exist_ok=True, parents=True)
    (corpus / "engine").write_bytes(b"a")
    (corpus / "seed").write_bytes(b"b")
    (corpus / "mutated").write_bytes(b"c")
    baseline = run.ws.path("fuzz/baseline/corpus")
    baseline.mkdir(parents=True)
    (baseline / "initial").write_bytes(b"a")
    tracker = run.breakthroughs
    tracker.seeds("s1", "breaker", [{"corpus": name, "sha1": hashlib.sha1(b"b").hexdigest()}
                                    for name in ("seed", "mutated")])
    tracker.submitted("s1", 100.0, 2)
    tracker.measured("s1", state(row("a")), state(row("a"), row("b"), row("c")), True)
    def replay(ws, *, corpus_dir, **kwargs):
        files = list(ws.to_host(corpus_dir).iterdir())
        hits = {p.read_text() for p in files}
        return [row(name, int(name in hits)) for name in "abc"], {
            "available": len(files), "selected": len(files), "replay_complete": True}, ""
    monkeypatch.setattr(coverage, "isolated_replay", replay)
    output = tracker.compare("binary", lambda rows: rows, lambda: 100, baseline)
    assert output["baseline"]["delta"] == 2
    assert output["seed_replay"]["delta"] == 1
    assert output["seed_replay"]["direct_inputs"] == 1
    assert tracker.records[0]["reproduced"] == [{"name": "b", "file": "a.c"}]
    assert len(list(corpus.iterdir())) == 3
    assert not list(run.ws.path("coverage").glob("compare-*"))
    summary = {"harness_runs": [{"harness": "parse<x>", "coverage_comparison": output,
                                  "breakthroughs": tracker.records}]}
    rendered = terminal_summary.render(summary)
    assert "PLAIN FUZZING VS DIRECTED" in rendered and "+200.00%" in rendered
    assert "BREAKER COVERAGE HISTORY" in rendered and "+50.00%" in rendered
    html = summary_ui.hunt_summary(summary)
    assert "parse&lt;x&gt;" in html and "parse<x>" not in html
    assert "Agent seed replay" in html and "Breaker coverage history" in html
    store.close()


def test_incomplete_replay_has_no_percentage(tmp_path, monkeypatch):
    run, _, store = make(tmp_path)
    run.ws.path("fuzz/global/corpus").mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(coverage, "isolated_replay", lambda *a, **kw: (
        [row("x")], {"available": 50, "selected": 3, "replay_complete": True}, ""))
    result = run.breakthroughs.compare("bin", list, lambda: 100, run.ws.path("baseline"))
    assert "baseline" not in result and "incomplete replay" in result["error"]
    store.close()


def test_branch_only_breakthrough_tracks_the_exact_side(tmp_path, monkeypatch):
    run, _, store = make(tmp_path)
    tracker = run.breakthroughs

    def rows(true, false):
        return coverage.parse_export({"data": [{"functions": [{
            "name": "read", "filenames": ["/src/read.c"], "count": 1,
            "branches": [[4, 3, 4, 10, true, false, 0, 0, 0]],
        }]}]})

    before, after = rows(1, 0), rows(1, 1)
    tracker.observe(before)
    tracker.begin()
    corpus = run.ws.path("fuzz/global/corpus")
    corpus.mkdir(exist_ok=True, parents=True)
    (corpus / "normal").write_bytes(b"normal")
    (corpus / "seed").write_bytes(b"seed")
    tracker.seeds("b", "breaker", [{"corpus": "seed", "sha1": hashlib.sha1(b"seed").hexdigest()}])
    tracker.submitted("b", 101.0, 1)
    tracker.observe(after)
    tracker.measured("b", state(*before), state(*after), True)

    def replay(ws, *, corpus_dir, **kwargs):
        is_seed = Path(corpus_dir).name == "direct"
        return rows(int(not is_seed), int(is_seed)), {
            "available": 1, "selected": 1, "replay_complete": True}, ""

    monkeypatch.setattr(coverage, "isolated_replay", replay)
    result = tracker.compare("binary", list, lambda: 100)
    assert result["seed_replay"]["branches"]["delta"] == 1
    rec, = tracker.records
    assert rec["reproduced"] == []
    branch, = rec["reproduced_branches"]
    assert branch["side"] == "false" and branch["line"] == 4
    store.close()
