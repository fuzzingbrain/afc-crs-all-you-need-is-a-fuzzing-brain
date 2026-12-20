import json

import pytest

from fbv3 import lg_selection, program_analysis, ui
from fbv3.config import ConfigError, Target, Task


def candidate(fn, **kw):
    return dict({"function": fn, "description": "parse", "input": "buffer", "prerequisites": "none",
                 "call_path": fn, "selection_reason": "public", "citations": ["parser.c:3"]}, **kw)


def choose(root, task, *items):
    result = {"analysis": {"candidates": list(items)}}
    selected = program_analysis.select(task, result, root)
    return [t.function for t in selected], json.loads((root / "results/program/selection.json").read_text())


def test_filter_before_limit_and_preserve_distinct_paths(tmp_path):
    task = Task(name="run", project="lib")
    selected, decision = choose(tmp_path, task,
        candidate("openA", call_path="openA -> decode -> read", entries=["other"]),
        candidate("wrapper", call_path="wrapper → decode → read"),
        candidate("alias", entries=["other", "unrelated"]),
        candidate("unrelated", call_path="unrelated -> validate -> read"))
    assert selected == ["openA", "unrelated"]
    assert [s["reason"] for s in decision["skipped"]] == ["same_logic_core", "shared_entry"]
    assert decision["skipped"][0]["evidence"] == ["decode", "read"]
    assert decision["skipped"][1]["evidence"] == ["other"]
    assert "same processing path with openA" in ui.entry_selection(ui.entry_plan(
        {"analysis": {}, "selection": decision}))


def test_requested_lgs_are_kept_and_only_renamed_on_a_name_clash(tmp_path):
    task = Task(name="run", project="lib", targets=[Target("b"), Target("a"), Target("c")])
    facts = [candidate(fn, logic_core=["parse", "load"]) for fn in ("a", "b")]
    selected, decision = choose(tmp_path / "first", task, *facts)
    assert selected == ["b", "a", "c"] and not decision["skipped"]
    task.discovery.known_lgs = str(tmp_path / "first")
    assert "parse" in lg_selection.guidance(task)
    selected, decision = choose(tmp_path / "second", task, *facts)
    assert selected == ["b", "a", "c"] and not decision["skipped"]
    assert [group["name"] for group in decision["logic_groups"]] == ["b_2", "a_2", "c_2"]


def test_agf_known_lgs_do_not_treat_setup_as_core(tmp_path):
    path = tmp_path / "lg.jsonl"
    path.write_text(json.dumps({"project": "Lib", "name": "parse", "entries": ["read"], "core": ["alloc"]}))
    task = Task(name="run", project="lib")
    task.discovery.known_lgs = str(path)
    selected, decision = choose(tmp_path, task, candidate("read"), candidate("open", logic_core=["alloc"]))
    assert selected == ["open"]
    assert decision["skipped"][0]["duplicate_of"] == "parse"
    task.project = "another"
    with pytest.raises(ConfigError, match="different project"):
        lg_selection.known_groups(task)


def test_legacy_selection_and_distinct_namespaces(tmp_path):
    path = tmp_path / "selection.json"
    path.write_text(json.dumps({"targets": [{"function": "lib::read", "name": ""}]}))
    task = Task(name="run", project="lib")
    task.discovery.known_lgs = str(path)
    selected, _ = choose(tmp_path, task, candidate("lib::read"), candidate("other::read", call_path="other::read -> shared"),
                         candidate("load", call_path="load -> shared"))
    assert selected == ["other::read", "load"]


def test_requested_lgs_with_one_name_get_distinct_directories(tmp_path):
    task = Task(name="run", project="lib", targets=[Target("read"), Target("read"), Target("read", name="other")])
    selected, decision = choose(tmp_path, task)
    assert selected == ["read", "read", "read"] and not decision["skipped"]
    assert [group["name"] for group in decision["logic_groups"]] == ["read", "read_2", "other"]


def test_preserve_processing_order_and_repeated_calls(tmp_path):
    task = Task(name="run", project="lib")
    selected, _ = choose(tmp_path, task, candidate("one", logic_core=["read", "check"]),
                         candidate("two", logic_core=["read", "check", "read"]))
    assert selected == ["one", "two"]
