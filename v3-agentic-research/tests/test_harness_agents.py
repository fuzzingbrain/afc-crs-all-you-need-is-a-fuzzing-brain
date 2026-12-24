"""Sessions of the harness stage: which conversation they continue and what they are told."""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from fbv3.common.config import Task
from fbv3.harness.agents import HarnessAgents
from fbv3.harness.model import Harness
from fbv3.harness.model import LogicGroup
from fbv3.agent.pool import ProviderRefusal
from fbv3.agent.session import SessionResult


class Pool:
    """Each scripted step is (status, chat id left behind, file name, submitted value)."""

    def __init__(self, tmp_path, *steps):
        self.root, self.steps, self.calls = tmp_path, list(steps), []
        self.stopped = SimpleNamespace(is_set=lambda: False)

    def run(self, role, **kw):
        chat = kw["conversation"]
        self.calls.append({"role": role, "task": kw["task"], "tools": kw["tools"], "history": chat.history_id})
        status, history, name, value = self.steps.pop(0)
        directory = self.root / f"session-{len(self.calls)}"
        (directory / "out").mkdir(parents=True)
        if history:
            chat.backend, chat.history_id = "local", history
        if name:
            (directory / "out" / name).write_text(json.dumps(value))
        (directory / "mcp_calls.jsonl").write_text("{}\n")
        return SessionResult(f"s{len(self.calls)}", role, "local", status, session_dir=str(directory),
                             error="chat lost" if status == "error" else "")


@pytest.fixture
def agents(tmp_path):
    def make(*steps, language="c"):
        task = Task.from_dict({"name": "t", "project": "parser", "language": language, "backend": "claude,codex", "stages": []})
        pool = Pool(tmp_path, *steps)
        ws = SimpleNamespace(root=tmp_path, container="box", path=lambda name: tmp_path / name, to_container=str)
        ws.in_image = lambda image: ws
        (tmp_path / "src").mkdir()
        toolchain = SimpleNamespace(writing_rules=lambda h: "write", building_rules=lambda: "build", link_output=lambda b: "$OUT/" + b,
                                    source_path=lambda h: "h.c", tools=(), tool_text=lambda: "tools",
                                    session_context=lambda h, v: {})
        store = SimpleNamespace(save_harness=lambda h: None, triages=lambda: [])
        return HarnessAgents(task, store, pool, ws, toolchain, run_id="r"), pool
    return make


def harness():
    return Harness("parse", lg=LogicGroup("parse", entry_functions=("parse",)))


def test_research_that_ran_out_of_time_is_finished_in_the_same_chat(agents):
    stage, pool = agents(("timeout", "chat1", "", None), ("completed", "chat1", "api_report.json", {"parse": {}}))
    assert stage.research(harness()) == {"parse": {}}
    first, second = pool.calls
    assert "Project: parser" in first["task"] and not first["history"]
    assert second["history"] == "chat1" and "submit_api_report" in second["task"]
    assert "Project: parser" not in second["task"]


@pytest.mark.parametrize("step", [("timeout", "", "", None), ("error", "chat1", "", None)])
def test_research_starts_over_when_no_usable_chat_is_left(agents, step):
    stage, pool = agents(step, ("completed", "c2", "api_report.json", {"parse": {}}))
    assert stage.research(harness()) == {"parse": {}}
    assert not pool.calls[1]["history"] and "Project: parser" in pool.calls[1]["task"]
    assert ("session-1/mcp_calls.jsonl" in pool.calls[1]["task"]) is (step[0] == "error")


def test_research_gives_up_after_the_second_session(agents):
    stage, pool = agents(("timeout", "c", "", None), ("timeout", "c", "", None))
    assert stage.research(harness()) is None and len(pool.calls) == 2


def test_writing_continues_the_harness_chat_and_replaces_a_broken_one(agents):
    stage, pool = agents(("completed", "c1", "harness_code.json", {"code": "1"}),
                         ("completed", "c1", "harness_code.json", {"code": "2"}),
                         ("error", "c1", "", None), ("completed", "c2", "harness_code.json", {"code": "3"}))
    h = harness()
    assert [stage.write(h, {}, note)["code"] for note in ("", "fix A", "fix B")] == ["1", "2", "3"]
    assert [bool(c["history"]) for c in pool.calls] == [False, True, True, False]
    assert "fix A" in pool.calls[1]["task"] and "Project: parser" not in pool.calls[1]["task"]
    assert "fix B" in pool.calls[3]["task"] and "Project: parser" in pool.calls[3]["task"]
    assert h.conversation["history_id"] == "c2"
    replaced = pool.calls[3]["task"]
    assert "session-3/mcp_calls.jsonl" in replaced and "chat lost" in replaced
    assert all("mcp_calls.jsonl" not in call["task"] for call in pool.calls[:3])


def test_the_draft_is_shown_to_a_new_chat_and_can_go_back_to_a_version(agents, tmp_path):
    stage, pool = agents(("timeout", "", "", None), ("completed", "c1", "harness_code.json", {"code": "2"}))
    h = harness()
    assert stage.write(h, {}, "") is None and "drafts/parse/h.c" in pool.calls[0]["task"]
    draft = tmp_path / "drafts/parse/h.c"
    draft.write_text("int unfinished;")
    stage.write(h, {}, "")
    assert "int unfinished;" in pool.calls[1]["task"] and "int unfinished;" not in pool.calls[0]["task"]
    (tmp_path / "v1.c").write_text("int good;")
    stage.restore_draft(h, h.add_version(source_path=str(tmp_path / "v1.c")))
    assert draft.read_text() == "int good;"


def test_going_back_to_a_version_also_replaces_its_further_files(agents, tmp_path):
    stage, _ = agents()
    draft, saved = tmp_path / "drafts/parse/h.c", tmp_path / "v1"
    for root, names in ((draft.parent, ("h.c", "h_part_new.h", "notes.txt")), (saved, ("h.c", "h_part_old.h"))):
        root.mkdir(parents=True)
        for name in names:
            (root / name).write_text(root.name)
    h = harness()
    stage.restore_draft(h, h.add_version(source_path=str(saved / "h.c"), extra_sources=[str(saved / "h_part_old.h")]))
    assert {p.name: p.read_text() for p in draft.parent.iterdir()} == {
        "h.c": "v1", "h_part_old.h": "v1", "notes.txt": "parse"}


def test_a_review_without_a_decision_continues_with_another_round(agents):
    stage, _ = agents(("timeout", "c", "", None))
    h = harness()
    version = h.add_version(binary="b", path="h.c", source_path=__file__)
    result = stage.review(h, version, {}, {"tests": []}, {"seconds": 180, "coverage": {}}, ["no coverage"])
    assert result["decision"] == "continue" and result["crash_inputs"] == []


def test_the_review_sees_crashes_by_place_with_an_input_to_run(agents):
    made, _ = agents()
    crashes = [{"signature": s, "describe": d, "artifact": f"/ws/{n}.bin"}
               for n, (s, d) in enumerate([("a", "ABRT in consume (h.c:51)")] * 3 + [("b", "segv in parse (p.c:7)")])]
    crashes += [{"limit": "timeout", "artifact": f"/ws/slow{n}"} for n in range(2)]
    text = made._results_text(harness(), {"tests": []}, {"coverage": {}, "crashes": crashes})
    assert "Crashing inputs this round: 4, already reported for triage" in text
    assert "- 3x ABRT in consume (h.c:51), for example /ws/0.bin" in text and "- 1x segv in parse (p.c:7), for example /ws/3.bin" in text
    assert "Inputs that ended in timeout: 2, for example /ws/slow0" in text


def test_refused_research_is_not_asked_a_second_time(agents):
    stage, pool = agents(("content_filtered", "chat1", "", None))
    with pytest.raises(ProviderRefusal, match="researcher"):
        stage.research(harness())
    assert len(pool.calls) == 1
