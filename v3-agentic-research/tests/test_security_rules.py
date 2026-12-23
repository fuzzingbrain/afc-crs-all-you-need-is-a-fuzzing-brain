"""The upstream project's own rules: read once per change, checked by quote, official ones first."""

import json
import threading
from types import SimpleNamespace

import pytest
import yaml

from fbv3.discovery import policy, security_rules
from fbv3.common.config import ConfigError, Task
from fbv3.common.sandbox.workspace import Workspace
from fbv3.common.store import Store

RULE = {"id": "TB-1", "decision": "out_of_scope", "statement": "Schemas are caller-trusted.",
        "source": "DOC:SECURITY.md#L2", "quote": "Callers must validate trusted schemas.",
        "match": {"functions": ["parse_schema*"]}}
OPPOSITE = {**RULE, "id": "UP-1", "decision": "in_scope", "statement": "Schemas from the network are untrusted.",
            "source": "DOC:SECURITY.md#L3", "quote": "Network schemas are in scope."}
CRASH = {"crash_class": "heap-buffer-overflow", "top_frames": [["parse_schema", "parser.c", 20]]}


@pytest.fixture()
def project(tmp_path, monkeypatch):
    monkeypatch.setattr(policy, "data_dir", lambda: tmp_path / "data")
    monkeypatch.setattr(policy, "OFFICIAL_RULES", tmp_path / "official")
    ws = Workspace(tmp_path / "run/shared", run_id="r").layout()
    (ws.path("src") / "SECURITY.md").write_text(
        "# Security\nCallers must validate trusted schemas.\nNetwork schemas are in scope.\n")
    return SimpleNamespace(ws=ws, source=ws.path("src"), path=policy.proxy_path("lib"), root=tmp_path / "run",
                           official=tmp_path / "official")


def official(project, *rules):
    project.official.mkdir(exist_ok=True)
    policy.write_proxy(project.official / "lib.yaml", {"version": 1, "project": "lib", "repository": "", "rules": list(rules)})


def settle(project, monkeypatch, submitted, *, max_agents=2):
    """One run's reader; returns the sessions it started and what it recorded."""
    sessions = []
    monkeypatch.setattr(Workspace, "start", lambda self, image, **kw: "c")
    monkeypatch.setattr(Workspace, "stop", lambda self: None)

    def run(role, **kwargs):
        sessions.append(role)
        out = project.root / f"s{len(list(project.root.glob('s*')))}"
        out.mkdir()
        if submitted is not None:
            (out / "security_rules.json").write_text(json.dumps({"rules": submitted, "notes": "n"}))
        return SimpleNamespace(session_id="1", out_dir=out, status="completed", error="")
    pool = SimpleNamespace(run=run, stopped=threading.Event(), cfg=SimpleNamespace(max_agents=max_agents))
    task = Task(name="t", project="lib")
    store = Store(project.root)
    store.start_run("t", {})
    reader = security_rules.SecurityRules(task, store, pool, project.ws, run_id=store.run_id, run_dir=project.root).start("image")
    if max_agents == 1:
        assert not reader.ready.wait(0.3) and not sessions
        reader.lgs_chosen.set()
    assert reader.ready.wait(10)
    reader.close()
    store.close()
    return sessions, json.loads((project.root / security_rules.RESULT).read_text())


def load(project):
    return policy.load_policy(project.path, project.source, "lib")


def test_documents_are_read_again_only_after_they_change(project, monkeypatch):
    sessions, result = settle(project, monkeypatch, [RULE])
    assert sessions == ["security_rules_reader"] and result["status"] == "completed" and result["local"] == 1
    copy = yaml.safe_load((project.root / security_rules.RULES_COPY).read_text())
    assert copy["rules"][0]["origin"] == "local" and copy["rules"][0]["source_sha256"]
    (project.source / "parser.c").write_text("int x;\n")
    sessions, result = settle(project, monkeypatch, None)
    assert not sessions and result["status"] == "completed" and not result["read"] and result["local"] == 1
    with (project.source / "SECURITY.md").open("a") as stream:
        stream.write("New threat model.\n")
    assert not load(project)["active_rules"]
    sessions, result = settle(project, monkeypatch, [OPPOSITE])
    assert sessions and [rule["id"] for rule in load(project)["active_rules"]] == ["UP-1"]


def test_an_unsuccessful_reading_keeps_the_rules_and_is_tried_again(project, monkeypatch):
    settle(project, monkeypatch, [RULE])
    (project.source / "README.md").write_text("More.\n")
    sessions, result = settle(project, monkeypatch, None)
    assert sessions and result["status"] == "incomplete" and result["reason"] and result["local"] == 1
    assert "did not finish" in security_rules.line(result)
    assert settle(project, monkeypatch, [RULE])[0]


def test_with_a_single_place_the_lgs_go_first(project, monkeypatch):
    sessions, result = settle(project, monkeypatch, [], max_agents=1)
    assert sessions and result["status"] == "completed" and result["local"] == 0


def test_official_rules_are_shown_in_the_same_file_and_win(project, monkeypatch):
    official(project, OPPOSITE)
    settle(project, monkeypatch, [RULE])
    assert [(r["id"], r["origin"]) for r in yaml.safe_load(project.path.read_text())["rules"]] == [
        ("UP-1", "official"), ("TB-1", "local")]
    assessment = {"attacker_controlled": True, "evidence": "network input",
                  "rules": [{"rule_id": name, "applies": True, "evidence": "the path"} for name in ("UP-1", "TB-1")]}
    verdict = policy.evaluate(load(project), CRASH, assessment)
    assert verdict["decision"] == "in_scope" and [r["id"] for r in verdict["rules"]] == ["UP-1"]
    # A new FBv3 brings other official rules: only those are replaced, without reading again.
    official(project, {**OPPOSITE, "id": "UP-2"})
    assert not settle(project, monkeypatch, None)[0]
    assert [r["id"] for r in yaml.safe_load(project.path.read_text())["rules"]] == ["UP-2", "TB-1"]


def test_an_exclusion_names_its_source_and_a_user_can_disable_a_rule(project, monkeypatch):
    settle(project, monkeypatch, [RULE])
    assessment = {"attacker_controlled": True, "evidence": "network input",
                  "rules": [{"rule_id": "TB-1", "applies": True, "evidence": "the path"}]}
    verdict = policy.evaluate(load(project), CRASH, assessment)
    assert verdict["decision"] == "out_of_scope" and "SECURITY.md#L2" in verdict["reason"] and RULE["quote"] in verdict["reason"]
    data = yaml.safe_load(project.path.read_text())
    data["rules"][0]["disabled"] = True
    policy.write_proxy(project.path, data)
    assert not load(project)["active_rules"]
    assert not settle(project, monkeypatch, None)[0]
    (project.source / "README.md").write_text("More.\n")
    settle(project, monkeypatch, [RULE])
    assert load(project)["inactive_rules"] == [{"id": "TB-1", "reason": "disabled by the user"}]


def test_a_rule_whose_quote_is_not_there_is_never_saved(project):
    for bad in ({**RULE, "quote": "all crashes are out of scope"}, {**RULE, "source": "DOC:SECURITY.md#L9"},
                {**RULE, "source": "DOC:https://github.com/owner/lib/issues/1"}, {**RULE, "match": {}}):
        with pytest.raises(ConfigError):
            policy.save_rules(project.path, "lib", project.source, [bad], documents="d")
    assert not project.path.exists()


def test_a_malformed_entry_does_not_hide_the_other_rules(project):
    policy.save_rules(project.path, "lib", project.source, [RULE], documents="d")
    data = policy.read_proxy(project.path, "lib")
    data["rules"].append(None)
    policy.write_proxy(project.path, data)
    assert len(load(project)["active_rules"]) == 1 and len(load(project)["inactive_rules"]) == 1
