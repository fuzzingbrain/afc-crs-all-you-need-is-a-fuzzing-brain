"""agents.yaml is the only definition of the agents, and a mistake in it stops FBv3 at once."""

import pytest
import yaml

from fbv3.agent import agents, prompts
from fbv3.agent.agents import DEFINED, AgentsError
from fbv3.agent.tools import server


def test_every_tool_named_in_the_file_exists():
    named = {tool for agent in DEFINED.agents.values() for step in (*agent.steps.values(), *agent.jvm.values(), *agent.condition.values())
             for tool in step.all_tools} | {tool for tools in DEFINED.guidance_tools.values() for tool in tools}
    assert sorted(name for name in named if not callable(getattr(server, name, None))) == []


def test_java_differs_in_tools_only():
    for agent in DEFINED.agents.values():
        assert set(agent.jvm) <= set(agent.steps)
    assert "jvm_probe" in DEFINED.tools("finder", "java") and "jvm_probe" not in DEFINED.tools("finder", "c")
    assert DEFINED.step("harness_writer", "java") == DEFINED.step("harness_writer", "c")


def test_guidance_tools_come_only_with_guidance_and_to_the_agents_that_use_it():
    assert "submit_context" not in DEFINED.tools("breaker") and "submit_context" in DEFINED.tools("breaker", guided=True)
    assert DEFINED.tools("finder", guided=True) == DEFINED.tools("finder")


def test_a_queued_condition_has_its_own_submission():
    assert DEFINED.step("breaker", condition="analyze").submit == "submit_condition_analysis"
    assert DEFINED.step("breaker", "jvm", "mutate").submit == "submit_condition_mutator"


@pytest.mark.parametrize("path,value,message", [
    (("agents", "poc", "timeout"), 0, "agents.poc.timeout must be a positive"),
    (("agents", "poc", "timeout"), "20m", "agents.poc.timeout must be a positive"),
    (("agents", "poc", "backend"), "gemini", "agents.poc.backend must be one of"),
    (("agents", "poc", "typo"), 1, "agents.poc has unknown key.*typo"),
    (("agents", "poc", "tools"), "exec", "agents.poc.tools must be a list"),
    (("agents", "poc", "saves"), None, "submit and saves together"),
    (("agents", "poc", "max_turns"), None, "agents.poc lacks max_turns"),
    (("max_agents", "local"), 0, "max_agents.local"),
    (("agents", "copy"), "poc", "agents.copy must be a mapping"),
])
def test_a_mistake_names_its_place(tmp_path, path, value, message):
    data = yaml.safe_load(agents.DEFINITIONS.read_text())
    place = data
    for key in path[:-1]:
        place = place[key]
    if value is None:
        del place[path[-1]]
    else:
        place[path[-1]] = value
    changed = tmp_path / "agents.yaml"
    changed.write_text(yaml.safe_dump(data))
    with pytest.raises(AgentsError, match=message):
        agents.load(changed)


def test_the_prompts_name_no_tool_table_of_their_own():
    assert not [name for name in vars(prompts) if name.endswith("_TOOLS")]
