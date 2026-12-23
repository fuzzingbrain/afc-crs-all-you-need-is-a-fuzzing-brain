"""The agents of FBv3, read from ``agents.yaml``, their only definition."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

DEFINITIONS = Path(__file__).with_name("agents.yaml")
BACKENDS = ("claude", "codex")
JAVA = ("java", "jvm")


class AgentsError(ValueError):
    pass


@dataclass(frozen=True)
class Step:
    """What an agent may call, and how it hands in its result."""
    tools: tuple[str, ...]
    submit: str = ""  # its submit tool; empty: it has no single result
    saves: str = ""  # the file the accepted result is in

    @property
    def all_tools(self) -> tuple[str, ...]:
        return (*self.tools, *((self.submit,) if self.submit else ()))


@dataclass(frozen=True)
class Agent:
    name: str
    purpose: str
    backend: str
    max_turns: int
    parallel: int
    steps: dict[str, Step]
    jvm: dict[str, Step] = field(default_factory=dict)
    guidance: tuple[str, ...] = ()
    condition: dict[str, Step] = field(default_factory=dict)


@dataclass(frozen=True)
class Definitions:
    agents: dict[str, Agent]
    max_agents: dict[str, int]
    timeout: int
    codex_daybreak_model: str
    local_model: dict
    cloud_model: dict
    guidance_tools: dict[str, tuple[str, ...]]

    def step(self, name: str, language: str = "", condition: str = "") -> Step:
        """The step called ``name``; an agent without steps is its own step."""
        for agent in self.agents.values():
            if name in agent.steps:
                if condition in agent.condition:
                    return agent.condition[condition]
                return agent.jvm.get(name, agent.steps[name]) if language in JAVA else agent.steps[name]
        raise AgentsError(f"unknown agent {name!r}")

    def tools(self, name: str, language: str = "", *, guided: bool = False) -> tuple[str, ...]:
        kind = "jvm" if language in JAVA else "native"
        extra = self.guidance_tools[kind] if guided and kind in self.agents[name].guidance else ()
        return tuple(dict.fromkeys((*self.step(name, language).all_tools, *extra)))


def _mapping(value, where: str, required: set, optional: set = frozenset()) -> dict:
    if not isinstance(value, dict):
        raise AgentsError(f"{where} must be a mapping")
    if missing := required - set(value):
        raise AgentsError(f"{where} lacks {', '.join(sorted(missing))}")
    if unknown := set(value) - required - optional:
        raise AgentsError(f"{where} has unknown key(s) {', '.join(sorted(map(str, unknown)))}")
    return value


def _positive(value, where: str) -> int:
    if type(value) is not int or value < 1:
        raise AgentsError(f"{where} must be a positive whole number")
    return value


def _text(value, where: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise AgentsError(f"{where} must be a nonempty text")
    return value


def _names(value, where: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(item, str) and item for item in value) or len(set(value)) != len(value):
        raise AgentsError(f"{where} must be a list of different names")
    return tuple(value)


def _step(value, where: str, default: Step | None = None) -> Step:
    value = _mapping(value, where, set() if default else {"tools"}, {"tools", "submit", "saves"})
    if ("submit" in value) != ("saves" in value):
        raise AgentsError(f"{where} needs submit and saves together")
    return Step(_names(value["tools"], where + ".tools") if "tools" in value else default.tools,
                _text(value["submit"], where + ".submit") if "submit" in value else default.submit if default else "",
                _text(value["saves"], where + ".saves") if "saves" in value else default.saves if default else "")


def _agent(name: str, value) -> Agent:
    where, step_keys = f"agents.{name}", {"tools", "submit", "saves"}
    value = _mapping(value, where, {"purpose", "backend", "max_turns", "parallel"},
                     step_keys | {"steps", "jvm", "guidance", "condition"})
    if value["backend"] not in BACKENDS:
        raise AgentsError(f"{where}.backend must be one of {', '.join(BACKENDS)}")
    if "steps" in value:
        if step_keys & set(value) or not isinstance(value["steps"], dict) or not value["steps"]:
            raise AgentsError(f"{where} has either steps or tools of its own")
        steps = {key: _step(item, f"{where}.steps.{key}") for key, item in value["steps"].items()}
        jvm = {key: _step(item, f"{where}.jvm.{key}", steps[key])
               for key, item in _mapping(value.get("jvm", {}), where + ".jvm", set(), set(steps)).items()}
    else:
        steps = {name: _step({key: value[key] for key in step_keys & set(value)}, where)}
        jvm = {name: _step(value["jvm"], where + ".jvm", steps[name])} if "jvm" in value else {}
    condition = value.get("condition", {})
    if not isinstance(condition, dict):
        raise AgentsError(f"{where}.condition must be a mapping")
    return Agent(name, _text(value["purpose"], where + ".purpose"), value["backend"],
                 _positive(value["max_turns"], where + ".max_turns"),
                 _positive(value["parallel"], where + ".parallel"), steps, jvm,
                 _names(value.get("guidance", []), where + ".guidance"),
                 {key: _step({"tools": [], **item}, f"{where}.condition.{key}") for key, item in condition.items()})


def load(path: Path = DEFINITIONS) -> Definitions:
    """Read and check every definition; a mistake in the file stops FBv3 before anything runs."""
    import yaml
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise AgentsError(f"cannot read {path}: {exc}") from exc
    data = _mapping(data, path.name, {"max_agents", "timeout", "codex_daybreak_model", "local_model", "cloud_model",
                                    "guidance_tools", "agents"})
    limits = _mapping(data["max_agents"], "max_agents", {"local", "small", "other"})
    guidance = _mapping(data["guidance_tools"], "guidance_tools", {"native", "jvm"})
    cloud = _mapping(data["cloud_model"], "cloud_model", {"max_output_tokens", "context_tokens"})
    if not isinstance(data["agents"], dict) or not isinstance(data["local_model"], dict):
        raise AgentsError("agents and local_model must be mappings")
    agents = {name: _agent(name, value) for name, value in data["agents"].items()}
    steps = [step for agent in agents.values() for step in agent.steps]
    if len(steps) != len(set(steps)):
        raise AgentsError("two steps have the same name")
    for agent in agents.values():
        if unknown := set(agent.guidance) - set(guidance):
            raise AgentsError(f"agents.{agent.name}.guidance: unknown {', '.join(sorted(unknown))}")
    return Definitions(agents, {key: _positive(value, f"max_agents.{key}") for key, value in limits.items()},
                       _positive(data["timeout"], "timeout"),
                       _text(data["codex_daybreak_model"], "codex_daybreak_model"), data["local_model"],
                       {key: _positive(value, f"cloud_model.{key}") for key, value in cloud.items()},
                       {key: _names(value, f"guidance_tools.{key}") for key, value in guidance.items()})


DEFINED = load()
