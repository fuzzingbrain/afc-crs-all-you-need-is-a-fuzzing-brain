"""One FBv3 scan, checked: what to work on, with which model, for how long.

``settings.py`` builds a Task from what the user wrote; a saved run keeps it as
JSON (``to_dict``). Fixed numbers are in ``constants.py``, agents in ``agents.yaml``.

Stages:
  threat_model_discovery  the entries worth exploring: ``lgs`` as written, or
             lg_discovery picks them one agent session at a time
  harness    one Harness per LG: research -> write -> build together, then
             Adversarial Probing rounds until the review accepts it
  directed   directed seed generation: seed agent, fuzzers, harness
             mapper, VH finder/verifier, PoC, false-positive seeds

``prebuilt`` lists fuzz targets that already exist (the directed stage runs on
them without the harness stage).
"""

from __future__ import annotations

import json
import math
import os
from dataclasses import asdict, dataclass, field, fields, is_dataclass
from threading import TIMEOUT_MAX
from typing import get_args, get_origin, get_type_hints

from fbv3.common import constants
from fbv3.agent.agents import DEFINED
from fbv3.agent.auth import LOCAL_MODEL

BACKENDS = ("claude", "codex", "local", "claude-local", "api")
BACKEND_CHOICES = ("claude", "codex", "claude,codex", "local", "claude-local", "api")  # what a user may pick; only that is ever used
LOCAL_MODEL_URL = "http://127.0.0.1:8080/v1"  # where a local model is looked for when no URL is given
CLOUD_API_URL = "https://api.openai.com/v1"  # the cloud API when no URL is given
HOST_FROM_TOOLBOX = "host.docker.internal"  # this machine, seen from the portable toolbox
STAGES = ("threat_model_discovery", "harness", "directed")
MODES = ("directed", "baseline")
SANITIZERS = ("address", "memory", "undefined")
ENGINES = ("libfuzzer", "afl")
LANGUAGES = ("c", "c++", "cpp", "java", "jvm")
JAVA = ("java", "jvm")


class ConfigError(ValueError):
    pass


@dataclass
class RoleConfig:
    backend: str
    timeout_s: int
    max_turns: int


@dataclass
class ChatModelConfig:
    """The model behind our own agent program: on this machine, or of a cloud API."""
    service: str = "local"  # local | api
    base_url: str = LOCAL_MODEL_URL
    model: str = ""  # empty: the only model the server has loaded
    family: str = DEFINED.local_model["family"]
    reasoning_format: str = DEFINED.local_model["reasoning_format"]
    chat_template_kwargs: dict = field(default_factory=lambda: dict(DEFINED.local_model["chat_template_kwargs"]))
    max_output_tokens: int = DEFINED.local_model["max_output_tokens"]
    context_tokens: int = DEFINED.local_model["context_tokens"]
    reasoning_effort: str = DEFINED.local_model["reasoning_effort"]
    sampling: dict[str, int | float] = field(default_factory=lambda: dict(DEFINED.local_model["sampling"]))


@dataclass
class AgentsConfig:
    """``agents.yaml`` with the backend, the model and the number of sessions of this scan."""
    roles: dict[str, RoleConfig] = field(default_factory=lambda: {
        name: RoleConfig(agent.backend, agent.timeout, agent.max_turns) for name, agent in DEFINED.agents.items()})
    chat: ChatModelConfig = field(default_factory=ChatModelConfig)
    codex_daybreak: bool = False
    cost_limit: float = 0  # US dollars; 0: no limit
    price: dict = field(default_factory=dict)  # of the cloud model, from the price table; empty: unknown
    price_date: str = ""
    max_agents: int = DEFINED.max_agents["other"]


@dataclass
class Prebuilt:
    """A fuzz target that already exists, for the directed stage alone."""

    name: str
    binary: str
    asan_out: str  # host dir holding the ASan build (the binary + sidecars)
    coverage_out: str = ""  # host dir holding the coverage build
    source_dir: str = ""  # host /src/<project> tree the builds were made from
    harness_sources: tuple[str, ...] = ()
    corpus_dirs: tuple[str, ...] = ()
    description: str = ""
    entries: tuple[str, ...] = ()
    sanitizer: str = "address"
    build_recipe: str = ""  # exact generated build.sh, when available
    install_script: str = ""  # the install.sh that installed what the build needs, when there was one
    image: str = ""  # where it runs, when a saved run knows; otherwise see runner_image
    build_image: str = ""  # where it was built, if that is another image
    harness_root: str = ""  # optional common source root; preserved across continuation


# What depends on the resource profile, and what follows from the user's choices.


@dataclass
class HarnessConfig:
    parallelism: int = DEFINED.agents["harness"].parallel  # harnesses researched, written and tested at the same time
    smoke_parallelism: int = 10  # smoke fuzzes that run at the same time, each in its own container
    sanitizers: tuple[str, ...] = ("address",)  # builds a finished harness gets
    build_memory_mb: int = 8192
    build_cpus: float = 4.0


@dataclass
class DirectedConfig:
    duration_seconds: int = constants.SECONDS_PER_HARNESS
    parallelism: int = 10  # independent harness workers
    corpus_dirs: tuple[str, ...] = ()  # user-supplied seed directories
    mode: str = "directed"  # directed | baseline (fuzz only)
    # Which of the harness's builds to fuzz. The others are still produced (the
    # coverage one is needed for the function index), but only this one is run,
    # so asking for "undefined" here is what makes a UBSan run a UBSan run.
    sanitizer: str = "address"
    global_fork: int = 1
    rss_limit_mb: int = 2048
    fuzzer_memory_mb: int = 4096
    fuzzer_cpus: float = 2.0


@dataclass
class TriageConfig:
    memory_mb: int = 4096
    cpus: float = 2.0


@dataclass
class LimitsConfig:
    ws_memory_mb: int = 6144
    ws_cpus: float = 4.0
    ws_pids: int = 2048
    time_limit_seconds: int = 0  # 0: no limit for the whole run


@dataclass
class Task:
    name: str
    project: str
    resource_profile: str = "standard"
    parent_run_id: str = ""  # previous run whose builds/corpus this run continues
    parent_run_dir: str = ""  # saved run containing unfinished hypotheses
    builder_image: str = ""  # an image of the project (has /src and build.sh); empty: the build agent chooses the base
    runner_image: str = ""  # where prebuilt targets run; empty: builder_image, or the default image of the language
    language: str = ""  # required: one of LANGUAGES
    backend: str = ""  # required: one of BACKEND_CHOICES
    local_url: str = ""  # with the local backend: its API; empty is LOCAL_MODEL_URL
    local_model: str = ""  # with the local backend: which loaded model; empty is the only one
    api_url: str = ""  # with the api backend: its address; empty is CLOUD_API_URL
    api_model: str = ""  # with the api backend: the model
    cost_limit: float = 0  # with the api backend: US dollars this run may cost; 0 is no limit
    daybreak: bool = False  # request the account's approved Codex Daybreak access
    max_agents: int = 0  # agent sessions at the same time; 0 is the default of agents.yaml
    engine: str = "libfuzzer"
    output: str = ""  # run directory; default runs/<name>-<stamp>
    source_dir: str = ""  # a plain source tree
    repository_url: str = ""  # selected HTTPS Git repository, fetched into the run
    revision: str = ""  # branch, tag, or commit; empty selects the remote HEAD
    repository_submodules: dict[str, str] = field(default_factory=dict)  # explicitly selected path -> HTTPS URL
    stages: tuple[str, ...] = ("harness", "directed")
    lgs: list[dict] = field(default_factory=list)  # entries worth exploring, as written; see LG_FIELDS
    prebuilt: list[Prebuilt] = field(default_factory=list)
    max_lgs: int = constants.MAX_LGS  # the most new LGs lg_discovery chooses
    harness: HarnessConfig = field(default_factory=HarnessConfig)
    directed: DirectedConfig = field(default_factory=DirectedConfig)
    triage: TriageConfig = field(default_factory=TriageConfig)
    agents: AgentsConfig = field(default_factory=AgentsConfig)
    limits: LimitsConfig = field(default_factory=LimitsConfig)

    # -- loading ------------------------------------------------------------------

    @classmethod
    def from_dict(cls, data: dict) -> "Task":
        if not isinstance(data, dict):
            raise ConfigError("task must be a JSON object")
        data = dict(data)
        sub = {
            "harness": HarnessConfig, "directed": DirectedConfig, "triage": TriageConfig, "limits": LimitsConfig,
        }
        kw = {}
        for key, value in data.items():
            if key == "agents" or key not in {f.name for f in fields(cls)}:
                raise ConfigError(f"unknown task key {key!r}")
            if key in sub:
                kw[key] = _build(sub[key], value, key)
            elif key == "lgs":
                if value is not None and not isinstance(value, list):
                    raise ConfigError("lgs must be an array")
                kw[key] = [_lg(item, f"lgs[{i}]") for i, item in enumerate(value or [])]
            elif key == "prebuilt":
                if value is not None and not isinstance(value, list):
                    raise ConfigError("prebuilt must be an array")
                kw[key] = [_build(Prebuilt, p, "prebuilt[]") for p in value or []]
            elif key == "stages":
                if not isinstance(value, (list, tuple)):
                    raise ConfigError("stages must be an array")
                kw[key] = tuple(value)
            else:
                kw[key] = value
        try:
            task = cls(**kw)
        except TypeError as exc:
            raise ConfigError(f"invalid task: {exc}") from exc
        _validate_types(task)
        task._check_language()
        task._choose_backend()
        from fbv3.common.resources import apply
        apply(task)
        task.validate()
        return task

    def _check_language(self) -> None:
        if self.language not in LANGUAGES:
            problem = f"unknown language {self.language!r}" if self.language else "the language is missing"
            raise ConfigError(problem + ": add --language c, --language cpp (C++) or --language jvm (Java), "
                              "or set \"language\" in the task file")
        if self.language == "cpp":
            self.language = "c++"

    def _choose_backend(self) -> None:
        """Every agent runs on what the user picked and on nothing else."""
        if self.local_url or self.local_model:
            self.backend = self.backend or "local"
            if self.backend not in LOCAL_MODEL:
                raise ConfigError(f"--backend {self.backend} contradicts --local-url/--local-model; keep one of them")
        if self.api_url or self.api_model:
            self.backend = self.backend or "api"
            if self.backend != "api":
                raise ConfigError(f"--backend {self.backend} contradicts --api-url/--api-model; keep one of them")
        self.backend = backend_choice(self.backend) if self.backend else ""
        if self.backend not in BACKEND_CHOICES:
            problem = f"unknown backend {self.backend!r}" if self.backend else "the model to use is missing"
            raise ConfigError(problem + ": add --backend claude, --backend codex, --backend claude,codex (both) or "
                              "--backend local, --backend claude-local (Claude Code with a local model), --backend api (a cloud API), or set \"backend\" in the task file")
        if self.daybreak and "codex" not in self.backends_used():
            raise ConfigError(f"--daybreak is for Codex, but the backend is {self.backend}")
        if self.backend == "api" and not self.api_model:
            raise ConfigError("--backend api needs --api-model, the name of the model at that service")
        if self.cost_limit and self.backend != "api":
            raise ConfigError(f"--cost-limit only counts what a cloud API charges (--backend api), but the backend is {self.backend}")
        if self.cost_limit < 0:
            raise ConfigError("--cost-limit must be an amount in US dollars above 0")
        local = self.backend in LOCAL_MODEL
        for name, role in self.agents.roles.items():
            if "," not in self.backend:
                role.backend = self.backend
            role.timeout_s = DEFINED.agents[name].timeout * (DEFINED.local_timeout_factor if local else 1)
        self.agents.codex_daybreak = self.daybreak
        self.agents.cost_limit = self.cost_limit
        if self.backend == "api":
            self.agents.chat = ChatModelConfig(service="api", base_url=self.api_url or CLOUD_API_URL, model=self.api_model,
                                               **DEFINED.cloud_model)
        else:
            self.agents.chat.base_url = local_address(self.local_url or LOCAL_MODEL_URL)
            self.agents.chat.model = self.local_model
        self.agents.max_agents = self.max_agents or DEFINED.max_agents["local" if local else "other"]

    def validate(self) -> None:
        _validate_types(self)
        if not self.name or not self.project:
            raise ConfigError("name and project are required")
        for key in ("name", "project"):
            _path_component(getattr(self, key), key)
        for p in self.prebuilt:
            _path_component(p.name, "prebuilt[].name")
            _path_component(p.binary, "prebuilt[].binary")
            if p.sanitizer not in SANITIZERS:
                raise ConfigError("prebuilt sanitizer is unsupported")
        bad = [s for s in self.stages if s not in STAGES]
        if bad:
            raise ConfigError(f"unknown stages {bad}; known {STAGES}")
        self._check_language()
        if self.language in JAVA:
            if self.engine != "libfuzzer":
                raise ConfigError("--engine afl is for C/C++; Java targets are fuzzed with Jazzer")
            if self.directed.sanitizer != "address":
                raise ConfigError(f"--sanitizer {self.directed.sanitizer} is for C/C++; Java targets have no such build")
        if self.engine not in ENGINES:
            raise ConfigError(f"engine must be one of {ENGINES}")
        if self.repository_url:
            from fbv3.common.source import validate_repository
            validate_repository(self.repository_url, self.revision)
        elif self.revision:
            raise ConfigError("revision requires repository_url")
        if self.repository_submodules:
            from fbv3.common.source import validate_submodules
            if not self.repository_url or self.source_dir:
                raise ConfigError("repository_submodules requires an HTTPS repository checkout")
            validate_submodules(self.repository_submodules)
        if "threat_model_discovery" in self.stages and not (self.source_dir or self.repository_url or self.builder_image or any(p.source_dir for p in self.prebuilt)):
            raise ConfigError("the threat_model_discovery stage needs source_dir or builder_image")
        if "harness" in self.stages and not (self.source_dir or self.repository_url or self.builder_image):
            raise ConfigError("the harness stage needs source_dir, repository_url or builder_image")
        if "harness" in self.stages and not self.lgs and "threat_model_discovery" not in self.stages:
            raise ConfigError("the harness stage needs lgs, or the threat_model_discovery stage to find them")
        if "directed" in self.stages and not self.prebuilt and "harness" not in self.stages:
            raise ConfigError("the directed stage needs a fuzz target: the harness stage "
                              "to produce one, or prebuilt")
        for s in self.harness.sanitizers:
            if s not in SANITIZERS:
                raise ConfigError(f"harness.sanitizers: {s!r} not in {SANITIZERS}")
        if self.directed.sanitizer not in SANITIZERS:
            raise ConfigError(f"directed.sanitizer must be one of {SANITIZERS}")
        if "harness" in self.stages:
            if self.directed.sanitizer not in self.harness.sanitizers:
                raise ConfigError(
                    f"directed.sanitizer is {self.directed.sanitizer!r} but harness.sanitizers is "
                    f"{list(self.harness.sanitizers)}, so that build is never made; add it there")
        if self.directed.mode not in MODES:
            raise ConfigError(f"--mode must be one of {MODES}")
        if self.max_agents < 0 or self.agents.max_agents < 1:
            raise ConfigError("--max-agents must be at least 1")
        for name, value in (("max_lgs", self.max_lgs), *(
                (f"{section}.{name}", getattr(getattr(self, section), name)) for section, names in (
                    ("harness", ("parallelism", "smoke_parallelism", "build_memory_mb", "build_cpus")),
                    ("directed", ("duration_seconds", "parallelism", "rss_limit_mb", "fuzzer_memory_mb", "fuzzer_cpus")),
                    ("triage", ("memory_mb", "cpus")), ("limits", ("ws_memory_mb", "ws_cpus", "ws_pids"))) for name in names)):
            if value <= 0:
                raise ConfigError(f"{name} must be positive")
        if not 0 <= self.limits.time_limit_seconds <= TIMEOUT_MAX:
            raise ConfigError("the time limit is longer than this platform's timers allow")
        from fbv3.agent.chat_api import validate_url
        validate_url(self.agents.chat.base_url, self.agents.chat.service)
        if self.agents.chat.max_output_tokens < 1 or 0 != self.agents.chat.context_tokens < 1024:
            raise ConfigError("local model token limits must be positive (context at least 1024, or 0 for the server's)")
        if 0 != self.agents.chat.context_tokens <= self.agents.chat.max_output_tokens:
            raise ConfigError("local model: max_output_tokens must be below context_tokens")
        from fbv3.agent.dialects import validate_options
        validate_options(asdict(self.agents.chat))
        from fbv3.agent.chat_api import validate_sampling
        validate_sampling(self.agents.chat.sampling)
        names = [p.name for p in self.prebuilt]  # harness directories are made unique by threat_model_discovery
        if len(names) != len(set(names)):
            raise ConfigError(f"prebuilt names must be unique: {names}")

    def backends_used(self) -> set[str]:
        """The backends this task can launch: the ones the user picked."""
        return set(filter(None, self.backend.split(",")))

    def to_dict(self) -> dict:
        data = json.loads(json.dumps(asdict(self), default=list))
        del data["agents"]  # it follows from agents.yaml and the task's own backend fields
        return data


def local_address(url: str) -> str:
    """In the toolbox, "this machine" is the container; the user's model runs beside it."""
    if not os.environ.get("FBV3_HOST_WORKSPACE"):
        return url
    from urllib.parse import urlsplit
    parts = urlsplit(url)
    if parts.hostname not in ("localhost", "127.0.0.1", "::1"):
        return url
    return parts._replace(netloc=HOST_FROM_TOOLBOX + (f":{parts.port}" if parts.port else "")).geturl()


def backend_choice(value: str) -> str:
    """One spelling of what the user picked: ``codex, claude`` is ``claude,codex``."""
    return ",".join(sorted({part.strip() for part in value.split(",")}))


LG_FIELDS = ("name", "entry_functions", "core_functions", "description", "related_file_paths")


def _lg(value, where: str) -> dict:
    """A written LG: entry_functions is required, everything else may be left out."""
    if not isinstance(value, dict):
        raise ConfigError(f"{where} must be a JSON object")
    unknown = set(value) - set(LG_FIELDS)
    if unknown:
        raise ConfigError(f"{where}: unknown key(s) {sorted(unknown)}; an LG has {list(LG_FIELDS)}")
    def names(key, required):
        items = value.get(key, [])
        if not isinstance(items, list) or not all(isinstance(s, str) and s.strip() for s in items) or (required and not items):
            raise ConfigError(f"{where}.{key} must be a {'nonempty ' if required else ''}list of function names")
        return [s.strip() for s in items]
    entries = names("entry_functions", True)
    files = value.get("related_file_paths", {})
    if not isinstance(files, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in files.items()):
        raise ConfigError(f"{where}.related_file_paths must map paths to roles")
    for key in ("name", "description"):
        if not isinstance(value.get(key, ""), str):
            raise ConfigError(f"{where}.{key} must be a string")
    return {"name": value.get("name", "").strip() or " ".join(entries), "entry_functions": entries,
            "core_functions": names("core_functions", False), "description": value.get("description", "").strip(),
            "related_file_paths": files}


def _build(cls, value, where: str):
    if value is not None and not isinstance(value, dict):
        raise ConfigError(f"{where} must be a JSON object")
    value = dict(value or {})
    known = {f.name: f for f in fields(cls)}
    for key in value:
        if key not in known:
            raise ConfigError(f"{where}: unknown key {key!r}")
    for key, f in known.items():
        if key in value and isinstance(value[key], list) and "tuple" in str(f.type):
            value[key] = tuple(value[key])
    try:
        return cls(**value)
    except TypeError as exc:
        raise ConfigError(f"invalid {where}: {exc}") from exc


def _path_component(value: str, where: str) -> None:
    if not value or value in (".", "..") or any(c in value for c in ('/', '\\', '\0', ':')) or any(ord(c) < 32 for c in value):
        raise ConfigError(f"{where} must be a nonempty file-name component")


def _validate_types(value, path: str = "") -> None:
    """Reject wrong JSON types before they become filesystem or arithmetic errors."""
    for name, kind in get_type_hints(type(value)).items():
        item = getattr(value, name)
        where = f"{path}.{name}" if path else name
        origin, args = get_origin(kind), get_args(kind)
        if kind is float:
            try:
                good = type(item) in (int, float) and math.isfinite(item)
            except OverflowError:
                good = False
        elif kind in (int, bool, str):
            good = type(item) is kind
        elif origin in (list, tuple):
            good = isinstance(item, origin)
            if good:
                good = all(isinstance(part, args[0]) for part in item)
        elif origin is dict:
            good = isinstance(item, dict) and all(isinstance(k, args[0]) and isinstance(v, args[1]) for k, v in item.items())
        else:
            good = isinstance(item, kind)
        if not good:
            raise ConfigError(f"{where} has the wrong type (expected {kind})")
        if is_dataclass(item):
            _validate_types(item, where)
        elif isinstance(item, (list, tuple, dict)):
            values = item.items() if isinstance(item, dict) else enumerate(item)
            for key, child in values:
                if is_dataclass(child):
                    _validate_types(child, f"{where}.{key}")
