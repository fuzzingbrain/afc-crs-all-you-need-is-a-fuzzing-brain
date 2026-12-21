"""A FBv3 task: one JSON file describing the project, what to run and how.

    {
      "name": "zlib-compress2",
      "project": "zlib",
      "language": "c",
      "builder_image": "gcr.io/oss-fuzz/zlib-c1",
      "stages": ["harness", "directed"],
      "lgs": [{"entry_functions": ["compress2"], "description": "..."}],
      "harness": {"max_rounds": 4},
      "directed": {"duration_seconds": 1800},
      "agents": {"roles": {"poc": {"backend": "claude"}}}
    }

Stages:
  threat_model_discovery  the entries worth exploring: ``lgs`` as written, or
             lg_discovery picks them one agent session at a time
  harness    agentic harness generation (AGF): research -> write+build ->
             review against the harness principles -> fix, per target
  directed   directed seed generation (FBv2-lite): seed agent, fuzzers, LG
             mapper, VH finder/verifier, PoC, false-positive seeds

``prebuilt`` lists fuzz targets that already exist (the directed stage runs on
them without the harness stage).

Unknown keys are errors, so a typo cannot silently fall back to a default.
Native LGs share the run-wide agent session limit.
"""

from __future__ import annotations

import copy
import json
import math
import os
from dataclasses import asdict, dataclass, field, fields, is_dataclass
from pathlib import Path
from threading import TIMEOUT_MAX
from typing import get_args, get_origin, get_type_hints


def map_task_paths(data: dict, convert) -> dict:
    """Apply one path conversion consistently to every host-path task field."""
    if not isinstance(data, dict):
        raise ConfigError("task must be a JSON object")
    result = copy.deepcopy(data)

    def fields_in(section, scalars=(), arrays=()):
        if not isinstance(section, dict):
            return
        for key in scalars:
            if isinstance(section.get(key), str) and section[key]:
                section[key] = convert(section[key])
        for key in arrays:
            if isinstance(section.get(key), (list, tuple)):
                section[key] = [convert(value) if isinstance(value, str) and value else value for value in section[key]]

    fields_in(result, ("source_dir", "output", "parent_run_dir"))
    prebuilt_items = result.get("prebuilt")
    for prebuilt in prebuilt_items if isinstance(prebuilt_items, (list, tuple)) else []:
        fields_in(prebuilt, ("asan_out", "coverage_out", "source_dir", "build_recipe", "harness_root"), ("harness_sources", "corpus_dirs"))
    fields_in(result.get("directed"), arrays=("corpus_dirs",))
    fields_in(result.get("integrate"), ("initial_build",))
    fields_in(result.get("jvm"), ("initial_build", "initial_runtime"))
    fields_in(result.get("lg_discovery"), ("known_lgs",))
    fields_in(result.get("triage"), ("policy_dir", "security_proxy"))
    return result


def resolve_task_paths(data: dict, base: Path) -> dict:
    def convert(value):
        path = Path(value).expanduser()
        return str((path if path.is_absolute() else base / path).resolve())
    return map_task_paths(data, convert)

SUBSCRIPTION_BACKENDS = ("claude", "codex")
BACKENDS = (*SUBSCRIPTION_BACKENDS, "local")
ROLES = (
    "lg_discoverer",  # chooses one logic group per session
    "policy_analyst",  # extracts cited upstream contracts for human review
    "integrator",  # writes build.sh for a plain source tree
    "researcher", "harness", "reviewer",  # harness generation
    "seed", "mapper", "breaker", "finder", "verifier", "poc", "fp_seed",  # directed
    "triager",  # root cause, harness validity, production reproduction
    "crash_auditor",  # four-principles audit of the specific crash path
    "production_reviewer",  # independent review of the submitted reproduction
    "security_reviewer",  # attacker control, production impact, and feasibility
)
STAGES = ("policy", "threat_model_discovery", "integrate", "harness", "directed")
SANITIZERS = ("address", "memory", "undefined")
ENGINES = ("libfuzzer", "afl")
LANGUAGES = ("auto", "c", "c++", "java", "jvm")


class ConfigError(ValueError):
    pass


@dataclass
class RoleConfig:
    backend: str = "claude"
    model: str = ""  # empty: the CLI's default for the plan
    timeout_s: int = 900
    max_turns: int = 60


def _default_roles() -> dict[str, RoleConfig]:
    # The ChatGPT plan's content filter refuses the roles that reproduce or
    # trigger a bug (verifier, PoC, the frontier "breaker", fp seeds) -- AGF's
    # directed_seed measured this -- so those default to Claude; the analysis
    # roles default to Codex. Any role falls back to the other backend on a
    # rate limit or startup error when ``agents.fallback`` is on.
    #
    # The seed role is on Claude because codex lost it in three runs for three
    # to a service-side gate that is neither a content flag nor a rate limit.
    # That gate turned out NOT to be role-specific, though: a later run lost
    # its mapper to the same message while the researcher had succeeded on
    # codex minutes earlier in that very run. It is intermittent, and the
    # failover in AgentPool -- a session that dies before its first turn moves
    # to the other backend -- is what actually handles it. This default only
    # saves the seed role one wasted attempt.
    return {
        "lg_discoverer": RoleConfig("codex", timeout_s=600, max_turns=60),
        "policy_analyst": RoleConfig("codex", timeout_s=900, max_turns=60),
        "integrator": RoleConfig("claude", timeout_s=3600, max_turns=120),
        "researcher": RoleConfig("codex", timeout_s=1200, max_turns=60),
        "harness": RoleConfig("claude", timeout_s=1800, max_turns=80),
        "reviewer": RoleConfig("claude", timeout_s=1500, max_turns=60),
        "seed": RoleConfig("claude", timeout_s=900, max_turns=40),
        "mapper": RoleConfig("codex", timeout_s=1200, max_turns=60),
        "breaker": RoleConfig("claude", timeout_s=1200, max_turns=60),
        "finder": RoleConfig("codex", timeout_s=900, max_turns=40),
        "verifier": RoleConfig("claude", timeout_s=1200, max_turns=60),
        "poc": RoleConfig("claude", timeout_s=1500, max_turns=80),
        "fp_seed": RoleConfig("claude", timeout_s=900, max_turns=40),
        "triager": RoleConfig("claude", timeout_s=1200, max_turns=80),
        "crash_auditor": RoleConfig("claude", timeout_s=900, max_turns=50),
        "production_reviewer": RoleConfig("claude", timeout_s=900, max_turns=50),
        "security_reviewer": RoleConfig("claude", timeout_s=900, max_turns=50),
    }


@dataclass
class LocalModelConfig:
    base_url: str = field(default_factory=lambda: os.environ.get("FBV3_LOCAL_URL", "http://127.0.0.1:8080/v1"))
    model: str = field(default_factory=lambda: os.environ.get("FBV3_LOCAL_MODEL", ""))
    family: str = "auto"
    reasoning_format: str = "auto"
    chat_template_kwargs: dict = field(default_factory=dict)
    max_output_tokens: int = 4096
    context_tokens: int = 16384
    reasoning_effort: str = "low"
    sampling: dict[str, int | float] = field(default_factory=dict)
    concurrency: int = 1  # maximum concurrent local agent sessions; 0 disables the pool limit


@dataclass
class AgentsConfig:
    codex_daybreak: bool = False  # request the account's approved Codex Daybreak access
    fallback: bool = True  # retry on the other backend on rate limit / startup error
    alternate: tuple[str, ...] = ()  # roles that alternate claude/codex per session
    rate_limit_backoff_s: int = 300  # first wait when every backend is rate limited
    rate_limit_backoff_max_s: int = 3600
    role_failure_backoff_s: int = 300  # prefer another backend after an immediate role failure
    roles: dict[str, RoleConfig] = field(default_factory=_default_roles)
    local: LocalModelConfig = field(default_factory=LocalModelConfig)


@dataclass
class Target:
    """One harness to generate: an API entry point (or a logic group of them)."""

    function: str
    description: str = ""
    entries: tuple[str, ...] = ()  # more entry points of the same logic group
    overlay: str = ""  # existing build-target source to replace (/src/...); agent picks if empty
    binary: str = ""  # the fuzz target that source builds; derived when empty
    name: str = ""  # slug; derived from function when empty

    def slug(self) -> str:
        import re

        base = self.name or self.function
        return re.sub(r"[^A-Za-z0-9_.-]+", "_", base).strip("_")[:60] or "target"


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
    engine: str = "libfuzzer"
    sanitizer: str = "address"
    build_recipe: str = ""  # exact generated build.sh, when available
    harness_root: str = ""  # optional common source root; preserved across continuation


@dataclass
class IntegrateConfig:
    """Teaching a plain source tree to build a fuzz target.

    The agent writes ``build.sh`` (reusing the project's own OSS-Fuzz
    integration when the tree has one) and the first harness; ``compile`` in
    the base image runs it, which is what supplies the sanitizer flags and the
    fuzzing engine.
    """

    base_image: str = "gcr.io/oss-fuzz-base/base-builder:ubuntu-24-04"
    initial_build: str = ""  # saved build-attempt JSON to recompile and re-audit
    max_rounds: int = 4
    # Coverage guards per function. Instrumented projects measure ~19-20; a
    # build that instrumented only the harness collapses below one.
    min_guards_per_function: float = 3.0
    allow_network: bool = False  # a build that fetches dependencies is not reproducible
    build_timeout_s: int = 3600
    build_memory_mb: int = 8192
    build_cpus: float = 4.0


@dataclass
class ThreatModelDiscoveryConfig:
    method: str = "lg_discovery"  # how the entries worth exploring are found; lg_discovery is the only one


@dataclass
class LgDiscoveryConfig:
    max_lgs: int = 2  # n: the most new LGs one run chooses
    timeout_s: int = 300  # each round's session window
    known_lgs: str = ""  # instead of the project cache: an lgs.jsonl, a run's lgs.json or an AGF JSONL


@dataclass
class HarnessConfig:
    max_per_build: int = 8
    max_build_retries: int = 5
    parallelism: int = 10  # targets whose harnesses are researched and written at the same time
    smoke_parallelism: int = 10  # smoke fuzzes that run at the same time, each in its own container
    smoke_memory_mb: int = 0  # total memory the running smokes may be capped at; 0: half of what the host can give
    max_rounds: int = 5  # generate -> review rounds per target
    research: bool = True  # API research before generation
    review: bool = True  # agentic review against the principles
    sanitizers: tuple[str, ...] = ("address",)  # builds a finished harness gets
    smoke_seconds: int = 180  # fuzz run used by the reachability gate
    min_edges: int = 20  # below this the harness is "dead" (P4)
    min_exec_s: int = 10  # at or below this the harness is "slow"
    build_timeout_s: int = 1800
    build_memory_mb: int = 8192
    build_cpus: float = 4.0


@dataclass
class DirectedConfig:
    duration_seconds: int = 1800
    lg_parallelism: int = 10  # independent native LG workers
    lg_stagnation_s: int = 900  # hand off after measured stagnation, 0 disables
    reuse_completed_analysis: bool = True  # unchanged resumed binaries only
    planning_mode: str = "auto"  # auto | model | coverage
    corpus_dirs: tuple[str, ...] = ()  # user-supplied seed directories
    mode: str = "directed"  # directed | legacy (seed agent + fuzz) | baseline (fuzz only)
    # Which of the harness's builds to fuzz. The others are still produced (the
    # coverage one is needed for the function index), but only this one is run,
    # so asking for "undefined" here is what makes a UBSan run a UBSan run.
    sanitizer: str = "address"
    phase1_max_functions: int = 12
    max_functions: int = 0  # 0: no limit
    compare_baseline: bool = False  # share this stage between independent baseline and directed runs
    coverage_interval_s: int = 180
    context_guidance: bool = False  # opt-in runtime seed/condition/mutator cooperation
    context_wall_share: float = 0.1  # target fraction of directed wall time used by the extra worker
    context_interval_s: int = 15
    context_slice_s: int = 45
    context_seed_batch: int = 2
    context_mutator_batch: int = 4
    # Seconds the stage may overrun its duration to finish a hypothesis it has
    # already raised. Zero, because the duration is the user's number: a 30 min
    # stage once extended itself twice, by 330s and 430s, without being asked.
    grace_seconds: int = 0
    verify_threshold: float = 0.3
    poc_threshold: float = 0.5
    max_poc_attempts: int = 2
    breaker: bool = True
    breaker_max_rounds: int = 0  # 0: until the deadline
    breaker_stagnant_rounds: int = 2  # pause after this many measured no-gain pushes; 0 disables
    breaker_finder_interval: int = 12  # completed analyses between bounded plateau exploration; 0 disables
    breaker_slice_s: int = 120  # agent-session ceiling when exploration interrupts a nonempty finder queue
    # Concurrent sessions per role, per LG.
    finder_slots: int = 1
    verifier_slots: int = 1
    poc_slots: int = 1
    fp_seed_slots: int = 1
    # Fuzzers.
    global_fork: int = 1
    rss_limit_mb: int = 2048
    per_input_timeout_s: int = 25
    libfuzzer_max_len: int = 0  # 0: automatically include initial and later corpus inputs
    fuzzer_memory_mb: int = 4096
    fuzzer_cpus: float = 2.0
    stop_on_crashes: int = 0  # stop once this many distinct crashes are found (0: never)


@dataclass
class TriageConfig:
    enabled: bool = True
    reserve_seconds: int = 600  # replay, production, and security review share (0: disabled)
    max_rounds: int = 3
    replay_attempts: int = 3
    reuse_completed_replays: bool = True  # identical JVM continuations only
    reproduce_timeout_s: int = 600
    memory_mb: int = 4096
    cpus: float = 2.0
    discoverer: str = ""
    policy_dir: str = ""
    security_proxy: str = ""
    upstream_lookup: bool = True
    upstream_cache_seconds: int = 300
    upstream_lookup_limit: int = 5
    allow_image_change: bool = False  # retriage with an explicitly accepted replacement image


@dataclass
class LimitsConfig:
    ws_memory_mb: int = 6144
    ws_cpus: float = 4.0
    ws_pids: int = 2048
    wall_time_seconds: int = 0  # 0: no whole-run deadline


@dataclass
class JvmConfig:
    image: str = "fbv3-jazzer:0.30.0-fbv3-coverage2-faults1-unsafe1-legacy1-utf8"
    build_image: str = ""  # optional existing image with the project's required JDK/build tools
    initial_build: str = ""
    initial_runtime: str = ""
    reuse_completed_review: bool = True  # identical runtime, implementation and reviewed contract only
    review_history_limit: int = 32  # checked ancestors; keep long continuation chains bounded
    max_crashes: int = 20


@dataclass
class Task:
    name: str
    project: str
    resource_profile: str = "standard"
    parent_run_id: str = ""  # previous run whose builds/corpus this run continues
    parent_run_dir: str = ""  # saved run containing unfinished hypotheses
    builder_image: str = ""  # OSS-Fuzz project image (has /src and build.sh)
    runner_image: str = "gcr.io/oss-fuzz-base/base-runner:latest"
    language: str = "c"
    engine: str = "libfuzzer"
    output: str = ""  # run directory; default runs/<name>-<stamp>
    source_dir: str = ""  # a plain source tree, for the integrate stage
    repository_url: str = ""  # selected HTTPS Git repository, fetched into the run
    revision: str = ""  # branch, tag, or commit; empty selects the remote HEAD
    repository_submodules: dict[str, str] = field(default_factory=dict)  # explicitly selected path -> HTTPS URL
    stages: tuple[str, ...] = ("harness", "directed")
    lgs: list[dict] = field(default_factory=list)  # entries worth exploring, as written; see LG_FIELDS
    prebuilt: list[Prebuilt] = field(default_factory=list)
    integrate: IntegrateConfig = field(default_factory=IntegrateConfig)
    jvm: JvmConfig = field(default_factory=JvmConfig)
    threat_model_discovery: ThreatModelDiscoveryConfig = field(default_factory=ThreatModelDiscoveryConfig)
    lg_discovery: LgDiscoveryConfig = field(default_factory=LgDiscoveryConfig)
    harness: HarnessConfig = field(default_factory=HarnessConfig)
    directed: DirectedConfig = field(default_factory=DirectedConfig)
    triage: TriageConfig = field(default_factory=TriageConfig)
    agents: AgentsConfig = field(default_factory=AgentsConfig)
    limits: LimitsConfig = field(default_factory=LimitsConfig)

    # -- loading ------------------------------------------------------------------

    @classmethod
    def load(cls, path: str | Path) -> "Task":
        path = Path(path).resolve()
        data = json.loads(path.read_text())
        return cls.from_dict(resolve_task_paths(data, path.parent))

    @classmethod
    def from_dict(cls, data: dict) -> "Task":
        if not isinstance(data, dict):
            raise ConfigError("task must be a JSON object")
        data = dict(data)
        sub = {
            "integrate": IntegrateConfig, "jvm": JvmConfig, "threat_model_discovery": ThreatModelDiscoveryConfig,
            "lg_discovery": LgDiscoveryConfig, "harness": HarnessConfig,
            "directed": DirectedConfig, "triage": TriageConfig, "limits": LimitsConfig,
        }
        kw = {}
        for key, value in data.items():
            if key not in {f.name for f in fields(cls)}:
                raise ConfigError(f"unknown task key {key!r}")
            if key in sub:
                kw[key] = _build(sub[key], value, key)
            elif key == "agents":
                kw[key] = _agents(value)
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
        from fbv3.resources import apply
        apply(task)
        task.validate()
        return task

    def validate(self) -> None:
        _validate_types(self)
        if not self.name or not self.project:
            raise ConfigError("name and project are required")
        for key in ("name", "project"):
            _path_component(getattr(self, key), key)
        for p in self.prebuilt:
            _path_component(p.name, "prebuilt[].name")
            _path_component(p.binary, "prebuilt[].binary")
            if p.engine not in ENGINES or p.sanitizer not in SANITIZERS:
                raise ConfigError("prebuilt engine or sanitizer is unsupported")
        bad = [s for s in self.stages if s not in STAGES]
        if bad:
            raise ConfigError(f"unknown stages {bad}; known {STAGES}")
        if self.language not in LANGUAGES:
            raise ConfigError(f"language must be one of {LANGUAGES}")
        if self.directed.compare_baseline and self.language in ("java", "jvm"):
            raise ConfigError("directed.compare_baseline currently supports native C/C++ targets only")
        if self.language in ("java", "jvm") and self.engine != "libfuzzer":
            raise ConfigError("Jazzer uses libfuzzer; JVM targets do not support AFL")
        if self.jvm.max_crashes < 1:
            raise ConfigError("jvm.max_crashes must be positive")
        if not 1 <= self.jvm.review_history_limit <= 128:
            raise ConfigError("jvm.review_history_limit must be between 1 and 128")
        if self.engine not in ENGINES:
            raise ConfigError(f"engine must be one of {ENGINES}")
        if self.repository_url:
            from fbv3.source import validate_repository
            validate_repository(self.repository_url, self.revision)
        elif self.revision:
            raise ConfigError("revision requires repository_url")
        if self.repository_submodules:
            from fbv3.source import validate_submodules
            if not self.repository_url or self.source_dir:
                raise ConfigError("repository_submodules requires an HTTPS repository checkout")
            validate_submodules(self.repository_submodules)
        if "integrate" in self.stages and not (self.source_dir or self.repository_url):
            raise ConfigError("the integrate stage needs source_dir or repository_url")
        if {"policy", "threat_model_discovery"} & set(self.stages) and not (self.source_dir or self.repository_url or self.builder_image or any(p.source_dir for p in self.prebuilt)):
            raise ConfigError("the policy/threat_model_discovery stage needs source_dir or builder_image")
        if "harness" in self.stages and not self.builder_image and "integrate" not in self.stages:
            raise ConfigError("the harness stage needs builder_image (an OSS-Fuzz project image), "
                              "or the integrate stage to build the tree")
        if {"integrate", "harness"} & set(self.stages) and not self.lgs and "threat_model_discovery" not in self.stages:
            raise ConfigError("the integrate and harness stages need lgs, or the threat_model_discovery stage to find them")
        if self.threat_model_discovery.method != "lg_discovery":
            raise ConfigError("threat_model_discovery.method must be lg_discovery")
        if "directed" in self.stages and not self.prebuilt and not (
                {"harness", "integrate"} & set(self.stages)):
            raise ConfigError("the directed stage needs a fuzz target: the integrate or harness stage "
                              "to produce one, or prebuilt")
        if self.harness.max_per_build < 1 or self.harness.max_build_retries < 0:
            raise ConfigError("harness.max_per_build must be positive and max_build_retries nonnegative")
        for s in self.harness.sanitizers:
            if s not in SANITIZERS:
                raise ConfigError(f"harness.sanitizers: {s!r} not in {SANITIZERS}")
        if self.directed.sanitizer not in SANITIZERS:
            raise ConfigError(f"directed.sanitizer must be one of {SANITIZERS}")
        if "harness" in self.stages or "integrate" in self.stages:
            if self.directed.sanitizer not in self.harness.sanitizers:
                raise ConfigError(
                    f"directed.sanitizer is {self.directed.sanitizer!r} but harness.sanitizers is "
                    f"{list(self.harness.sanitizers)}, so that build is never made; add it there")
        if self.directed.mode not in ("directed", "legacy", "baseline"):
            raise ConfigError("directed.mode must be directed, legacy or baseline")
        if self.directed.planning_mode not in ("auto", "model", "coverage"):
            raise ConfigError("directed.planning_mode must be auto, model or coverage")
        if self.directed.duration_seconds <= 0:
            raise ConfigError("directed.duration_seconds must be positive")
        if not 0 < self.directed.context_wall_share <= 1:
            raise ConfigError("directed.context_wall_share must be greater than 0 and at most 1")
        for section, names in (("integrate", ("max_rounds", "build_timeout_s", "build_memory_mb", "build_cpus")),
            ("lg_discovery", ("max_lgs", "timeout_s")),
            ("harness", ("max_rounds", "parallelism", "smoke_parallelism", "build_timeout_s", "build_memory_mb", "build_cpus")),
            ("directed", ("lg_parallelism", "coverage_interval_s", "context_interval_s", "context_slice_s", "context_seed_batch", "context_mutator_batch",
                          "rss_limit_mb", "per_input_timeout_s", "fuzzer_memory_mb", "fuzzer_cpus")),
            ("limits", ("ws_memory_mb", "ws_cpus", "ws_pids"))):
            for name in names:
                if getattr(getattr(self, section), name) <= 0:
                    raise ConfigError(f"{section}.{name} must be positive")
        for name in ("lg_stagnation_s", "phase1_max_functions", "max_functions", "grace_seconds", "max_poc_attempts",
                     "breaker_max_rounds", "breaker_stagnant_rounds", "breaker_finder_interval", "breaker_slice_s", "finder_slots", "verifier_slots", "poc_slots", "fp_seed_slots",
                     "global_fork", "stop_on_crashes", "libfuzzer_max_len"):
            if getattr(self.directed, name) < 0:
                raise ConfigError(f"directed.{name} must be nonnegative")
        if self.directed.libfuzzer_max_len > 2147483647:
            raise ConfigError("directed.libfuzzer_max_len exceeds libFuzzer's integer limit")
        for name in ("verify_threshold", "poc_threshold"):
            if not 0 <= getattr(self.directed, name) <= 1:
                raise ConfigError(f"directed.{name} must be between 0 and 1")
        if self.triage.max_rounds < 1 or self.triage.reproduce_timeout_s <= 0 or self.triage.memory_mb <= 0 or self.triage.cpus <= 0:
            raise ConfigError("triage time and resource limits must be positive")
        for section, memory, cpus in (("integrate", "build_memory_mb", "build_cpus"),
            ("harness", "build_memory_mb", "build_cpus"), ("directed", "fuzzer_memory_mb", "fuzzer_cpus"),
            ("triage", "memory_mb", "cpus"), ("limits", "ws_memory_mb", "ws_cpus")):
            item = getattr(self, section)
            if getattr(item, memory) < 6 or getattr(item, cpus) < 0.01:
                raise ConfigError(f"{section} Docker limits require at least 6 MiB and 0.01 CPU")
        if self.triage.replay_attempts < 2:
            raise ConfigError("triage.replay_attempts must be at least 2")
        if self.triage.reserve_seconds < 0:
            raise ConfigError("triage.reserve_seconds must be nonnegative")
        if self.triage.upstream_cache_seconds < 0:
            raise ConfigError("triage.upstream_cache_seconds must be nonnegative")
        if not 1 <= self.triage.upstream_lookup_limit <= 20:
            raise ConfigError("triage.upstream_lookup_limit must be between 1 and 20")
        if not 0 <= self.limits.wall_time_seconds <= TIMEOUT_MAX:
            raise ConfigError("limits.wall_time_seconds must be a nonnegative integer within the platform timer limit")
        from fbv3.runtime.local_api import validate_url
        validate_url(self.agents.local.base_url)
        if self.agents.local.concurrency < 0:
            raise ConfigError("agents.local.concurrency must be nonnegative (0 means unlimited)")
        if self.agents.local.max_output_tokens < 1 or self.agents.local.context_tokens < 1024:
            raise ConfigError("local model token limits must be positive (context at least 1024)")
        if self.agents.local.max_output_tokens >= self.agents.local.context_tokens:
            raise ConfigError("agents.local.max_output_tokens must be below context_tokens")
        from fbv3.runtime.local_models import validate_options
        validate_options(asdict(self.agents.local))
        from fbv3.runtime.local_api import validate_sampling
        validate_sampling(self.agents.local.sampling)
        if any(rc.backend == "local" for rc in self.agents.roles.values()) and self.agents.alternate:
            raise ConfigError("local model roles cannot alternate with subscription backends")
        if self.agents.rate_limit_backoff_s <= 0 or self.agents.rate_limit_backoff_max_s < self.agents.rate_limit_backoff_s:
            raise ConfigError("agent rate-limit backoffs must be positive and ordered")
        if self.agents.role_failure_backoff_s < 0:
            raise ConfigError("agents.role_failure_backoff_s must be nonnegative")
        for role, rc in self.agents.roles.items():
            if rc.timeout_s <= 0 or rc.max_turns <= 0:
                raise ConfigError(f"agents.roles.{role} time and turn limits must be positive")
            if rc.backend not in BACKENDS:
                raise ConfigError(f"agents.roles.{role}.backend must be one of {BACKENDS}")
        for role in self.agents.alternate:
            if role not in ROLES:
                raise ConfigError(f"agents.alternate: unknown role {role!r}")
        names = [p.name for p in self.prebuilt]  # LG directories are made unique by threat_model_discovery
        if len(names) != len(set(names)):
            raise ConfigError(f"prebuilt names must be unique: {names}")

    def backends_used(self) -> set[str]:
        """The backends this task can launch (both, when fallback is on)."""
        used = {rc.backend for rc in self.agents.roles.values()}
        if self.agents.alternate or (self.agents.fallback and used & set(SUBSCRIPTION_BACKENDS)):
            used.update(SUBSCRIPTION_BACKENDS)
        return used

    def to_dict(self) -> dict:
        return json.loads(json.dumps(asdict(self), default=list))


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


def _agents(value) -> AgentsConfig:
    if value is not None and not isinstance(value, dict):
        raise ConfigError("agents must be a JSON object")
    value = dict(value or {})
    cfg = AgentsConfig()
    for key, v in value.items():
        if key == "roles":
            if v is not None and not isinstance(v, dict):
                raise ConfigError("agents.roles must be a JSON object")
            for role, opts in (v or {}).items():
                if opts is not None and not isinstance(opts, dict):
                    raise ConfigError(f"agents.roles.{role} must be a JSON object")
                if role not in ROLES:
                    raise ConfigError(f"agents.roles: unknown role {role!r}; known {ROLES}")
                rc = cfg.roles[role]
                for rk, rv in (opts or {}).items():
                    if rk not in {f.name for f in fields(RoleConfig)}:
                        raise ConfigError(f"agents.roles.{role}: unknown key {rk!r}")
                    setattr(rc, rk, rv)
        elif key == "local":
            cfg.local = _build(LocalModelConfig, v, "agents.local")
        elif key in {f.name for f in fields(AgentsConfig)}:
            if key == "alternate" and not isinstance(v, (list, tuple)):
                raise ConfigError("agents.alternate must be an array")
            setattr(cfg, key, tuple(v) if key == "alternate" else v)
        else:
            raise ConfigError(f"agents: unknown key {key!r}")
    return cfg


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
