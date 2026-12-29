"""What a user may choose for a scan: the options of ``fbv3 scan`` and the keys of a task file.

Both have the same names and meaning; an option on the command line wins over
the file. Everything else is fixed in ``constants.py`` and ``agents.yaml``.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

from fbv3.common import constants, time_limit
from fbv3.common.config import ConfigError, ENGINES, MODES, SANITIZERS, STAGES, Task
from fbv3.llm.routing import LOCAL_MODEL

TEXT, LIST, NUMBER, FLAG, TIME, LGS, MONEY = "text", "list", "number", "flag", "time", "lgs", "money"
SETTINGS = {
    # the project
    "source": TEXT, "project": TEXT, "language": TEXT, "revision": TEXT, "submodule": LIST, "image": TEXT,
    # what to fuzz
    "lg_entry": LIST, "lgs": LGS, "max_lgs": NUMBER, "corpus": LIST,
    # a fuzz target that exists already
    "prebuilt": TEXT, "binary": TEXT, "coverage_build": TEXT, "harness": LIST, "src": TEXT, "runner_image": TEXT,
    # how much
    "time_limit": TIME, "cost_limit": MONEY, "stage": LIST, "mode": TEXT, "sanitizer": TEXT, "engine": TEXT, "profile": TEXT,
    # the model
    "backend": TEXT, "local_url": TEXT, "local_model": TEXT, "api_model": TEXT,
    "daybreak": FLAG, "max_agents": NUMBER,
    "output": TEXT,
}
PATHS = ("source", "prebuilt", "coverage_build", "harness", "src", "corpus", "output")
ONLY_WITH_PREBUILT = ("binary", "coverage_build", "harness", "src", "runner_image")
MODEL = ("backend", "local_url", "local_model", "api_model", "cost_limit", "daybreak")


def option(name: str) -> str:
    return "the source" if name == "source" else "--" + name.replace("_", "-") if name != "lgs" else "\"lgs\""


def read_file(path: Path) -> dict:
    """The settings in a task file; its relative paths start at the file."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ConfigError(f"cannot read task file {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError("the task file must contain a JSON object")
    if unknown := sorted(set(data) - set(SETTINGS)):
        raise ConfigError(f"{path.name}: unknown key(s) {', '.join(unknown)}; a task file has the options of "
                          f"`fbv3 scan`: {', '.join(SETTINGS)}")
    host = os.environ.get("FBV3_HOST_WORKSPACE", "")

    def located(value):
        if isinstance(value, list):
            return [located(item) for item in value]
        if not isinstance(value, str) or not value or value.startswith("https://"):
            return value
        if host:
            from fbv3.container_cli import file_path
            return file_path(value, host, path.parent)
        given = Path(value).expanduser()
        return str((given if given.is_absolute() else path.parent / given).resolve())
    return {key: located(value) if key in PATHS else value for key, value in data.items()}


def choose_model(settings: dict, picked: dict) -> None:
    """The model picked on the command line replaces the one a task file or a saved run names."""
    picked = {key: picked[key] for key in (*MODEL, "max_agents") if picked.get(key)}
    here = settings.get("backend") if settings.get("backend") in LOCAL_MODEL else "local"
    backend = picked.get("backend") or (here if picked.get("local_url") or picked.get("local_model") else
                                        "api" if picked.get("api_model") else "")
    if backend:
        if backend not in LOCAL_MODEL:
            settings.pop("local_url", None)
            settings.pop("local_model", None)
        if backend != "api":
            for key in ("api_model", "cost_limit"):
                settings.pop(key, None)
        openai = backend == "api" and (picked.get("api_model") or settings.get("api_model") or "").startswith("gpt-")
        if "codex" not in backend and not openai:
            settings.pop("daybreak", None)
        picked["backend"] = backend
    settings.update(picked)


def _checked(settings: dict) -> dict:
    kinds = {TEXT: (str, "a text"), LIST: (list, "a list of texts"), NUMBER: (int, "a whole number above 0"),
             FLAG: (bool, "true or false"), TIME: ((str, int), "a time such as 20m"), LGS: (list, "a list of LGs"),
             MONEY: ((int, float), "an amount in US dollars above 0")}
    result = {}
    for key, value in settings.items():
        kind = SETTINGS[key]
        if value is None or value == [] or value == "" or value is False:
            continue
        expected, text = kinds[kind]
        good = isinstance(value, expected) and not (kind == NUMBER and (isinstance(value, bool) or value < 1))
        good = good and not (kind == MONEY and (isinstance(value, bool) or not 0 < value < float("inf")))
        if not good or (kind == LIST and not all(isinstance(item, str) and item for item in value)):
            raise ConfigError(f"{option(key)} must be {text}, not {value!r}")
        result[key] = value
    for key, choices in (("mode", MODES), ("sanitizer", SANITIZERS), ("engine", ENGINES)):
        if key in result and result[key] not in choices:
            raise ConfigError(f"{option(key)} must be one of {', '.join(choices)}")
    if bad := [stage for stage in result.get("stage", ()) if stage not in STAGES]:
        raise ConfigError(f"unknown stage {', '.join(bad)}; the stages are {', '.join(STAGES)}")
    return result


def _contradictions(s: dict, stages: list[str]) -> None:
    def needs(names, condition: bool, reason: str) -> None:
        if not condition and (given := [name for name in names if name in s]):
            raise ConfigError(f"{', '.join(map(option, given))}: {reason}")

    remote = s.get("source", "").startswith("https://")
    needs(ONLY_WITH_PREBUILT, "prebuilt" in s, "only for a fuzz target that exists already; add --prebuilt DIR")
    needs(("revision", "submodule"), remote, "only when the source is an HTTPS Git repository")
    if "prebuilt" in s:
        needs(("source",), False, "--prebuilt works on a target that is already built; give its source with --src")
        needs(("lg_entry", "lgs", "max_lgs"), False, "--prebuilt has its harness already, so no LG is explored")
        if "binary" not in s:
            raise ConfigError("--prebuilt needs --binary, the file name of the fuzz target")
        if set(stages) != {"directed"}:
            raise ConfigError("--prebuilt has its harness already; it runs the directed stage only")
    elif "source" not in s and "image" not in s:
        raise ConfigError("nothing to scan: give a source directory or an HTTPS repository, --image, or --prebuilt")
    if "max_lgs" in s and ("lg_entry" in s or "lgs" in s):
        raise ConfigError("--max-lgs limits the LGs FBv3 chooses, but the LGs are written already; keep one of them")
    needs(("corpus", "mode"), "directed" in stages, "only for the directed stage, which --stage leaves out")


def _submodules(values: list[str]) -> dict[str, str]:
    selected = {}
    for value in values:
        path, separator, url = value.partition("=")
        if not separator or not path or not url:
            raise ConfigError("--submodule expects PATH=HTTPS_URL")
        if selected.setdefault(path, url) != url:
            raise ConfigError(f"conflicting repositories for submodule {path}")
    return selected


def _project(s: dict) -> str:
    if "project" in s:
        return s["project"]
    source = s.get("source") or s.get("src") or ""
    if source.startswith("https://"):
        from urllib.parse import urlsplit
        return urlsplit(source).path.rstrip("/").rsplit("/", 1)[-1].removesuffix(".git")
    if source:
        return Path(source).name
    raise ConfigError("--project is required when there is no source to take the name from")


def task(settings: dict) -> Task:
    """The checked Task of these settings; contradictions and options without effect are errors."""
    s = _checked(settings)
    stages = list(dict.fromkeys(s["stage"])) if "stage" in s else ["directed"] if "prebuilt" in s else list(STAGES)
    _contradictions(s, stages)
    project = _project(s)
    lgs = [*s.get("lgs", ()), *({"entry_functions": [name]} for name in s.get("lg_entry", ()))]
    sanitizer = s.get("sanitizer", "address")
    data = {"name": project, "project": project, "stages": stages, "lgs": lgs,
            **{key: s[key] for key in ("language", "revision", "runner_image", "engine", "max_lgs", "output",
                                       *MODEL, "max_agents") if key in s},
            "harness": {"sanitizers": list(dict.fromkeys(("address", sanitizer)))},
            "directed": {"sanitizer": sanitizer, "mode": s.get("mode", "directed"), "corpus_dirs": s.get("corpus", [])}}
    if "source" in s:
        data["repository_url" if s["source"].startswith("https://") else "source_dir"] = s["source"]
    if "submodule" in s:
        data["repository_submodules"] = _submodules(s["submodule"])
    if "image" in s:
        data["builder_image"] = s["image"]
    if "prebuilt" in s:
        name = Path(s["binary"]).name
        data["prebuilt"] = [{"name": name, "binary": name, "asan_out": s["prebuilt"], "sanitizer": sanitizer,
                             "coverage_out": s.get("coverage_build", ""), "source_dir": s.get("src", ""),
                             "harness_sources": s.get("harness", [])}]
    limit_time(data, time_limit.seconds(s["time_limit"], "--time-limit") if "time_limit" in s else 0)
    from fbv3.common.resources import selected
    data["resource_profile"] = selected(s.get("profile") or os.environ.get("FBV3_RESOURCE_PROFILE", "auto"))
    return Task.from_dict(data)


def limit_time(data: dict, seconds: int) -> None:
    """With a time limit, directed work uses what the other stages leave; without one, each harness gets its share."""
    data.setdefault("limits", {})["time_limit_seconds"] = seconds
    data.setdefault("directed", {})["duration_seconds"] = seconds or constants.SECONDS_PER_HARNESS


def final(task: Task) -> dict:
    """The settings a checked Task runs with, as a task file would write them."""
    prebuilt = task.prebuilt[0] if task.prebuilt else None
    value = {
        "source": task.repository_url or task.source_dir, "project": task.project, "language": task.language,
        "revision": task.revision, "submodule": [f"{path}={url}" for path, url in task.repository_submodules.items()],
        "image": task.builder_image, "lgs": task.lgs, "corpus": list(task.directed.corpus_dirs),
        "max_lgs": task.max_lgs if "threat_model_discovery" in task.stages and not task.lgs else None,
        "stage": list(task.stages), "mode": task.directed.mode, "sanitizer": task.directed.sanitizer, "engine": task.engine,
        "time_limit": time_limit.written(task.limits.time_limit_seconds) if task.limits.time_limit_seconds else "",
        "profile": task.resource_profile, "backend": task.backend, "daybreak": task.daybreak,
        "max_agents": task.agents.max_agents, "output": task.output}
    if task.backend in LOCAL_MODEL:
        value.update(local_url=task.agents.chat.base_url, local_model=task.local_model)
    if task.backend == "api":
        value.update(api_model=task.api_model, cost_limit=task.cost_limit or None)
    if prebuilt is not None:
        value.update(source="", prebuilt=prebuilt.asan_out, binary=prebuilt.binary, coverage_build=prebuilt.coverage_out,
                     src=prebuilt.source_dir, harness=list(prebuilt.harness_sources), runner_image=task.runner_image)
    return {key: value[key] for key in SETTINGS if value.get(key) not in (None, "", [], False)}
