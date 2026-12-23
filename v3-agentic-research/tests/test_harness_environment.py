"""The project image: what the agent finds out is only a trial, what it submits is run by the system."""

import subprocess
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

from fbv3.harness.build.batch import HarnessBuild, HarnessSource
from fbv3.harness.build import environment, native
from fbv3.harness.build.environment import EnvironmentUnavailable, InstallFailed, project_image, trial_container
from fbv3.harness.stage import INFRA, RECIPE


def done(code=0, out=b"", err=b""):
    return subprocess.CompletedProcess([], code, out, err)


@pytest.fixture
def engine(monkeypatch):
    """A Docker engine that records what it is asked and knows the images it built."""
    state = SimpleNamespace(calls=[], images=set(), build=done(), lacks=0)

    def run(argv, **_):
        state.calls.append(argv)
        return done(state.lacks if argv[1] == "run" and "test" in argv else 0, b"sha256:" + argv[-1].encode() + b"\n")

    def build(argv, **_):
        state.calls.append(argv)
        if not state.build.returncode and "-t" in argv:
            state.images.add(argv[argv.index("-t") + 1])
        return state.build
    monkeypatch.setattr(environment.docker, "run", run)
    monkeypatch.setattr(environment.docker, "image_exists", lambda tag: tag in state.images)
    monkeypatch.setattr(environment, "run_process", build)
    return state


def test_nothing_to_install_uses_the_base_itself(engine, tmp_path):
    assert project_image(" \n", "base", directory=tmp_path, timeout_s=60) == "base" and not engine.calls


def test_the_same_install_commands_run_once(engine, tmp_path):
    first = project_image("apt-get install -y ant", "base", directory=tmp_path, timeout_s=60)
    assert project_image("apt-get install -y ant", "base", directory=tmp_path, timeout_s=60) == first
    assert project_image("apt-get install -y cmake", "base", directory=tmp_path, timeout_s=60) != first
    builds = [argv for argv in engine.calls if argv[:2] == ["docker", "build"]]
    assert len(builds) == 2
    assert (Path(builds[0][-1]) / "install.sh").read_text() == "apt-get install -y ant\n"
    assert (Path(builds[0][-1]) / "Dockerfile").read_text().startswith("FROM base\n")


def test_a_failed_install_reports_its_output(engine, tmp_path):
    engine.build = done(100, b"Step 4/4", b"E: Unable to locate package nope")
    with pytest.raises(InstallFailed, match="Unable to locate package nope"):
        project_image("apt-get install -y nope", "base", directory=tmp_path, timeout_s=60)


def test_the_trial_container_has_network_and_only_copies_and_is_always_removed(engine, tmp_path):
    item = HarnessSource("a", 1, "fbv3_a.c", "int x;", "fuzz_a", {"fbv3_a_part_x.h": "int y;"})
    limits = SimpleNamespace(ws_memory_mb=1024, ws_cpus=1.0, ws_pids=64)
    with pytest.raises(ValueError), trial_container([item], source=tmp_path / "src", image="base", directory=tmp_path / "trial",
                                                    environment={"OUT": "/out"}, limits=limits, run_id="r"):
        raise ValueError
    start, copy, remove = engine.calls
    assert "none" not in start and start[-2:] == ["base", "infinity"] and "OUT=/out" in start
    mounts = [start[i + 1] for i, arg in enumerate(start) if arg == "--mount"]
    assert len(mounts) == 2 and all("readonly" in mount or ",ro" in mount for mount in mounts)
    assert sorted(p.name for p in (tmp_path / "trial").rglob("*") if p.is_file()) == ["fbv3_a.c", "fbv3_a_part_x.h"]
    assert remove[:3] == ["docker", "rm", "-f"]


def task(**given):
    from fbv3.common.config import Task
    return Task.from_dict({"name": "t", "project": "p", "stages": ["directed"], "language": "c", "backend": "claude,codex", **given,
                           "prebuilt": [{"name": "f", "binary": "f", "asan_out": "/out"}]})


def test_the_agent_chooses_among_what_the_language_offers_or_takes_the_users_image():
    assert list(environment.bases(task())) == ["clang"]
    assert list(environment.bases(task(language="jvm"))) == ["jdk8", "jdk11", "jdk17", "jdk21", "jdk25", "jdk26", "jdk27"]
    for language in ("c", "jvm"):
        assert list(environment.bases(task(language=language, builder_image="mine"))) == [environment.GIVEN]


def test_a_base_is_downloaded_only_when_it_is_missing(engine, tmp_path):
    engine.images.add(environment.CLANG_IMAGE)
    environment.prepare_base(task(), "clang", directory=tmp_path)
    assert not [argv for argv in engine.calls if argv[1] == "pull"]
    engine.images.clear()
    environment.prepare_base(task(), "clang", directory=tmp_path)
    assert [argv[-1] for argv in engine.calls if argv[1] == "pull"] == [environment.CLANG_IMAGE]
    engine.images.clear()
    engine.build = done(1, b"", b"no route to host")
    with pytest.raises(EnvironmentUnavailable, match="no route to host"):
        environment.prepare_base(task(), "clang", directory=tmp_path)


@pytest.mark.parametrize("lacks", [0, 1])
def test_a_java_image_of_the_user_gets_jazzer_only_when_it_has_none(engine, tmp_path, monkeypatch, lacks):
    from fbv3.harness.build.jvm import toolchain
    engine.images.add(toolchain.IMAGE)
    engine.lacks = lacks
    environment.prepare_base(task(language="jvm", builder_image="mine"), environment.GIVEN, directory=tmp_path)
    build, = [argv for argv in engine.calls if argv[1] == "build"]
    dockerfile = (Path(build[-1]) / "Dockerfile").read_text()
    assert "FROM mine\n" in dockerfile and ("COPY --from=engine /opt/jazzer" in dockerfile) is bool(lacks)
    assert "gdb" not in dockerfile and "ripgrep" in dockerfile


def test_a_small_machine_is_told_before_the_run_that_java_cannot_be_built(monkeypatch):
    from fbv3.common.config import ConfigError
    monkeypatch.setattr(environment.docker, "image_exists", lambda tag: False)
    monkeypatch.setattr(environment.docker, "effective_limits", lambda memory, cpus: (1024, 1))
    with pytest.raises(ConfigError, match="4096 MiB"):
        environment.check_bases(task(language="jvm"))
    assert environment.check_bases(task()) and environment.check_bases(task(language="jvm", builder_image="mine"))


@pytest.mark.parametrize("log,kind", [("E: Unable to locate package nope", RECIPE), ("no space left on device", INFRA)])
def test_a_failed_install_ends_the_build_before_anything_is_compiled(tmp_path, monkeypatch, log, kind):
    toolchain, harness = make(tmp_path)

    def fail(*_, **__):
        raise InstallFailed(log)
    monkeypatch.setattr(native, "project_image", fail)
    monkeypatch.setattr(native, "build_batch", lambda *_, **__: pytest.fail("compiled without its environment"))
    result = toolchain.build([harness], {"base": "clang", "install": "apt-get install x", "common": ":", "links": {"a": ":"}})["a"]
    assert result.failure == kind and log in result.log


def test_every_build_uses_the_project_image_and_the_harness_runs_there(tmp_path, monkeypatch):
    toolchain, harness = make(tmp_path)
    used = []

    def build(items, *, image, sanitizer, **_):
        used.append((image, sanitizer))
        return {"a": HarnessBuild(True, sanitizer, str(tmp_path), binary="fuzz_a")}
    monkeypatch.setattr(native, "project_image", lambda install, base, **_: f"{base} with {install}")
    monkeypatch.setattr(native, "build_batch", build)
    result = toolchain.build([harness], {"base": "clang", "install": "cmake", "common": ":", "links": {"a": ":"}})["a"]
    assert not result.failure and result.image == "id:clang with cmake"
    assert used == [("id:clang with cmake", "address"), ("id:clang with cmake", "coverage")]
    assert toolchain.recorded == ["id:clang with cmake"] * 2


def test_a_base_that_cannot_be_provided_is_no_fault_of_the_recipe(tmp_path, monkeypatch):
    toolchain, harness = make(tmp_path)

    def unavailable(*_, **__):
        raise EnvironmentUnavailable("could not download the image")
    monkeypatch.setattr(native, "prepare_base", unavailable)
    result = toolchain.build([harness], {"base": "clang", "install": "", "common": ":", "links": {"a": ":"}})["a"]
    assert result.failure == INFRA and "could not download" in result.log


@pytest.fixture(autouse=True)
def bases_are_ready(monkeypatch):
    monkeypatch.setattr(native, "prepare_base", lambda task, base, **_: "id:" + base)
    monkeypatch.setattr(native, "record_image", lambda run_dir, image, **_: RECORDED.append(image))
    RECORDED.clear()


RECORDED = []


def make(tmp_path):
    from contextlib import nullcontext

    from fbv3.common.config import Task
    from fbv3.harness.model import Harness, LogicGroup
    task = Task.from_dict({"name": "t", "project": "p", "language": "c", "backend": "claude,codex", "source_dir": str(tmp_path), "stages": ["harness"],
                           "lgs": [{"name": "a", "entry_functions": ["f"]}]})
    ws = SimpleNamespace(path=lambda rel: tmp_path / "ws" / rel)
    store = SimpleNamespace(working=lambda *_, **__: nullcontext(), emit=lambda *_, **__: None)
    toolchain = native.NativeToolchain(task, store, ws, run_id="r", run_dir=tmp_path, stopped=threading.Event())
    harness = Harness("a", lg=LogicGroup("a", entry_functions=("f",)))
    harness.add_version(**toolchain.save_source(harness, {"code": "int x;"}))
    toolchain.recorded = RECORDED
    return toolchain, harness
