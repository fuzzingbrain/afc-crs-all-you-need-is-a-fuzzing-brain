"""Finishing a harness and adopting the user's own targets, without containers."""

import json
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

from fbv3.common.config import Prebuilt, Task
from fbv3.harness.model import Harness, LogicGroup
from fbv3.harness.build.native import NativeToolchain
from fbv3.harness.build.prebuilt import adopt


def out_dir(root, name, content="binary"):
    directory = root / name
    directory.mkdir(parents=True)
    (directory / "fuzz_a").write_text(content)
    (directory / "fuzz_a").chmod(0o755)
    return str(directory)


def passed_adversarial_probing(tmp_path, monkeypatch, *, builds, **task):
    """A harness that passed Adversarial Probing and a toolchain whose further builds are ``builds``."""
    task = Task.from_dict({"name": "t", "project": "p", "language": "c", "backend": "claude,codex", "source_dir": str(tmp_path), "stages": ["harness"],
                           "lgs": [{"name": "a", "entry_functions": ["f"]}], **task})
    ws = SimpleNamespace(path=lambda rel: tmp_path / "ws" / rel)
    toolchain = NativeToolchain(task, None, ws, run_id="r", run_dir=tmp_path, stopped=threading.Event())
    made = []

    def extra(harness, version, sanitizer):
        made.append(sanitizer)
        return builds[sanitizer]
    monkeypatch.setattr(toolchain, "_extra_build", extra)
    for name, text in (("fbv3_a.c", "source"), ("build.sh", "recipe")):
        (tmp_path / name).write_text(text)
    (tmp_path / "corpus").mkdir()
    (tmp_path / "corpus/one").write_text("seed")
    harness = Harness("a", lg=LogicGroup("a", entry_functions=("f",)))
    version = harness.add_version(
        path="fbv3_a.c", source_path=str(tmp_path / "fbv3_a.c"), source_root=str(tmp_path), binary="fuzz_a",
        recipe=str(tmp_path / "build.sh"), qualified=True, corpus_dirs=[str(tmp_path / "corpus")],
        builds={"address": out_dir(tmp_path, "asan"), "coverage": out_dir(tmp_path, "cov")})
    return toolchain, harness, version, made


def test_a_finished_harness_is_kept_with_its_smoke_corpus(tmp_path, monkeypatch):
    toolchain, harness, version, made = passed_adversarial_probing(tmp_path, monkeypatch, builds={"undefined": (out_dir(tmp_path, "ubsan"), "")},
                                               harness={"sanitizers": ["address", "undefined"]})
    toolchain.finalise(harness, version)
    final = tmp_path / "ws/final/a"
    assert made == ["undefined"] and harness.reason == ""
    assert version.builds == {s: str(final / s) for s in ("address", "coverage", "undefined")}
    assert all((final / s / "fuzz_a").is_file() for s in version.builds)
    assert [p.read_text() for p in Path(version.corpus_dirs[0]).iterdir()] == ["seed"]
    assert (version.source_path, version.recipe) == (str(final / "fbv3_a.c"), str(final / "build.sh"))
    assert not (final / "harness.json").exists(), "the database is the only record of a harness"


def test_a_failed_further_sanitizer_is_on_record_and_costs_nothing_else(tmp_path, monkeypatch):
    toolchain, harness, version, _ = passed_adversarial_probing(tmp_path, monkeypatch, builds={"undefined": ("", "ubsan did not link")},
                                            harness={"sanitizers": ["address", "undefined"]})
    toolchain.finalise(harness, version)
    assert harness.reason == "ubsan did not link" and set(version.builds) == {"address", "coverage"}


@pytest.mark.parametrize("built", [True, False])
def test_another_engine_gets_its_own_build_of_the_finished_harness(tmp_path, monkeypatch, built):
    result = (out_dir(tmp_path, "afl", "for afl"), "") if built else ("", "afl-clang failed")
    toolchain, harness, version, made = passed_adversarial_probing(tmp_path, monkeypatch, builds={"address": result}, engine="afl")
    if not built:
        with pytest.raises(RuntimeError, match="afl-clang failed"):
            toolchain.finalise(harness, version)
        return
    toolchain.finalise(harness, version)
    assert made == ["address"] and (Path(version.builds["address"]) / "fuzz_a").read_text() == "for afl"


def test_the_users_own_target_becomes_an_accepted_harness(tmp_path):
    source = tmp_path / "target.c"
    source.write_text("int f;")
    harness = adopt(Prebuilt(name="mine", asan_out=out_dir(tmp_path, "asan"), coverage_out=out_dir(tmp_path, "cov"),
                             binary="fuzz_a", harness_sources=(str(source),), entries=("f",)), tmp_path / "final", image="run", build_image="build")
    assert (harness.final.image, harness.final.built_in, harness.project_image) == ("run", "build", "run")
    assert harness.usable and harness.lg is None and harness.entries == ("f",)
    assert set(harness.final.builds) == {"address", "coverage"}
    assert all(Path(d).is_relative_to(tmp_path / "final") for d in harness.final.builds.values())
    assert Path(harness.final.source_path).read_text() == "int f;"


def test_one_java_build_serves_running_and_coverage(tmp_path):
    out = out_dir(tmp_path, "build/out")
    (tmp_path / "build/jvm-runtime.json").write_text("{}")
    harness = adopt(Prebuilt(name="mine", asan_out=out, coverage_out=out, binary="fuzz_a"), tmp_path / "final", image="run", build_image="")
    assert harness.runtime_out == harness.coverage_out == tmp_path / "final/address"
    assert json.loads((harness.runtime_out.parent / "jvm-runtime.json").read_text())["image"] == "run"


@pytest.mark.parametrize("codes,runs,infra", [((137, 0), 2, ""), ((137,), 6, "replay was killed before a result (possible resource limit)")])
def test_a_java_smoke_that_could_not_run_is_repeated(tmp_path, monkeypatch, codes, runs, infra):
    from contextlib import nullcontext
    from fbv3.harness.build.jvm.harness import JavaToolchain
    task = Task.from_dict({"name": "t", "project": "p", "source_dir": str(tmp_path), "stages": ["harness"], "language": "jvm", "backend": "claude,codex",
                           "lgs": [{"name": "a", "entry_functions": ["A.f()V"]}]})
    store = SimpleNamespace(working=lambda *a, **k: nullcontext(), emit=lambda *a, **k: None)
    toolchain = JavaToolchain(task, store, SimpleNamespace(path=lambda rel: tmp_path / "ws" / rel), run_id="r",
                              run_dir=tmp_path, stopped=threading.Event())
    campaigns = []

    def campaign(directory):
        for name in ("corpus", "crashes"):
            (directory / name).mkdir(parents=True, exist_ok=True)
        return directory

    def fuzz(directory, seconds, **_):
        campaigns.append(directory)
        (directory / "fuzzer.log").write_text("")
        return SimpleNamespace(returncode=codes[min(len(campaigns), len(codes)) - 1])
    monkeypatch.setattr(toolchain, "_runtime", lambda version: SimpleNamespace(campaign=campaign, fuzz=fuzz))
    monkeypatch.setattr(toolchain, "_smoke_slots", lambda: (None, SimpleNamespace(slot=nullcontext)))
    monkeypatch.setattr(toolchain, "_measure", lambda *a: {"entries": {}})
    campaign(tmp_path / "ws/builds/a/v1/campaign")
    harness = Harness("a", lg=LogicGroup("a", entry_functions=("A.f()V",)))
    result = toolchain.smoke(harness, harness.add_version(binary="fuzz_a"))
    assert result["infra"] == infra and len(set(campaigns)) == runs


def test_inputs_that_run_out_of_time_or_memory_are_returned_but_not_triaged(tmp_path, monkeypatch):
    toolchain, harness, version, _ = passed_adversarial_probing(tmp_path, monkeypatch, builds={})

    class Monitor:
        save_dir, skipped = tmp_path / "crashes", {}

        def handle(self, _source, path):
            if path.name == "crash":
                return {"signature": "s"}
            self.skipped[path.name] = self.skipped.get(path.name, 0) + 1
    monkeypatch.setattr(toolchain, "_monitor", lambda *a: Monitor())
    kinds = ["timeout", "crash", "clean exit 1", "out-of-memory", "timeout"]
    paths = [tmp_path / str(n) / name for n, name in enumerate(kinds)]
    reported = toolchain.report_crashes(harness, version, paths)
    assert [r.get("limit") or r["signature"] for r in reported] == ["timeout", "s", "out-of-memory", "timeout"]
    assert toolchain.report_crashes(harness, version, paths) == []
