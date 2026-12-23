"""The harness stage with real containers for every language; only the model sessions are scripted.

Two harnesses share one project. ``deep`` first fails to compile, then builds but never gets past
its own length check, is changed on review and finds a bug of the library. ``wide`` is finished in
its first round."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest
from flow_helpers import LANGUAGES, ScriptedPool, make_task

from fbv3.harness.model import Harness, LogicGroup
from fbv3.harness.run import write_harnesses
from fbv3.common.provenance import saved_images
from fbv3.common.sandbox import docker
from fbv3.common.sandbox.image import ensure_image
from fbv3.common.sandbox.workspace import Workspace
from fbv3.common.source import snapshot_source
from fbv3.common.store import Store

pytestmark = pytest.mark.docker


@pytest.mark.parametrize("name", LANGUAGES)
def test_from_logic_groups_to_finished_harnesses(tmp_path, name):
    language = LANGUAGES[name]
    if not docker.image_exists(language.image):
        pytest.skip(f"needs {language.image}")
    source = tmp_path / "source"
    task = make_task(name, source, ("deep", "wide"))
    run_dir = tmp_path / "run"
    store = Store(run_dir)
    ws = None
    try:
        run_id = store.start_run("flow", task.to_dict())
        ws = Workspace(root=run_dir / "shared", run_id=run_id).layout()
        snapshot_source(source, ws.path("src"))
        ws.start(ensure_image(), memory_mb=1024, cpus=1, pids=512)
        pool = ScriptedPool(language, tmp_path)
        harnesses = [Harness(n, lg=LogicGroup(n, entry_functions=(entry,))) for n, entry in language.entries.items()]
        from fbv3.run import Runner
        toolchain = Runner._toolchain(SimpleNamespace(_java=name == "jvm"))(
            task, store, ws, run_id=run_id, run_dir=run_dir, deadline=pool.deadline, stopped=pool.stopped)
        deep, wide = write_harnesses(task, store, pool, ws, harnesses, toolchain, run_id=run_id)

        assert (deep.status, wide.status) == ("accepted", "accepted"), (deep.reason, wide.reason)
        assert (len(deep.versions), len(wide.versions)) == (3, 1)
        assert (deep.rounds_before_adversarial_probing, deep.adversarial_probing_rounds, wide.adversarial_probing_rounds) == (2, 2, 1)
        assert [v.qualified for v in deep.versions] == [False, False, True]

        # The compile error and the review's reason both reached the writer, in its own conversation.
        (_, first), (fix, second), (change, third) = pool.tasks("harness_writer", "deep")
        assert (first, second, third) == (False, True, True)
        assert "undeclared_name" in fix and "length check blocks" in change

        final = deep.final
        assert [p.parent for p in final.sources] == [ws.path("final/deep")] * 2 and all(p.is_file() for p in final.sources)
        assert set(final.builds) == language.builds and Path(final.builds["address"]).is_relative_to(ws.path("final/deep"))
        assert final.image in saved_images(run_dir) and docker.image_exists(final.image)
        assert final.coverage["lines_covered"] > 0 and final.coverage["branches_covered"] > 0
        assert final.coverage["entries"] == {language.entries["deep"]: True}
        assert not any(deep.versions[1].coverage["entries"].values())
        assert any(Path(final.corpus_dirs[0]).iterdir()) and Path(final.recipe).is_file()
        saved = {h.name: h for h in store.harnesses()}
        assert saved["deep"].to_dict() == deep.to_dict()

        # The library's bug is recorded for the version that showed it; versions that cannot reach it have none.
        crashes = store.crashes("deep")
        assert {c["version"] for c in crashes} == {3} and not store.crashes("wide")
        assert any(language.crash in c["crash_class"] for c in crashes), crashes
        assert toolchain.fails(final, str(tmp_path / "sessions" / "none")) is False
        exposing = tmp_path / "exposing"
        exposing.write_bytes(b"Bcdefghijk")
        assert toolchain.fails(final, str(exposing))
        assert not toolchain.fails(deep.versions[1], str(exposing))
    finally:
        if ws is not None:
            ws.stop()
        store.close()
