"""``fbv3 triage`` on a saved run: which findings, in which order, and what is saved when it fails."""

import json

import pytest

from fbv3 import cli
from fbv3.report import report
from fbv3.triage import triage
from fbv3.common.config import Task
from harness_helpers import finished


@pytest.fixture(autouse=True)
def images(monkeypatch):
    monkeypatch.setattr(triage, "_image_ref", lambda image, **kw: {"id": "image-id", "reference": "image-id", "requested": image})


def crash_input(root):
    path = root / "harnesses/crash.bin"
    path.write_bytes(b"trigger")
    return str(path)


@pytest.mark.parametrize("interrupted,expected_exit", [(False, 0), (True, 1)])
def test_retry_triage_uses_the_saved_run_and_preserves_its_status(tmp_path, monkeypatch, interrupted, expected_exit):
    from fbv3 import run as runmod
    from fbv3.common.store import Store

    monkeypatch.delenv("FBV3_RESOURCE_PROFILE", raising=False)
    root = tmp_path / "run"
    runtime = root / "harnesses/f/out/address"
    runtime.mkdir(parents=True)
    (runtime / "fuzz").write_bytes(b"binary")
    (root / "shared/src").mkdir(parents=True)
    saved_build = root / "harnesses/f/build.sh"
    saved_build.write_text("#!/bin/sh\nexit 0\n")
    task = {"name": "t", "project": "p", "language": "c", "backend": "claude,codex", "stages": ["directed"], "runner_image": "image", "resource_profile": "small",
            "output": "/gone/run", "directed": {"corpus_dirs": ["/gone/seeds"]},
            "prebuilt": [{"name": "f", "binary": "fuzz", "asan_out": "/gone",
                          "coverage_out": "/gone/coverage", "build_recipe": "/gone/build.sh",
                          "corpus_dirs": ["/gone/target-seeds"]}],
            "daybreak": True}
    store = Store(root)
    store.start_run("t", Task.from_dict(task).to_dict())
    store.save_harness(finished("f", "fuzz", runtime, recipe=saved_build))
    store.add_crash("f", 1, "key", "short", artifact=crash_input(root))
    store.end_run("incomplete", "previous scan was incomplete")
    store.close()
    calls = []
    def preflight(task, **kwargs):
        assert kwargs["triage_only"] is True
        assert task.output == str(root) and task.source_dir == str(root / "shared/src")
        assert not task.directed.corpus_dirs and not task.prebuilt
        assert not task.agents.codex_daybreak
        assert {role.backend for role in task.agents.roles.values()} == {"claude"}
        return runmod.Preflight(True, [])
    monkeypatch.setattr(runmod, "preflight", preflight)
    def retry(self, harness, **kw):
        self.interrupted = interrupted
        assert runmod.docker.effective_limits(4096, 2) == (1024, 1)
        calls.append((harness.name, harness.runtime_out))
    monkeypatch.setattr(triage.TriageStage, "run", retry)
    monkeypatch.setattr(runmod.docker, "kill_run_containers", lambda rid: 0)
    assert cli.main(["triage", str(root), "--backend", "claude"]) == expected_exit
    assert calls == [("f", runtime)]
    assert runmod.docker.effective_limits(4096, 2)[0] == 4096
    result = json.loads((root / "result.json").read_text())
    assert result["status"] == "incomplete" and "triage" in result["stages"]
    assert result["operation"]["status"] == ("incomplete" if interrupted else "completed")
    assert not report.pending_refresh(root)
    assert not report._metadata_value(root, "active_operation")


def test_retry_triage_orders_unfinished_targets_and_shares_remaining_time(tmp_path, monkeypatch):
    import time
    from fbv3 import run as runmod
    from fbv3.common.store import Store
    root = tmp_path / "run"
    (root / "shared/src").mkdir(parents=True)
    targets = ["a_policy", "b_fresh", "c_production", "d_resolved"]
    for name in targets:
        runtime = root / "harnesses" / name / "out/address"
        runtime.mkdir(parents=True)
        (runtime / "fuzz").write_bytes(b"binary")
    saved = {"name": "t", "project": "p", "language": "c", "backend": "claude,codex", "stages": ["directed"], "runner_image": "image",
             "prebuilt": [{"name": name, "binary": "fuzz", "asan_out": "/gone"} for name in targets]}
    store = Store(root)
    store.start_run("t", Task.from_dict(saved).to_dict())
    for name in targets:
        store.save_harness(finished(name, "fuzz", root / "harnesses" / name / "out/address"))
        store.add_crash(name, 1, name, "sig", artifact=crash_input(root))
    for name, fields in [("a_policy", {"basic_verified": True, "production_verified": True}),
                         ("c_production", {"production_verified": True}),
                         ("d_resolved", {"status": "harness_only"})]:
        record = {"id": name + "-v1-sig", "harness": name, "status": "needs_review",
                  "report": f"results/findings/{name}-v1-sig/report.md",
                  "evidence_packaging": {"complete": True},
                  "verification_version": triage.upstream.VERIFICATION_VERSION, **fields}
        store.set_triage(record["id"], name, record["status"], record)
    store.end_run("completed")
    store.close()
    clock = [100.0]
    calls = []
    monkeypatch.setattr(time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(runmod, "preflight", lambda *a, **k: runmod.Preflight(True, []))
    monkeypatch.setattr(runmod.docker, "kill_run_containers", lambda rid: 0)
    def consume(stage, harness, **kw):
        calls.append((harness.name, stage.deadline))
        clock[0] = stage.deadline
    monkeypatch.setattr(triage.TriageStage, "run", consume)
    assert cli.main(["triage", str(root), "--time-limit", "20m"]) == 0
    assert calls == [("b_fresh", 500.0), ("c_production", 900.0), ("a_policy", 1300.0)]


def test_retry_triage_does_not_complete_before_its_report_is_saved(tmp_path, monkeypatch):
    from fbv3 import run as runmod
    from fbv3.common.store import Store
    root = tmp_path / 'run'
    (root/'shared/src').mkdir(parents=True)
    runtime = root/'harnesses/f/out/address'
    runtime.mkdir(parents=True)
    (runtime/'fuzz').write_bytes(b'binary')
    saved = {'name':'t','project':'p', "language": "c", "backend": "claude,codex",'stages':['directed'],'runner_image':'image',
             'prebuilt':[{'name':'f','binary':'fuzz','asan_out':str(runtime)}]}
    store = Store(root)
    store.start_run("t", Task.from_dict(saved).to_dict())
    store.end_run('completed')
    store.close()
    monkeypatch.setattr(runmod,'preflight',lambda *a, **k:runmod.Preflight(True, []))
    monkeypatch.setattr(runmod.docker,'kill_run_containers',lambda rid:0)
    def fail(*args, **kwargs):
        raise OSError('report disk full')
    cli.main(['triage',str(root),'--time-limit','1m'])  # the first one writes the reports the run never got
    with monkeypatch.context() as failure:
        failure.setattr(report,'write_result',fail)
        with pytest.raises(OSError,match='report disk full'):
            cli.main(['triage',str(root),'--time-limit','1m'])
    store = Store(root)
    try:
        last = json.loads(store._rows("SELECT value FROM run_metadata WHERE key='last_operation'")[0]['value'])
        assert last['status'] == 'failed'
    finally:
        store.close()
    assert json.loads((root/last['provenance']).read_text())['operation']['status'] == 'failed'
    assert report.pending_refresh(root)
    assert cli.main(['triage',str(root),'--time-limit','1m']) == 0
    assert json.loads((root/'result.json').read_text())['status'] == 'completed'
    assert not report.pending_refresh(root)
