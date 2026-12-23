"""Opt-in runtime-mutator acceptance against a reviewed real upstream defect."""

import json
import os
import shutil
import uuid
from pathlib import Path

import pytest

from flow_helpers import fixed
from business_helpers import assert_git_source
from fbv3.common.config import Task
from fbv3.core.loop import DirectedRun
from fbv3.core.fuzz.fuzzer import CrashMonitor, is_afl_target
from fbv3.common.provenance import saved_images, source_fingerprint
from fbv3.agent.pool import AgentPool
from fbv3.common.store import Store
from harness_helpers import finished
from fbv3.agent.tools import context_guidance, server
from fbv3.triage.triage import resolve_image

pytestmark = pytest.mark.docker


def test_real_context_mutator_replays_an_independent_crash(monkeypatch):
    selected = os.environ.get("FBV3_TEST_CONTEXT_CASE")
    if not selected:
        pytest.skip("set FBV3_TEST_CONTEXT_CASE to a reviewed runtime-mutation case")
    case_path = Path(selected).resolve(strict=True)
    case = json.loads(case_path.read_text())
    previous = (case_path.parent / case["run"]).resolve(strict=True)
    source = json.loads((previous / "results/source.json").read_text())
    assert source["source_commit"] == case["source_commit"] and source["source_dirty"] is False
    assert_git_source(previous / "shared/src", case["source_commit"])
    assert source_fingerprint(previous / "shared/src") == source["source_content_sha256"]
    saved = json.loads((previous / "result.json").read_text())
    group = next(group for group in saved["harness_runs"] if group["harness"] == case["logic_group"])
    harness_path = previous / "harnesses" / group["harness"]
    binary = group["binary"]
    sanitizer = group.get("sanitizer", "address")
    engine = "afl" if is_afl_target(harness_path / "out/address", binary) else "libfuzzer"
    images = saved_images(previous)
    recorded = Store(previous)
    used = next(h for h in recorded.harnesses() if h.name == group["harness"]).used
    recorded.close()
    image, built_in = (resolve_image(images[name], "")["reference"] for name in (used.image, used.built_in))
    root = Path(os.environ.get("FBV3_TEST_CONTEXT_OUTPUT", "runs/context-tests")).resolve()
    run_id = "context-" + uuid.uuid4().hex[:12]
    output = root / run_id
    task = Task.from_dict({"name":"context-acceptance", "project":saved["project"], "language": "c", "backend": "claude,codex", "stages":["directed"],
        "runner_image":image, "engine":engine, "prebuilt":[{"name":group["harness"], "binary":binary,
            "asan_out":str(harness_path / "out/address"), "coverage_out":str(harness_path / "out/coverage"),
            "sanitizer":sanitizer}],
        "directed":fixed({"context_guidance":True, "duration_seconds":300, "sanitizer":sanitizer}),
        "limits":{"ws_memory_mb":2048, "ws_cpus":1, "ws_pids":256}})
    store = Store(output)
    (output / "results").mkdir()
    shutil.copyfile(previous / "results/source.json", output / "results/source.json")
    harness = harness_path / "harness"
    harness = finished(group["harness"], binary, harness_path / "out/address", coverage=harness_path / "out/coverage",
                       sources=[path for path in harness.rglob("*") if path.is_file()], sanitizer=sanitizer, root=harness,
                       image=image, build_image=built_in)
    run = DirectedRun(task, harness, store, AgentPool(task.agents, store), run_id=run_id,
        run_root=output / "harnesses" / harness.name, src_dir=previous / "shared/src")
    try:
        run._prepare()
        guidance = run._context_guidance
        assert guidance.manifest["sanitizer"] == sanitizer
        measured = guidance.measure(bytes.fromhex(case["seed_hex"]))
        assert measured["evidence"]["runtime"] == run._runtime_identity["builds"]["coverage"]
        session = run.ws.path("sessions/targeted-acceptance")
        session.mkdir(parents=True)
        monkeypatch.setattr(server, "CTX", {**run._ctx(), "session_id":"targeted-acceptance",
            "session_dir":str(session), "backend":"targeted-test", "model":"none"})
        context = context_guidance.submit_context(server, seed_sha256=measured["hash"], **case["context"])
        mutator = context_guidance.submit_mutator(server, context["context_id"], **case["mutator"])
        run._monitor = CrashMonitor(harness=harness.name, store=store, image=image, build_out=run.ws.path("out/address"),
            binary=binary, harness_names=harness.names(), save_dir=run.ws.path("crashes"), run_id=run.run_id,
            afl=guidance.afl_target)
        guidance.tick()
        result = {"kind":"targeted_known_defect", "source":source, "context":context, "mutator":mutator,
                  "guidance":guidance.finish(), "crashes":store.crashes()}
        (output / "acceptance.json").write_text(json.dumps(result, indent=2) + "\n")
        assert result["guidance"]["attempts"] >= 1 and result["guidance"]["gains"] >= 1
        assert result["guidance"]["included_execution_witnesses"] >= 1
        from fbv3.core.fuzz.target_witness import read as read_execution
        executions = [row["result"] for row in guidance.store.recent_attempts(100)
                      if row["result"].get("crashed")]
        assert executions, output
        for execution in executions:
            witness = read_execution(guidance.store.root / "execution-witnesses", execution["execution_witness"],
                input_path=guidance.store.input_path(execution["child_sha256"]), manifest=guidance.manifest)
            assert witness["execution_complete"] and witness["crash_class"] in case["crash_classes"]
        assert any(record["source"] == "context_mutator" and record["crash_class"] in case["crash_classes"]
                   and case["fault_frame"] in record["top_frames"] for record in result["crashes"]), output
    finally:
        run.ws.stop()
        store.close()
