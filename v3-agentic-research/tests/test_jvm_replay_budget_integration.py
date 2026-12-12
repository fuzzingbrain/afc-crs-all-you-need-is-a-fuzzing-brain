"""Replay ordering and continuation against retained real Jazzer discoveries."""
import json
import os
import shutil
import threading
import time
from pathlib import Path

import pytest

from fbv3.jvm.evidence import FAULT_V1, FAULT_V2, FAULT_V3, FAULT_V4, bundle_manifest, digest, save
from fbv3.jvm.replay import artifacts, priorities, records, replay
from fbv3.sandbox import docker
from fbv3.store import Store

pytestmark = pytest.mark.docker


@pytest.mark.parametrize("signature_format", [FAULT_V1, FAULT_V2, FAULT_V3, FAULT_V4])
def test_real_saved_security_input_replays_first_and_remaining_input_resumes(tmp_path, signature_format):
    selected = os.environ.get("FBV3_TEST_JVM_REPLAY_RUN")
    if not selected:
        pytest.skip("set a completed real JVM run with security and ordinary findings")
    source = Path(selected).resolve()
    outcome = json.loads((source / "result.json").read_text())
    assert outcome["source"]["source_dirty"] is False
    runtime = json.loads((source / "lg/jvm/jvm-runtime.json").read_text())
    recipe = {**runtime["recipe"], "fault_format": signature_format}
    assert bundle_manifest(source / "lg/jvm/out/address") == runtime["files"]
    number = json.loads((source / "lg/jvm/campaign.json").read_text())["build"]
    previous = source / "shared/fuzz/jvm" / str(number)
    known = {row["input_sha256"]: row for row in records(previous)}
    hints = priorities(previous)
    pairs = sorted(artifacts(previous).items(), key=lambda pair: (hints.get(pair[1].name, 4), pair[1].name))
    security = next((sha, path) for sha, path in pairs if hints.get(path.name) == 1
        and (known.get(sha, {}).get("fault") or {}).get("class") == "com.code_intelligence.jazzer.api.FuzzerSecurityIssueHigh")
    ordinary = next((sha, path) for sha, path in pairs if known.get(sha, {}).get("stable_replay")
        and (known[sha].get("fault") or {}).get("class", "").startswith("java.lang."))
    campaign = tmp_path / "campaign"
    (campaign / "crashes").mkdir(parents=True)
    shutil.copy2(previous / "fuzzer.log", campaign / "fuzzer.log")
    for sha, path in (security, ordinary):
        shutil.copy2(path, campaign / "crashes" / path.name)
        assert digest(campaign / "crashes" / path.name) == sha
    calls, stopped = [], threading.Event()
    def execute(args, name, timeout):
        calls.append(args[-1])
        result = docker.run_container(["docker", "run", "--rm", "--network", "none",
            *docker.resource_args(1024, 1, 128), "--user", docker.uid_gid(), "-w", "/campaign",
            *docker.bind_mount(source / "lg/jvm/out/address", "/out", "ro"),
            *docker.bind_mount(campaign, "/campaign"), "--entrypoint", "/out/fbv3-jvm", runtime["image"],
            "-timeout=25", "-rss_limit_mb=512", *args], timeout=timeout)
        (campaign / name).write_bytes(result.stdout + result.stderr)
        return result
    store = Store(tmp_path)
    store.start_run("retained-jvm-replay", {"language": "jvm"})
    try:
        first = replay(tmp_path, campaign, recipe, store, execute, attempts=2, timeout_s=60,
            deadline=time.monotonic() + 180, stopped=stopped, on_progress=lambda *args: stopped.set())
        assert first["pending"] == 1 and first["replayed"] == 1
        assert calls == ["/campaign/crashes/" + security[1].name] * 2
        top = first["records"][0]["fault"]["frames"][0][0]
        assert top.startswith("jaz.Zer.") if signature_format == FAULT_V1 else top.startswith("org.yaml.snakeyaml.")
        stopped.clear()
        second = replay(tmp_path, campaign, recipe, store, execute, attempts=2, timeout_s=60,
            deadline=time.monotonic() + 180, stopped=stopped, retry_all=False)
        assert second["pending"] == 0 and second["replayed"] == 1
        assert calls[2:] == ["/campaign/crashes/" + ordinary[1].name] * 2
        save(tmp_path / "result.json", {"source": outcome["source"], "image": runtime["image"],
            "fault_format": signature_format, "security_input_sha256": security[0], "ordinary_input_sha256": ordinary[0],
            "first": first, "resumed": second, "calls": calls})
    finally:
        store.close()


def test_real_lucene_partial_timeout_reuses_completed_execution(tmp_path):
    selected = os.environ.get("FBV3_TEST_JVM_RECURSION_RUN")
    if not selected:
        pytest.skip("set the original completed Lucene/Qwen run")
    source = Path(selected).resolve()
    runtime = json.loads((source / "lg/jvm/jvm-runtime.json").read_text())
    assert bundle_manifest(source / "lg/jvm/out/address") == runtime["files"]
    previous = source / "shared/fuzz/jvm/1"
    sha = "611de03be105305650dfbe8f39b5e8ec327fe403659c5e1f8515be5d5c91232c"
    item = next(row for row in records(previous) if row["input_sha256"] == sha)
    assert item["status"] == "pending_replay" and len(item["replays"]) == 2
    assert [row["exit_code"] for row in item["replays"]] == [70, 124]
    campaign = tmp_path / "campaign"
    (campaign / "crashes").mkdir(parents=True)
    artifact = source / item["input"]
    assert digest(artifact) == sha
    shutil.copy2(artifact, campaign / "crashes" / artifact.name)
    old_logs = {}
    for row in item["replays"]:
        path = previous / row["path"]
        assert digest(path) == row["sha256"]
        shutil.copy2(path, campaign / path.name)
        old_logs[path.name] = row["sha256"]
    save(campaign / "findings.json", [item])
    calls = []
    def execute(args, name, timeout):
        calls.append(name)
        result = docker.run_container(["docker", "run", "--rm", "--network", "none",
            *docker.resource_args(2048, 1, 256), "--user", docker.uid_gid(), "-w", "/campaign",
            *docker.bind_mount(source / "lg/jvm/out/address", "/out", "ro"),
            *docker.bind_mount(campaign, "/campaign"), "--entrypoint", "/out/fbv3-jvm", runtime["image"],
            "-timeout=25", "-rss_limit_mb=1024", *args], timeout=timeout)
        (campaign / name).write_bytes(result.stdout + result.stderr)
        return result
    resumed = replay(tmp_path, campaign, runtime["recipe"], None, execute, attempts=3, timeout_s=90,
                     deadline=time.monotonic() + 210, retry_all=False)
    assert len(calls) == 2 and resumed["pending"] == 0
    observed = resumed["records"][0]
    assert observed["status"] == "resource_limit" and observed["resource_verdict"] == "timeout"
    assert observed["replays"][0] == item["replays"][0]
    assert all(digest(campaign / name) == old_sha for name, old_sha in old_logs.items())
    save(tmp_path / "control.json", {"source": json.loads((source / "results/source.json").read_text()),
        "runtime": runtime["image"], "input_sha256": sha, "original_replays": item["replays"],
        "new_executions": calls, "resumed": resumed})
