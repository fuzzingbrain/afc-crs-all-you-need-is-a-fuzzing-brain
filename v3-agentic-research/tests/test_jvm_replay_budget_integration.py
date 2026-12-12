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
