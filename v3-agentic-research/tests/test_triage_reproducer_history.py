import hashlib
import json
import os
from pathlib import Path

import pytest

from fbv3.discovery import policy
from fbv3.triage.triage import bundle_fingerprint, previous_reviewed_reproducer


def test_reproducer_history_requires_same_input_source_and_intact_review(tmp_path):
    history = tmp_path / "results/history"
    older, newer = history / "finding-old", history / "finding-new"
    bundle = older / "reproducer"
    bundle.mkdir(parents=True)
    (bundle / "reproduce.sh").write_text("#!/bin/sh\nexit 0\n")
    (bundle / "poc.bin").write_bytes(b"original input")
    source, input_sha = "a" * 64, hashlib.sha256(b"original input").hexdigest()
    checked = {"verdict": "pass", "evidence": "retained review", "citations": ["/src/a.c:1"]}
    review = {"checks": {key: checked for key in policy.PRODUCTION_CHECKS},
              "bundle_sha256": bundle_fingerprint(bundle)}
    original = {"id": "finding", "input_sha256": input_sha,
        "verification_environment": {"source_sha256": source}, "production_verified": True,
        "production_replay": {"matched": True}, "production_review": review}
    (older / "triage.json").write_text(json.dumps(original))
    newer.mkdir()
    latest = {"id": "finding", "previous_version": str(older.relative_to(tmp_path))}
    (newer / "triage.json").write_text(json.dumps(latest))
    found = previous_reviewed_reproducer(tmp_path, newer, "finding", input_sha, source)
    assert found[0] == bundle and found[1]["bundle_sha256"] == review["bundle_sha256"]
    assert previous_reviewed_reproducer(tmp_path, newer, "finding", input_sha, source, limit=1) is None
    assert previous_reviewed_reproducer(tmp_path, newer, "finding", "c" * 64, source) is None
    assert previous_reviewed_reproducer(tmp_path, newer, "finding", input_sha, "c" * 64) is None
    (bundle / "reproduce.sh").write_text("changed")
    assert previous_reviewed_reproducer(tmp_path, newer, "finding", input_sha, source) is None
    (newer / "triage.json").write_text(json.dumps({**latest, "previous_version": str(newer.relative_to(tmp_path))}))
    assert previous_reviewed_reproducer(tmp_path, newer, "finding", input_sha, source) is None
    (newer / "triage.json").write_text(json.dumps({**latest, "previous_version": "/etc"}))
    assert previous_reviewed_reproducer(tmp_path, newer, "finding", input_sha, source) is None


@pytest.mark.skipif(not os.environ.get("FBV3_TEST_TRIAGE_REPRODUCER_HISTORY_RUN"), reason="retained real triage run required")
def test_real_interrupted_triage_recovers_the_reviewed_ancestor_bundle(tmp_path):
    run = Path(os.environ["FBV3_TEST_TRIAGE_REPRODUCER_HISTORY_RUN"]).resolve()
    current = run / "results/findings/jvm-049cc28dff2dd11a/triage.json"
    first = run / json.loads(current.read_text())["previous_version"]
    previous = first / "triage.json"
    raw = previous.read_bytes()
    record = json.loads(raw)
    found = previous_reviewed_reproducer(run, first, record["id"], record["input_sha256"],
        record["verification_environment"]["source_sha256"])
    assert found is not None and found[1]["revision"] != str(first.relative_to(run))
    assert bundle_fingerprint(found[0]) == found[1]["bundle_sha256"]
    assert previous.read_bytes() == raw
    result = {"run": str(run), "first_triage_sha256": hashlib.sha256(raw).hexdigest(),
              "first_revision": str(first.relative_to(run)), "recovered": found[1]}
    (tmp_path / "control.json").write_text(json.dumps(result, indent=2) + "\n")
