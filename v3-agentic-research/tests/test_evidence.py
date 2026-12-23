import json

import pytest

from fbv3.report import evidence
from fbv3.triage import triage
from fbv3.report.bundles import export_bundle
from fbv3.common.config import ConfigError
from test_replay import saved_report
from test_triage import current_evidence


def audit(root):
    return evidence.inspect_evidence(root / "results/findings/f")


def ready_report(tmp_path):
    root, finding, _ = saved_report(tmp_path)
    (finding / "report.md").write_text("# Finding\n")
    rec = json.loads((finding / "triage.json").read_text())
    rec.update({**current_evidence(), "status": "confirmed", "project": "p",
                "input_sha256": triage.sha256(finding / "crash_input.bin"),
                "production_review": {**current_evidence()["production_review"],
                    "bundle_sha256": triage.bundle_fingerprint(finding / "reproducer")}})
    rec["security_impact"].update(input_sha256=rec["input_sha256"], bundle_sha256=rec["production_review"]["bundle_sha256"])
    triage._json(finding / "triage.json", rec)
    triage._json(finding / "build_recipe.json", {"binary": "fuzz", "runtime_sha256": triage.bundle_fingerprint(finding / "runtime")})
    summary = json.loads((root / "result.json").read_text())
    summary["triage"] = {"findings": [rec]}
    triage._json(root / "result.json", summary)
    return root, finding


def test_offline_audit_and_guarded_export_require_intact_current_evidence(tmp_path):
    root, finding = ready_report(tmp_path)
    result = audit(root)
    assert result["ok"] and result["reportable"] and all(c["ok"] for c in result["checks"].values())
    assert export_bundle(root, tmp_path / "ready.tar.gz", finding_id="f", require_reportable=True).is_file()
    (finding / "runtime/fuzz").write_bytes(b"changed binary")
    result = audit(root)
    assert not result["ok"] and not result["checks"]["runtime_hash"]["ok"]
    with pytest.raises(ConfigError, match="runtime_hash"):
        export_bundle(root, tmp_path / "must-not-exist.tar.gz", finding_id="f", require_reportable=True)
    assert not (tmp_path / "must-not-exist.tar.gz").exists()


@pytest.mark.parametrize("changed", ["build.log", "manifest.json", "reference"])
def test_optional_compiler_evidence_is_checked_before_guarded_export(tmp_path, changed):
    from fbv3.harness.build import evidence as build_evidence
    root, finding = ready_report(tmp_path)
    path = build_evidence.record(finding / "runtime", "fuzz", log="clang -DFLAG=1 fuzz.c\n",
        recipe=None, image="builder", sanitizer="address", engine="libfuzzer", language="c",
        marker="marker", provided_sources={}, staged_sources={})
    recipe = json.loads((finding / "build_recipe.json").read_text())
    recipe["compiler_evidence"] = build_evidence.references(build_evidence.read(finding / "runtime", "fuzz"), finding)
    triage._json(finding / "build_recipe.json", recipe)
    assert audit(root)["ok"]
    export_bundle(root, tmp_path / "before.tar.gz", finding_id="f", require_reportable=True)
    if changed == "reference":
        recipe["compiler_evidence"]["manifest"] = "../outside.json"
        triage._json(finding / "build_recipe.json", recipe)
    elif changed == "manifest.json":
        manifest = json.loads((path / changed).read_text())
        manifest["builder_image_reference"] = "different image"
        triage._json(path / changed, manifest)
    else:
        (path / changed).write_text("changed compiler command")
    result = audit(root)
    assert not result["ok"]
    assert not result["checks"]["compiler_evidence"]["ok"]
    with pytest.raises(ConfigError, match="compiler_evidence"):
        export_bundle(root, tmp_path / "after.tar.gz", finding_id="f", require_reportable=True)


def test_omitting_both_impact_hashes_cannot_skip_offline_integrity_check(tmp_path):
    root, finding = ready_report(tmp_path)
    record = json.loads((finding / "triage.json").read_text())
    record["security_impact"].pop("bundle_sha256")
    record["security_impact"].pop("input_sha256")
    triage._json(finding / "triage.json", record)
    result = audit(root)
    assert not result["ok"]
    assert result["checks"]["security_impact_binding"]["ok"] is False
    assert result["reportable"] is False


@pytest.mark.parametrize("field", ["production_review", "security_impact"])
def test_saved_review_context_is_hash_checked_and_portable(tmp_path, field):
    root, finding = ready_report(tmp_path)
    saved = finding / "review-evidence/context.json"
    saved.parent.mkdir()
    saved.write_text('{"replay":{"matched":true}}\n')
    record = json.loads((finding / "triage.json").read_text())
    record[field]["evidence_file"] = {"path": "review-evidence/context.json",
        "sha256": triage.sha256(saved), "workspace_path": "/ws/state/context.json"}
    triage._json(finding / "triage.json", record)
    assert audit(root)["ok"]
    export_bundle(root, tmp_path / "review.tar.gz", finding_id="f", require_reportable=True)
    saved.write_text('{"replay":{"matched":false}}\n')
    result = audit(root)
    assert not result["ok"] and not result["checks"][field + "_evidence"]["ok"]


@pytest.mark.parametrize("filename, key", [("crash_input.bin", "crash_input"),
    ("reproducer/reproduce.sh", "reviewed_reproducer"), ("../../environment/source.tar.gz", "source_archive")])
def test_audit_identifies_changed_evidence(tmp_path, filename, key):
    root, finding = ready_report(tmp_path)
    (finding / filename).write_bytes(b"changed")
    result = audit(root)
    assert not result["ok"] and not result["checks"][key]["ok"]


def test_integrity_and_upstream_readiness_are_distinct(tmp_path):
    root, finding = ready_report(tmp_path)
    rec = json.loads((finding / "triage.json").read_text())
    rec["upstream_status"] = "known_issue"
    triage._json(finding / "triage.json", rec)
    assert audit(root)["ok"]
    assert not audit(root)["reportable"]
    with pytest.raises(ConfigError, match="new_upstream_issue") as blocked:
        export_bundle(root, finding_id="f", require_reportable=True)
    assert "no existing upstream report or disposition" in str(blocked.value)
    assert "fbv3 findings " in str(blocked.value)


def test_a_verified_reproducer_without_its_review_hash_fails_the_audit(tmp_path):
    root, finding = ready_report(tmp_path)
    rec = json.loads((finding / "triage.json").read_text())
    rec.pop("production_review")
    triage._json(finding / "triage.json", rec)
    result = audit(root)
    assert not result["ok"] and not result["checks"]["reviewed_reproducer"]["ok"]


def test_harness_replay_rejects_modified_recorded_runtime(tmp_path, monkeypatch):
    from fbv3.triage import replay
    root, finding = ready_report(tmp_path)
    monkeypatch.setattr(triage, "resolve_image", lambda *a, **k: {"reference": "test-image"})
    monkeypatch.setattr(replay.docker, "kill_run_containers", lambda value: 0)
    monkeypatch.setattr(replay, "reproduce", lambda **kw: pytest.fail("modified runtime was executed"))
    (finding / "runtime/fuzz").write_bytes(b"changed")
    with pytest.raises(ConfigError, match="runtime changed"):
        replay.replay_report(root, harness=True, output=tmp_path / "out")


def test_expired_offline_audit_is_not_reported_as_an_integrity_result(tmp_path):
    from fbv3.common.time_limit import TimeLimitReached
    root, _ = ready_report(tmp_path)
    with pytest.raises(TimeLimitReached):
        evidence.inspect_evidence(root / "results/findings/f", deadline=0)
    with pytest.raises(TimeLimitReached):
        export_bundle(root, tmp_path / "partial.tar.gz", deadline=0)
    assert not (tmp_path / "partial.tar.gz").exists()
