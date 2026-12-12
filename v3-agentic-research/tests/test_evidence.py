import json

import pytest

from fbv3 import cli, evidence, triage
from fbv3.bundles import export_bundle
from fbv3.config import ConfigError
from test_replay import saved_report
from test_triage import current_evidence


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


def test_offline_audit_and_guarded_export_require_intact_current_evidence(tmp_path, capsys):
    root, finding = ready_report(tmp_path)
    result = evidence.audit_report(root, require_reportable=True)
    assert result["ok"] and all(c["ok"] for c in result["findings"][0]["checks"].values())
    out = export_bundle(root, finding_id="f", require_reportable=True)
    assert cli.main(["verify-report", str(out), "--require-reportable", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["ok"]
    (finding / "runtime/fuzz").write_bytes(b"changed binary")
    result = evidence.audit_report(root)
    assert not result["ok"] and not result["findings"][0]["checks"]["runtime_hash"]["ok"]
    with pytest.raises(ConfigError, match="runtime_hash"):
        export_bundle(root, tmp_path / "must-not-exist.tar.gz", finding_id="f", require_reportable=True)
    assert not (tmp_path / "must-not-exist.tar.gz").exists()


@pytest.mark.parametrize("changed", ["build.log", "manifest.json", "reference"])
def test_optional_compiler_evidence_is_checked_before_guarded_export(tmp_path, changed):
    from fbv3.build import evidence as build_evidence
    root, finding = ready_report(tmp_path)
    path = build_evidence.record(finding / "runtime", "fuzz", log="clang -DFLAG=1 fuzz.c\n",
        recipe=None, image="builder", sanitizer="address", engine="libfuzzer", language="c",
        marker="marker", provided_sources={}, staged_sources={})
    recipe = json.loads((finding / "build_recipe.json").read_text())
    recipe["compiler_evidence"] = build_evidence.references(build_evidence.read(finding / "runtime", "fuzz"), finding)
    triage._json(finding / "build_recipe.json", recipe)
    assert evidence.audit_report(root)["ok"]
    exported = export_bundle(root, tmp_path / "before.tar.gz", finding_id="f", require_reportable=True)
    assert evidence.audit_report(exported, require_reportable=True)["ok"]
    if changed == "reference":
        recipe["compiler_evidence"]["manifest"] = "../outside.json"
        triage._json(finding / "build_recipe.json", recipe)
    elif changed == "manifest.json":
        manifest = json.loads((path / changed).read_text())
        manifest["builder_image_reference"] = "different image"
        triage._json(path / changed, manifest)
    else:
        (path / changed).write_text("changed compiler command")
    result = evidence.audit_report(root)
    assert not result["ok"]
    assert not result["findings"][0]["checks"]["compiler_evidence"]["ok"]
    with pytest.raises(ConfigError, match="compiler_evidence"):
        export_bundle(root, tmp_path / "after.tar.gz", finding_id="f", require_reportable=True)


def test_omitting_both_impact_hashes_cannot_skip_offline_integrity_check(tmp_path):
    root, finding = ready_report(tmp_path)
    record = json.loads((finding / "triage.json").read_text())
    record["security_impact"].pop("bundle_sha256")
    record["security_impact"].pop("input_sha256")
    triage._json(finding / "triage.json", record)
    result = evidence.audit_report(root)
    assert not result["ok"]
    assert result["findings"][0]["checks"]["security_impact_binding"]["ok"] is False
    assert result["findings"][0]["reportable"] is False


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
    assert evidence.audit_report(root)["ok"]
    exported = export_bundle(root, tmp_path / "review.tar.gz", finding_id="f", require_reportable=True)
    assert evidence.audit_report(exported, require_reportable=True)["ok"]
    saved.write_text('{"replay":{"matched":false}}\n')
    result = evidence.audit_report(root)
    assert not result["ok"] and not result["findings"][0]["checks"][field + "_evidence"]["ok"]


@pytest.mark.parametrize("filename, key", [("crash_input.bin", "crash_input"),
    ("reproducer/reproduce.sh", "reviewed_reproducer"), ("../../environment/source.tar.gz", "source_archive")])
def test_audit_identifies_changed_evidence(tmp_path, filename, key):
    root, finding = ready_report(tmp_path)
    (finding / filename).write_bytes(b"changed")
    result = evidence.audit_report(root)
    assert not result["ok"] and not result["findings"][0]["checks"][key]["ok"]


def test_integrity_and_upstream_readiness_are_distinct(tmp_path):
    root, finding = ready_report(tmp_path)
    rec = json.loads((finding / "triage.json").read_text())
    rec["upstream_status"] = "known_issue"
    triage._json(finding / "triage.json", rec)
    assert evidence.audit_report(root)["ok"]
    assert not evidence.audit_report(root, require_reportable=True)["ok"]
    with pytest.raises(ConfigError, match="new_upstream_issue") as blocked:
        export_bundle(root, finding_id="f", require_reportable=True)
    assert "no existing upstream report or disposition" in str(blocked.value)
    assert "fbv3 findings " in str(blocked.value)


def test_old_reports_explicitly_disclose_unrecorded_runtime_hash(tmp_path):
    root, finding, _ = saved_report(tmp_path)
    (finding / "report.md").write_text("report")
    result = evidence.audit_report(root)
    assert result["ok"]
    assert "no recorded runtime hash" in result["findings"][0]["warnings"][0]


def test_legacy_reproducer_without_a_review_hash_is_distinguished_from_current_corruption(tmp_path):
    root, finding = ready_report(tmp_path)
    rec = json.loads((finding / "triage.json").read_text())
    rec.pop("verification_version")
    rec.pop("production_review")
    rec.pop("security_impact")
    triage._json(finding / "triage.json", rec)
    result = evidence.audit_report(root)
    assert result["ok"] and not result["findings"][0]["reportable"]
    assert result["findings"][0]["checks"]["legacy_production_reproducer"]["ok"]
    assert any("no independent production-review fingerprint" in value for value in result["findings"][0]["warnings"])
    rec["verification_version"] = current_evidence()["verification_version"]
    triage._json(finding / "triage.json", rec)
    result = evidence.audit_report(root)
    assert not result["ok"] and not result["findings"][0]["checks"]["reviewed_reproducer"]["ok"]


def test_harness_replay_rejects_modified_recorded_runtime(tmp_path, monkeypatch):
    from fbv3 import replay
    root, finding = ready_report(tmp_path)
    monkeypatch.setattr(triage, "resolve_image", lambda *a, **k: {"reference": "test-image"})
    monkeypatch.setattr(replay.docker, "kill_run_containers", lambda value: 0)
    monkeypatch.setattr(replay, "reproduce", lambda **kw: pytest.fail("modified runtime was executed"))
    (finding / "runtime/fuzz").write_bytes(b"changed")
    with pytest.raises(ConfigError, match="runtime changed"):
        replay.replay_report(root, harness=True, output=tmp_path / "out")


def test_expired_offline_audit_budget_is_not_reported_as_an_integrity_result(tmp_path):
    from fbv3.budget import BudgetExpired
    root, _ = ready_report(tmp_path)
    with pytest.raises(BudgetExpired):
        evidence.audit_report(root, deadline=0)
    with pytest.raises(BudgetExpired):
        export_bundle(root, tmp_path / "partial.tar.gz", deadline=0)
    assert not (tmp_path / "partial.tar.gz").exists()
