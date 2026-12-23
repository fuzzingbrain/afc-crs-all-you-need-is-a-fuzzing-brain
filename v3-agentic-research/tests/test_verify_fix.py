import json

import pytest

from fbv3 import cli, replay, triage, verify_fix
from fbv3.config import ConfigError
from test_replay import saved_report


PATCH = "--- a/parse.c\n+++ b/parse.c\n@@ -1 +1 @@\n-/* unchanged source */\n+/* candidate fix */\n"


def setup_report(tmp_path, monkeypatch, *, reviewed=True, baseline=True, patched_code=0, crash_class="", incomplete="", phase="run"):
    root, finding, image = saved_report(tmp_path)
    record = replay._read(finding / "triage.json")
    record["production_verified"] = reviewed
    record["production_review"]["checks"] = {key: {"verdict": "pass", "evidence": "checked", "citations": ["parse.c:1"]}
                                               for key in ("public_entry", "api_contract", "unchanged_target", "authentic_fault")}
    triage._json(finding / "triage.json", record)
    patch = tmp_path / "fix.diff"
    patch.write_text(PATCH)
    monkeypatch.setattr(triage, "_image_ref", lambda value, **kw: image)
    monkeypatch.setattr(replay.docker, "kill_run_containers", lambda value: 0)
    calls = []
    def run(**kwargs):
        text = (kwargs["source"] / "parse.c").read_text()
        calls.append((text, kwargs["timeout_s"]))
        original = text == "/* unchanged source */\n"
        assert original or text == "/* candidate fix */\n"
        return {"matched": original and baseline, "exit_code": 1 if original else patched_code,
                "phase": "run" if original else phase,
                "crash_class": "heap-buffer-overflow" if original else crash_class,
                "incomplete_reason": "" if original else incomplete}
    monkeypatch.setattr(triage, "run_reproducer", run)
    return root, patch, calls


def test_fix_requires_original_fault_then_fresh_clean_runs(tmp_path, monkeypatch):
    root, patch, calls = setup_report(tmp_path, monkeypatch)
    result = verify_fix.verify_fix(root, patch, output=tmp_path / "out", timeout_s=21)
    assert result["candidate_passes"] and len(calls) == 4
    assert all(timeout <= 21 for _, timeout in calls)
    assert (tmp_path / "out/baseline/source/src/parse.c").read_text() == "/* unchanged source */\n"
    assert (tmp_path / "out/patched-source/parse.c").read_text() == "/* candidate fix */\n"
    assert json.loads((tmp_path / "out/fix-verification.json").read_text())["candidate_passes"]


@pytest.mark.parametrize("baseline,reviewed,code,crash,expected", [
    (False, True, 0, "", 1), (True, False, 0, "", 1),
    (True, True, 1, "", 2), (True, True, 0, "stack-overflow", 2),
])
def test_false_success_and_unreviewed_production_are_rejected(tmp_path, monkeypatch, baseline, reviewed, code, crash, expected):
    root, patch, calls = setup_report(tmp_path, monkeypatch, baseline=baseline, reviewed=reviewed, patched_code=code, crash_class=crash)
    if not reviewed:
        with pytest.raises(ConfigError, match="independently reviewed"):
            verify_fix.verify_fix(root, patch, output=tmp_path / "out")
    else:
        assert not verify_fix.verify_fix(root, patch, output=tmp_path / "out")["candidate_passes"]
    assert len(calls) == expected
    assert not json.loads((tmp_path / "out/fix-verification.json").read_text())["candidate_passes"]


def test_documented_rejected_input_exit_code_can_be_accepted(tmp_path, monkeypatch):
    root, patch, calls = setup_report(tmp_path, monkeypatch, patched_code=2)
    assert cli.main(["verify-fix", str(root), "--patch", str(patch), "--expected-exit-code", "2", "-o", str(tmp_path / "out"), "--json"]) == 0
    assert len(calls) == 4


@pytest.mark.parametrize("code,incomplete", [(0, "build phase did not finish"), (124, ""), (125, "")])
def test_incomplete_patched_replay_cannot_count_as_a_clean_fix(tmp_path, monkeypatch, code, incomplete):
    root, patch, calls = setup_report(tmp_path, monkeypatch, patched_code=code, incomplete=incomplete)
    result = verify_fix.verify_fix(root, patch, expected_exit_codes=(code,), output=tmp_path / "out")
    assert not result["candidate_passes"] and len(calls) == 2
    assert not result["attempts"][0]["clean"]


@pytest.mark.parametrize("phase", [None, "", "unknown", "input", "build"])
def test_fix_requires_evidence_that_the_patched_program_was_executed(tmp_path, monkeypatch, phase):
    root, patch, calls = setup_report(tmp_path, monkeypatch, phase=phase)
    result = verify_fix.verify_fix(root, patch, output=tmp_path / "out")
    assert not result["candidate_passes"] and len(calls) == 2
    assert not result["attempts"][0]["clean"]
    if phase in (None, "", "unknown"):
        assert "execution-phase evidence" in result["reason"]


def test_attaching_fix_evidence_rechecks_incomplete_attempts(tmp_path, monkeypatch):
    root, patch, _ = setup_report(tmp_path, monkeypatch)
    out = tmp_path / "verified"
    result = verify_fix.verify_fix(root, patch, output=out)
    result["attempts"][0]["incomplete_reason"] = "build phase did not finish"
    triage._json(out / "fix-verification.json", result)
    with pytest.raises(ConfigError, match="did not pass"):
        verify_fix.inspect_saved(out, replay._read(root / "results/findings/f/triage.json"),
                                replay._read(root / "results/environment/manifest.json"))


def test_bad_patch_is_preserved_and_never_runs_candidate(tmp_path, monkeypatch):
    root, patch, calls = setup_report(tmp_path, monkeypatch)
    patch.write_text(PATCH.replace("unchanged source", "wrong source"))
    with pytest.raises(ConfigError, match="does not apply"):
        verify_fix.verify_fix(root, patch, output=tmp_path / "out")
    assert len(calls) == 1
    assert (tmp_path / "out/patch.diff").read_bytes() == patch.read_bytes()
    assert "does not apply" in json.loads((tmp_path / "out/fix-verification.json").read_text())["error"]


def test_expired_budget_never_starts_another_candidate(tmp_path, monkeypatch):
    from fbv3 import budget
    root, patch, calls = setup_report(tmp_path, monkeypatch)
    clock = [100.0]
    monkeypatch.setattr(budget.time, "monotonic", lambda: clock[0])
    original = triage.run_reproducer
    def consume_budget(**kwargs):
        result = original(**kwargs)
        clock[0] = 161.0
        return result
    monkeypatch.setattr(triage, "run_reproducer", consume_budget)
    with pytest.raises(budget.BudgetExpired):
        verify_fix.verify_fix(root, patch, budget=1, output=tmp_path / "out")
    assert len(calls) == 1
    assert not (tmp_path / "out/patched-source").exists()


def test_fix_result_can_be_attached_and_exported_without_changing_official_status(tmp_path, monkeypatch):
    import tarfile
    from fbv3 import disclosure
    from fbv3.bundles import export_bundle, verify_bundle
    from fbv3.store import Store
    root, patch, calls = setup_report(tmp_path, monkeypatch)
    out = tmp_path / "verified"
    result = verify_fix.verify_fix(root, patch, output=out)
    assert result["candidate_passes"]
    directory = root / "results/findings/f"
    record = replay._read(directory / "triage.json")
    store = Store(root)
    store.start_run("test", {"name": "test", "project": "lib"})
    cid, _ = store.add_crash("f", 1, "heap-buffer-overflow|parse@parse.c:42", "one", artifact=str(directory / "crash_input.bin"))
    record.update(harness="f", project="lib", status="confirmed", crash_ids=[cid],
                  evidence_packaging={"complete": True}, report="results/findings/f/report.md")
    store.set_triage("f", "f", "confirmed", record)
    store.end_run("completed")
    store.close()
    attached = disclosure.update(root, "f", {}, verification=out)
    assert attached["status"] == "recorded" and attached["fix"]["status"] == ""
    assert attached["fix"]["verification_passed"]
    saved = directory / attached["fix"]["verification_file"]
    assert saved.is_file()
    assert (saved.parent / "evidence/crash_input.bin").read_bytes() == b"input"
    archive = export_bundle(root, finding_id="f")
    verify_bundle(archive)
    with tarfile.open(archive) as bundle:
        assert "results/findings/f/" + attached["fix"]["verification_file"] in bundle.getnames()
    (out / "patch.diff").write_text("changed")
    with pytest.raises(ConfigError, match="changed"):
        disclosure.update(root, "f", {}, verification=out)


def test_exported_multi_finding_input_does_not_leak_into_fix_result(tmp_path, monkeypatch):
    from fbv3.bundles import export_bundle
    root, patch, calls = setup_report(tmp_path, monkeypatch)
    other = root / "results/findings/other"
    other.mkdir()
    triage._json(other / "triage.json", {"id": "other"})
    (other / "private.txt").write_text("unrelated finding")
    archive = export_bundle(root)
    result = verify_fix.verify_fix(archive, patch, finding_id="f", output=tmp_path / "out")
    assert result["candidate_passes"]
    assert not (tmp_path / "out/baseline/report").exists()
    assert not list((tmp_path / "out").rglob("private.txt"))


def test_retriage_keeps_old_fix_evidence_bound_to_its_original_review(tmp_path, monkeypatch):
    import copy
    import shutil
    from fbv3 import disclosure, evidence
    root, patch, _ = setup_report(tmp_path, monkeypatch)
    out = tmp_path / "verified"
    verify_fix.verify_fix(root, patch, output=out)
    directory = root / "results/findings/f"
    previous = replay._read(directory / "triage.json")
    environment = replay._read(root / "results/environment/manifest.json")
    destination = directory / "disclosure/fix-verifications/old"
    shutil.copytree(out, destination)
    previous["disclosure"] = {"fix": {"verification_file": "disclosure/fix-verifications/old/fix-verification.json",
        "verification_sha256": triage.sha256(destination / "fix-verification.json"), "verification_passed": True}}
    changed_patch = copy.deepcopy(previous)
    changed_patch["disclosure"]["fix"]["patch_sha256"] = "different patch"
    assert disclosure.archive_superseded_verification(changed_patch, directory, environment, previous=previous)
    assert "verification_file" not in changed_patch["disclosure"]["fix"]
    current = copy.deepcopy(previous)
    (directory / "reproducer/new-review.txt").write_text("new reproducer revision")
    current["production_review"]["bundle_sha256"] = triage.bundle_fingerprint(directory / "reproducer")
    triage._json(root / "results/history/previous/triage.json", previous)
    assert disclosure.archive_superseded_verification(current, directory, environment)
    fix = current["disclosure"]["fix"]
    assert "verification_file" not in fix and len(fix["verification_history"]) == 1
    assert "verification_file" in previous["disclosure"]["fix"]
    assert not disclosure.archive_superseded_verification(current, directory, environment)
    triage._json(directory / "triage.json", current)
    inspected = evidence.inspect_evidence(directory)
    assert inspected["checks"]["historical_fix_verification_1"]["ok"]
    assert any("do not verify the current" in warning for warning in inspected["warnings"])
    (destination / "patch.diff").write_text("changed after verification")
    assert not evidence.inspect_evidence(directory)["checks"]["historical_fix_verification_1"]["ok"]
