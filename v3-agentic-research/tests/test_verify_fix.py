import json

import pytest

from fbv3 import cli, replay, triage, policy as upstream, verify_fix
from fbv3.config import ConfigError
from test_replay import saved_report


PATCH = "--- a/parse.c\n+++ b/parse.c\n@@ -1 +1 @@\n-/* unchanged source */\n+/* candidate fix */\n"


def setup_report(tmp_path, monkeypatch, *, reviewed=True, baseline=True, patched_code=0, crash_class=""):
    root, finding, image = saved_report(tmp_path)
    record = replay._read(finding / "triage.json")
    record["production_verified"] = reviewed
    record["production_review"]["checks"] = {key: {"verdict": "pass", "evidence": "checked", "citations": ["parse.c:1"]}
                                               for key in upstream.PRODUCTION_CHECKS}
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
                "crash_class": "heap-buffer-overflow" if original else crash_class}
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
