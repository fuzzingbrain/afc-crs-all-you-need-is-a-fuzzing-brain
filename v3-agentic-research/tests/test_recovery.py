import json
import os
import subprocess
import sys

import pytest

from fbv3 import cli, recovery, report
from fbv3.config import ConfigError
from fbv3.locks import file_lock
from fbv3.runtime import process
from fbv3.store import Store


def interrupted(root, *, legacy=False):
    store = Store(root)
    run_id = store.start_run("test", {})
    if not legacy:
        store._x("INSERT INTO run_metadata (key,value) VALUES ('scan_lock_version','1')")
    return store, run_id


@pytest.fixture
def engine(monkeypatch):
    cleaned = []
    monkeypatch.setattr(recovery.docker, "run", lambda *a, **k: subprocess.CompletedProcess([], 0, b"", b""))
    monkeypatch.setattr(recovery.docker, "kill_run_containers", lambda run_id: cleaned.append(run_id) or 2)
    return cleaned


def test_recovery_refuses_an_active_owner_even_with_force(tmp_path, engine):
    store, _ = interrupted(tmp_path)
    store.close()
    reserve = tmp_path / ".fbv3-reserve-12345678"
    reserve.write_bytes(b"reserved")
    with file_lock(tmp_path / ".fbv3-edit.lock", "scan"):
        with pytest.raises(ConfigError, match="another operation"):
            recovery.recover(tmp_path, force=True)
    assert not engine
    assert reserve.read_bytes() == b"reserved"


def test_recovery_preserves_findings_and_writes_all_report_formats(tmp_path, engine, capsys):
    store, run_id = interrupted(tmp_path)
    artifact = tmp_path / "lg/f/artifacts/crash.bin"
    artifact.parent.mkdir(parents=True)
    artifact.write_bytes(b"preserved")
    store.add_crash("f", "heap-buffer-overflow|parse@p.c:1", "sig", artifact=str(artifact), crash_class="heap-buffer-overflow")
    store.close()
    reserve = tmp_path / ".fbv3-reserve-12345678"
    reserve.write_bytes(b"reserved")
    customer = tmp_path / ".fbv3-reserve-customer-notes"
    customer.write_bytes(b"keep")
    customer_directory = tmp_path / ".fbv3-reserve-87654321"
    customer_directory.mkdir()
    (customer_directory / "notes").write_bytes(b"keep directory")
    assert cli.main(["recover", str(tmp_path), "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["recovered"] and result["removed_containers"] == 2 and engine == [run_id]
    assert artifact.read_bytes() == b"preserved"
    assert not reserve.exists() and customer.read_bytes() == b"keep"
    assert (customer_directory / "notes").read_bytes() == b"keep directory"
    assert report.load(tmp_path)["status"] == "incomplete"
    assert all((tmp_path / name).is_file() for name in ("report.md", "report.html", "results.sarif", "result.json"))
    assert not recovery.recover(tmp_path)["recovered"]


def test_legacy_recovery_requires_explicit_force(tmp_path, engine):
    store, _ = interrupted(tmp_path, legacy=True)
    store.close()
    with pytest.raises(ConfigError, match="older run"):
        recovery.recover(tmp_path)
    assert recovery.recover(tmp_path, force=True)["recovered"]


def test_explicit_report_refresh_preserves_finished_status_without_docker(tmp_path, engine, capsys):
    store, _ = interrupted(tmp_path)
    store.end_run("completed")
    store.close()
    recovery.recover(tmp_path)
    assert not recovery.recover(tmp_path)["recovered"]
    assert cli.main(["recover", str(tmp_path), "--refresh-reports", "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["report_repaired"] and result["status"] == "completed" and not engine


def test_finished_run_with_interrupted_report_generation_is_repaired_offline(tmp_path, engine):
    store, run_id = interrupted(tmp_path)
    store._x("INSERT INTO run_metadata (key,value) VALUES ('finalization_state','pending')")
    store._x("INSERT INTO run_metadata (key,value) VALUES ('finalization_context',?)",
             (json.dumps({"stages": ["directed"], "logic_groups": [{"lg": "parse", "seeds": 7}]}),))
    store.end_run("completed")
    store.close()
    (tmp_path / "result.json").write_text('{"partial":')
    assert report.load(tmp_path)["run_id"] == run_id
    result = recovery.recover(tmp_path)
    assert result["recovered"] and result["report_repaired"] and result["status"] == "completed"
    assert not engine
    summary = report.load(tmp_path)
    assert summary["stages"] == ["directed"] and summary["logic_groups"][0]["seeds"] == 7
    assert all((tmp_path / name).is_file() for name in ("report.md", "report.html", "results.sarif", "result.json"))
    assert not recovery.recover(tmp_path)["recovered"]


@pytest.mark.parametrize("scan_status,scan_reason", [("completed", ""), ("incomplete", "time budget exhausted")])
@pytest.mark.parametrize("failed_step", ["html", "crash_package"])
def test_report_write_failure_is_incomplete_until_offline_repair(tmp_path, engine, monkeypatch, scan_status, scan_reason, failed_step):
    from fbv3 import html_report, run as runmod
    from fbv3.config import Task
    root = tmp_path / "run"
    runner = runmod.Runner(Task.from_dict({"name": "delivery", "project": "parser", "stages": []}), out_dir=root)
    runner.run_id = runner.store.start_run("delivery", runner.task.to_dict())
    runner._stages = ["directed"]
    target, attribute = (html_report, "write") if failed_step == "html" else (report, "package")
    real_write = getattr(target, attribute)
    def failed(*args, **kwargs):
        raise OSError("report destination temporarily unavailable")
    monkeypatch.setattr(target, attribute, failed)
    result = runner._finish(scan_status, scan_reason, "")
    assert result["status"] == "incomplete" and "report generation failed" in result["end_reason"]
    assert report.pending_refresh(root)
    assert report.load(root)["status"] == "incomplete"
    assert (root / "result.json").is_file()
    assert (root / "report.md").is_file()
    assert (root / "report.html").is_file() == (failed_step == "crash_package")
    monkeypatch.setattr(target, attribute, real_write)
    repaired = recovery.recover(root)
    assert repaired["report_repaired"] and repaired["status"] == scan_status
    loaded = report.load(root)
    assert loaded["status"] == scan_status and loaded["end_reason"] == scan_reason
    assert all((root / name).is_file() for name in ("report.md", "report.html", "summary.html", "results.sarif", "result.json"))
    assert not report.pending_refresh(root)


@pytest.mark.parametrize("scan_status,scan_reason", [("completed", ""), ("incomplete", "JVM exploration budget exhausted")])
@pytest.mark.parametrize("failed_step", ["html", "crash_package"])
def test_jvm_report_write_failure_can_be_repaired_offline(tmp_path, engine, monkeypatch, scan_status, scan_reason, failed_step):
    import time
    from fbv3 import html_report
    from fbv3.config import Task
    from fbv3.jvm.runner import Campaign
    root = tmp_path / "jvm"
    campaign = Campaign(Task.from_dict({"name": "delivery", "project": "parser", "language": "jvm", "stages": []}),
                        root, "unused-image", None)
    campaign.source.mkdir()
    target, attribute = (html_report, "write") if failed_step == "html" else (report, "package")
    original = getattr(target, attribute)
    def fail(*args, **kwargs):
        raise OSError("report destination temporarily unavailable")
    monkeypatch.setattr(target, attribute, fail)
    try:
        result = campaign.finish(scan_status, scan_reason, [], time.monotonic())
    finally:
        campaign.store.close()
    assert result["status"] == "incomplete" and "report generation failed" in result["end_reason"]
    assert report.pending_refresh(root)
    assert report.load(root)["status"] == "incomplete"
    assert (root / "result.json").is_file() and (root / "report.md").is_file()
    monkeypatch.setattr(target, attribute, original)
    repaired = recovery.recover(root)
    assert repaired["report_repaired"] and repaired["status"] == scan_status
    loaded = report.load(root)
    assert loaded["status"] == scan_status and loaded["end_reason"] == scan_reason
    assert all((root / name).is_file() for name in ("report.md", "report.html", "summary.html", "results.sarif", "result.json"))
    assert not report.pending_refresh(root)


@pytest.mark.skipif(not process.identity(os.getpid()), reason="Linux process identity required")
def test_recovery_stops_only_the_recorded_isolated_process(tmp_path, engine):
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"], start_new_session=True)
    try:
        saved = process.identity(child.pid)
        assert saved and process.stop_owned({**saved, "start_ticks": "wrong"}) == "gone"
        assert child.poll() is None
        store, _ = interrupted(tmp_path)
        store.start_session("active", "finder", "codex", "directed")
        store.record_session_process("active", child.pid)
        store.close()
        result = recovery.recover(tmp_path)
        assert result["processes"] == [{"session_id": "active", "state": "stopped"}]
        assert child.wait(timeout=5) < 0
        store = Store(tmp_path)
        assert store.sessions()[0]["status"] == "interrupted"
        store.close()
    finally:
        if child.poll() is None:
            child.kill()
        child.wait(timeout=5)


def test_foreign_processes_are_never_signalled(tmp_path, engine, monkeypatch):
    store, _ = interrupted(tmp_path)
    store.start_session("other", "finder", "codex", "directed")
    store._x("INSERT INTO session_processes (session_id,data) VALUES (?,?)", ("other", json.dumps({"pid": 9999, "boot_id": "elsewhere"})))
    store.close()
    monkeypatch.setattr(process.os, "killpg", lambda *a: pytest.fail("foreign process signalled"))
    with pytest.raises(ConfigError, match="ownership"):
        recovery.recover(tmp_path)
    assert recovery.recover(tmp_path, force=True)["processes"][0]["state"] == "foreign"


@pytest.mark.skipif(not process.identity(os.getpid()), reason="Linux process identity required")
def test_recovery_cleans_an_abandoned_retriage_without_changing_scan_status(tmp_path, engine):
    from fbv3 import operations
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"], start_new_session=True)
    try:
        store, run_id = interrupted(tmp_path)
        store.end_run("completed")
        operations.start(store, "triage", subject="finding")
        store.start_session("retriage", "triager", "codex", "triage")
        store.record_session_process("retriage", child.pid)
        store.close()
        result = recovery.recover(tmp_path)
        assert result["status"] == "completed" and result["removed_containers"] == 2
        assert result["processes"] == [{"session_id": "retriage", "state": "stopped"}]
        assert child.wait(timeout=5) < 0 and engine == [run_id]
        assert not report._metadata_value(tmp_path, "active_operation")
        assert json.loads(report._metadata_value(tmp_path, "last_operation"))["status"] == "interrupted"
        assert not report.pending_refresh(tmp_path)
    finally:
        if child.poll() is None:
            child.kill()
        child.wait(timeout=5)
