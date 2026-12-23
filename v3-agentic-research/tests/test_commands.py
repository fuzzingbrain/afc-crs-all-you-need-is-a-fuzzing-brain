import io
import json
import subprocess
import tarfile
from pathlib import Path

import pytest

from fbv3 import cli, report
from fbv3.bundles import MANIFEST, export_bundle, verify_bundle
from fbv3.config import ConfigError


def saved_run(root):
    root.mkdir()
    (root / "results/environment").mkdir(parents=True)
    (root / "results/findings/f/runtime").mkdir(parents=True)
    (root / "results/environment/source.tar.gz").write_bytes(b"source archive")
    (root / "results/findings/f/crash_input.bin").write_bytes(b"input")
    binary = root / "results/findings/f/runtime/fuzz"
    binary.write_bytes(b"runtime")
    binary.chmod(0o755)
    (binary.parent / "alias").symlink_to("fuzz")
    (root / "report.md").write_text("# Report\n")
    (root / "result.json").write_text(json.dumps({"status": "completed", "run_id": "abc", "name": "test"}))
    (root / "sessions").mkdir()
    (root / "sessions/private.txt").write_text("not part of the report bundle")
    return root


def test_export_retains_reproduction_files_modes_and_internal_links(tmp_path):
    root = saved_run(tmp_path / "run")
    out = export_bundle(root)
    assert verify_bundle(out) == {"ok": True, "run_id": "abc", "files": 11}
    with tarfile.open(out) as tar:
        names = tar.getnames()
        assert "sessions/private.txt" not in names
        assert tar.getmember("results/findings/f/runtime/fuzz").mode & 0o111
        assert tar.getmember("results/findings/f/runtime/alias").issym()
        assert tar.extractfile("results/findings/f/crash_input.bin").read() == b"input"
    with pytest.raises(ConfigError, match="already exists"):
        export_bundle(root)


def test_export_does_not_follow_external_symlinks_or_publish_partial_archive(tmp_path):
    root = saved_run(tmp_path / "run")
    (root / "results/leak").symlink_to(tmp_path / "secret")
    (tmp_path / "secret").write_text("secret")
    with pytest.raises(ConfigError, match="leaves results"):
        export_bundle(root)
    assert not (tmp_path / "run-reports.tar.gz").exists()
    assert not list(tmp_path.glob(".fbv3-export-*"))


def test_export_rejects_running_scan_and_recursive_destination(tmp_path):
    root = saved_run(tmp_path / "run")
    with pytest.raises(ConfigError, match="outside"):
        export_bundle(root, root / "results/archive.tar.gz")
    (root / "result.json").write_text('{"status":"running"}')
    with pytest.raises(ConfigError, match="finished"):
        export_bundle(root)


def test_selected_export_contains_only_requested_finding_and_optional_history(tmp_path):
    root = saved_run(tmp_path / "run")
    findings = [{"id": "f", "status": "needs_review", "upstream_feedback": [{"id": "note"}]},
                {"id": "other", "status": "confirmed", "title": "unrelated private finding"}]
    summary = json.loads((root / "result.json").read_text())
    summary.update(triage={"findings": findings}, stages=[{"secret": "unrelated private finding"}])
    (root / "result.json").write_text(json.dumps(summary))
    (root / "report.md").write_text("unrelated private finding")
    (root / "results.sarif").write_text("unrelated private finding")
    for fid in ("f", "other"):
        directory = root / "results/findings" / fid
        directory.mkdir(exist_ok=True)
        (directory / "triage.json").write_text(json.dumps(next(f for f in findings if f["id"] == fid)))
        (directory / "report.md").write_text(fid)
        history = root / "results/history" / (fid + "-old")
        history.mkdir(parents=True)
        (history / "triage.json").write_text(json.dumps({"id": fid}))
        (history / "crash_input.bin").write_bytes(fid.encode())
    (root / "results/feedback").mkdir()
    (root / "results/feedback/note.json").write_text("selected feedback")
    (root / "results/feedback/other.json").write_text("unrelated private finding")
    (root / "results/tool.json").write_text('{"version":"test"}')
    for history in (False, True):
        out = export_bundle(root, tmp_path / f"selected-{history}.tar.gz", finding_id="f", include_history=history)
        assert verify_bundle(out)["ok"]
        with tarfile.open(out) as tar:
            names = tar.getnames()
            assert "results/findings/f/runtime/fuzz" in names
            assert "results/environment/source.tar.gz" in names
            assert "results/feedback/note.json" in names
            assert "results/tool.json" in names
            assert ("results/history/f-old/crash_input.bin" in names) == history
            assert not any("other" in name for name in names)
            assert "results.sarif" not in names
            assert b"unrelated private finding" not in tar.extractfile("result.json").read()
            assert b"unrelated private finding" not in tar.extractfile("report.md").read()


@pytest.mark.parametrize("finding_id", [".", "..", "../escape", "a/b", "a\\b", "C:escape", "bad\nname"])
def test_selected_export_rejects_invalid_id_before_creating_destination(tmp_path, finding_id):
    root = saved_run(tmp_path / "run")
    with pytest.raises(ConfigError, match="finding ID"):
        export_bundle(root, tmp_path / "new-parent/archive.tar.gz", finding_id=finding_id)
    assert not (tmp_path / "new-parent").exists()


def test_selected_export_rejects_reference_to_excluded_finding(tmp_path):
    root = saved_run(tmp_path / "run")
    (root / "result.json").write_text(json.dumps({"status": "completed", "triage": {
        "findings": [{"id": "f", "status": "needs_review"}]}}))
    (root / "results/other").write_bytes(b"not selected")
    (root / "results/findings/f/foreign").symlink_to("../../other")
    with pytest.raises(ConfigError, match="target is missing"):
        export_bundle(root, finding_id="f")
    assert not (tmp_path / "run-f-report.tar.gz").exists()


def test_export_budget_expiring_during_archive_write_never_publishes_partial_file(tmp_path, monkeypatch):
    from fbv3 import bundles
    from fbv3.budget import BudgetExpired
    root = saved_run(tmp_path / "run")
    destination = tmp_path / "bounded.tar.gz"
    expired = [False]
    original_digest = bundles._digest
    def checked(*args, **kwargs):
        if expired[0]:
            raise BudgetExpired("test deadline")
        return 1
    def digest(stream, deadline=None):
        result = original_digest(stream, deadline)
        expired[0] = True
        return result
    monkeypatch.setattr(bundles, "remaining_timeout", checked)
    monkeypatch.setattr(bundles, "_digest", digest)
    with pytest.raises(BudgetExpired):
        bundles.export_bundle(root, destination, deadline=123)
    assert not destination.exists() and not list(tmp_path.glob(".fbv3-export-*"))


@pytest.mark.parametrize("name", ["../escape", "/absolute", "./alias", "report.md", "C:/escape"])
def test_verify_rejects_unsafe_or_unlisted_content(tmp_path, name):
    path = tmp_path / "bad.tar.gz"
    with tarfile.open(path, "w:gz") as tar:
        for member_name, data in [(name, b"tampered"), (MANIFEST, json.dumps({
                "format": "fbv3-report-bundle-v1", "files": {}}).encode())]:
            member = tarfile.TarInfo(member_name)
            member.size = len(data)
            tar.addfile(member, io.BytesIO(data))
    with pytest.raises(ConfigError):
        verify_bundle(path)


def test_doctor_accepts_one_login_and_never_builds(monkeypatch, capsys):
    from fbv3.runtime import auth
    from fbv3.sandbox import docker, image
    monkeypatch.setattr(docker, "run", lambda argv, **k: subprocess.CompletedProcess([], 0,
        json.dumps({"os": "linux", "architecture": "x86_64", "cpus": 2, "memory_bytes": 8 * 1024 ** 3,
                    "storage_driver": "overlay2"}).encode() if argv[:2] == ["docker", "info"] else b"27", b""))
    monkeypatch.setattr(docker, "image_exists", lambda tag: tag != image.TAG)
    monkeypatch.setattr(image, "ensure_image", lambda: pytest.fail("doctor built an image"))
    def missing():
        raise RuntimeError("not logged in")
    monkeypatch.setattr(auth, "CHECKS", {"claude": missing, "codex": lambda: "ChatGPT"})
    assert cli.main(["doctor", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["ok"]
    monkeypatch.setattr(auth, "CHECKS", {"claude": missing, "codex": missing})
    assert cli.main(["doctor", "--json"]) == 2
    capsys.readouterr()
    assert cli.main(["doctor", "--no-agent", "--json"]) == 0
    assert not next(c for c in json.loads(capsys.readouterr().out)["checks"] if c["name"] == "subscription")["required"]


def test_doctor_checks_jvm_without_requiring_native_images(monkeypatch, capsys):
    from fbv3.jvm import toolchain
    from fbv3.runtime import auth
    from fbv3.sandbox import docker, image
    monkeypatch.setattr(docker, "run", lambda argv, **kw: subprocess.CompletedProcess(argv, 0, b"29", b""))
    monkeypatch.setattr(docker, "engine_info", lambda: {"os": "linux", "architecture": "x86_64", "cpus": 2, "memory_bytes": 8 << 30})
    checked = []
    monkeypatch.setattr(docker, "image_exists", lambda tag: checked.append(tag) or tag == toolchain.IMAGE)
    monkeypatch.setattr(auth, "CHECKS", {})
    monkeypatch.setattr(toolchain, "smoke", lambda tag: "measured " + tag)
    assert cli.main(["doctor", "--language", "jvm", "--smoke", "--no-agent", "--json"]) == 0
    assert set(checked) == {toolchain.IMAGE, image.TAG}  # not the C/C++ image
    result = json.loads(capsys.readouterr().out)
    assert next(c for c in result["checks"] if c["name"] == "toolchain smoke test")["ok"]


def test_engine_resource_diagnostics_respect_outer_toolbox_cgroups(monkeypatch):
    from fbv3.commands import _effective_engine_resources
    original = Path.read_text
    def read(path, *args, **kwargs):
        if str(path) == "/sys/fs/cgroup/memory.max":
            return str(8 * 1024 ** 3)
        if str(path) == "/sys/fs/cgroup/cpu.max":
            return "200000 100000"
        return original(path, *args, **kwargs)
    monkeypatch.setattr(Path, "read_text", read)
    assert _effective_engine_resources({"memory_bytes": 64 * 1024 ** 3, "cpus": 32}) == (8 * 1024 ** 3, 2.0)


def test_runs_lists_only_saved_runs(tmp_path, capsys):
    saved_run(tmp_path / "run")
    (tmp_path / "empty").mkdir()
    assert cli.main(["runs", str(tmp_path), "--json"]) == 0
    rows = json.loads(capsys.readouterr().out)
    assert len(rows) == 1 and rows[0]["run_id"] == "abc"
    assert not (tmp_path / "empty/fbv3.sqlite").exists()


def test_watch_exits_when_the_run_finishes(monkeypatch, capsys):
    from fbv3 import commands
    states = iter([{"status": "running"}, {"status": "completed"}])
    monkeypatch.setattr(report, "load", lambda path: next(states))
    monkeypatch.setattr(commands.time, "sleep", lambda seconds: None)
    assert cli.main(["watch", "unused", "--json", "--interval", "0.01"]) == 0
    assert [json.loads(line)["status"] for line in capsys.readouterr().out.splitlines()] == ["running", "completed"]


def test_watch_keeps_following_a_retriage_on_a_finished_run(monkeypatch, capsys):
    from fbv3 import commands
    states = iter([{"status": "completed", "operation": {"running": True}}, {"status": "completed"}])
    monkeypatch.setattr(report, "load", lambda path: next(states))
    monkeypatch.setattr(commands.time, "sleep", lambda seconds: None)
    assert cli.main(["watch", "unused", "--json", "--interval", "0.01"]) == 0
    assert len(capsys.readouterr().out.splitlines()) == 2


def test_watch_once_returns_during_an_active_operation(monkeypatch, capsys):
    from fbv3 import commands
    current = {"status": "completed", "operation": {"kind": "triage", "running": True},
               "sessions": {"active": [{"role": "triager", "backend": "codex"}]}}
    monkeypatch.setattr(report, "load", lambda path: current)
    monkeypatch.setattr(commands.time, "sleep", lambda seconds: pytest.fail("one-shot status waited"))
    assert cli.main(["watch", "unused", "--once", "--json"]) == 0
    assert json.loads(capsys.readouterr().out) == current


def test_compact_watch_keeps_live_progress_without_full_evidence(monkeypatch, capsys):
    current = {"status": "completed", "operation": {"kind": "triage", "status": "running", "running": True,
        "owner": {"internal": "process identity"}}, "sessions": {"total": 3, "active": [
        {"role": "triager", "backend": "codex", "subject": "finding", "elapsed_seconds": 12}]},
        "threat_model": {"lgs": [{"name": "parsing", "description": "large private source analysis"}]},
        "triage": {"findings": [{"id": "finding", "status": "needs_review", "analysis": {
            "root_cause": "full root cause evidence", "title": "Saved finding"}}]}}
    monkeypatch.setattr(report, "load", lambda path: current)
    assert cli.main(["watch", "unused", "--once", "--compact", "--json"]) == 0
    output = capsys.readouterr().out
    result = json.loads(output)
    assert result["format"] == "fbv3-status-v1" and result["operation"]["running"]
    assert result["sessions"]["active"][0]["role"] == "triager"
    assert result["findings"][0]["title"] == "Saved finding"
    assert "full root cause evidence" not in output and "large private source analysis" not in output and "process identity" not in output
    assert cli.main(["watch", "unused", "--once", "--compact"]) == 0
    output = capsys.readouterr().out
    assert "RUN SUMMARY" in output and "Operation: triage running" in output and "Active: codex / triager / finding (12s)" in output


def test_version_identifies_installed_code_without_docker(capsys):
    assert cli.main(["version", "--json"]) == 0
    info = json.loads(capsys.readouterr().out)
    assert info["name"] == "FBv3" and len(info["code_sha256"]) == 64
    assert info["dependencies"]["fastmcp"] != "uninstalled"
