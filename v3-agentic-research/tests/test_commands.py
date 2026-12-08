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
    monkeypatch.setattr(docker, "run", lambda *a, **k: subprocess.CompletedProcess([], 0, b"27", b""))
    monkeypatch.setattr(docker, "image_exists", lambda tag: tag != image.TAG)
    monkeypatch.setattr(image, "ensure_image", lambda: pytest.fail("doctor built an image"))
    def missing():
        raise RuntimeError("not logged in")
    monkeypatch.setattr(auth, "CHECKS", {"claude": missing, "codex": lambda: "ChatGPT"})
    assert cli.main(["doctor", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["ok"]
    monkeypatch.setattr(auth, "CHECKS", {"claude": missing, "codex": missing})
    assert cli.main(["doctor", "--json"]) == 2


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


def test_version_identifies_installed_code_without_docker(capsys):
    assert cli.main(["version", "--json"]) == 0
    info = json.loads(capsys.readouterr().out)
    assert info["name"] == "FBv3" and len(info["code_sha256"]) == 64
    assert info["dependencies"]["fastmcp"] != "uninstalled"
