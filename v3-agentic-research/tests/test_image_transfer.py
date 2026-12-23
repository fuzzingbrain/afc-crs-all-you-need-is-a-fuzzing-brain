import io
import gzip
import json
import os
import sys
import tarfile
import time

import pytest

from fbv3.triage import image_transfer as transfer, triage
from fbv3.common.config import ConfigError
from fbv3.common.time_limit import TimeLimitReached

DIGEST = "a" * 64
ALIAS = "fbv3-evidence:sha256-" + DIGEST
IDENTITY = {"id": "sha256:original", "reference": "image@sha256:original", "requested": "image:tag", "content_sha256": DIGEST}


def archive(path, tags):
    value = json.dumps([{"Config": "config.json", "RepoTags": tags, "Layers": []}]).encode()
    with tarfile.open(path, "w") as tar:
        member = tarfile.TarInfo("manifest.json")
        member.size = len(value)
        tar.addfile(member, io.BytesIO(value))


def soon():
    return time.monotonic() + 60


def environment(tmp_path, monkeypatch, *, save=True):
    root = tmp_path / "report"
    triage._json(root / "results/findings/f/triage.json", {"id": "f", "verification_environment": {"toolchain": IDENTITY, "runner": IDENTITY}})
    installed, calls = {}, []
    monkeypatch.setattr(triage, "resolve_image", lambda *a, **k: dict(IDENTITY))
    monkeypatch.setattr(triage, "_image_ref", lambda ref, **k: installed.get(ref, {}))
    def docker(argv, deadline):
        calls.append(argv)
        if argv[0] == "tag":
            installed[argv[2]] = {**IDENTITY, "reference": argv[2]}
        elif argv[0] == "load":
            installed[ALIAS] = {**IDENTITY, "id": "sha256:containerd", "reference": ALIAS}
        return ""
    monkeypatch.setattr(transfer, "_docker", docker)
    if save:
        monkeypatch.setattr(transfer, "_save_archive", lambda path, tags, deadline: calls.append(["save", *tags]) or archive(path, tags))
    return root, installed, calls


def test_exact_images_are_deduplicated_saved_and_verified_after_load(tmp_path, monkeypatch):
    root, installed, calls = environment(tmp_path, monkeypatch)
    out = tmp_path / "images"
    saved = transfer.export_images(root, out, deadline=soon())
    assert len(saved["images"]) == 1 and (out / "images.tar.gz").is_file()
    assert calls == [["tag", "sha256:original", ALIAS], ["save", ALIAS]]
    loaded = transfer.import_images(out)
    assert loaded["images"] == [{"reference": ALIAS, "id": "sha256:containerd", "content_sha256": DIGEST}]
    assert calls[-1] == ["load", "--input", str(out / "images.tar.gz")]


def test_clean_run_images_do_not_require_a_finding(tmp_path, monkeypatch):
    root, _, calls = environment(tmp_path, monkeypatch)
    (root / "results/findings/f/triage.json").unlink()
    triage._json(root / "results/runtime-environment.json", {"format": "fbv3-runtime-environment-v2", "images": {"image": IDENTITY}})
    result = transfer.export_images(root, tmp_path / "images", deadline=soon())
    assert len(result["images"]) == 1 and calls[-1][0] == "save"
    triage._json(root / "results/runtime-environment.json", {
        "format": "fbv3-runtime-environment-v2", "images": {"image": {"requested": "image"}}})
    with pytest.raises(ConfigError, match="no exact"):
        transfer.export_images(root, tmp_path / "incomplete", deadline=soon())


def fake_docker(tmp_path, monkeypatch, body):
    program = tmp_path / "emit_archive.py"
    program.write_text(body)
    if os.name == "nt":
        (tmp_path / "docker.cmd").write_text(f'@"{sys.executable}" "{program}" %*\r\n')
    else:
        command = tmp_path / "docker"
        command.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{program}" "$@"\n')
        command.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path) + os.pathsep + os.environ.get("PATH", ""))


def test_compressed_export_streams_the_external_command_without_a_plain_copy(tmp_path, monkeypatch):
    source = tmp_path / "docker-format.tar"
    archive(source, [ALIAS])
    fake_docker(tmp_path, monkeypatch, "import pathlib,sys\n"
                "assert sys.argv[1:3] == ['image','save']\n"
                f"sys.stdout.buffer.write(pathlib.Path({str(source)!r}).read_bytes())\n")
    output = tmp_path / "images.tar.gz"
    transfer._save_archive(output, [ALIAS], time.monotonic() + 30)
    assert gzip.decompress(output.read_bytes()) == source.read_bytes()
    assert not (tmp_path / "images.tar").exists()
    transfer._archive_tags(output, {ALIAS})


def test_failed_image_stream_leaves_no_deliverable_archive(tmp_path, monkeypatch):
    root, _, _ = environment(tmp_path, monkeypatch, save=False)
    fake_docker(tmp_path, monkeypatch, "import sys\n"
                "sys.stdout.buffer.write(b'partial image bytes')\n"
                "print('image export interrupted', file=sys.stderr)\nsys.exit(7)\n")
    out = tmp_path / "images"
    with pytest.raises(ConfigError, match="image export interrupted"):
        transfer.export_images(root, out, deadline=soon())
    assert not out.exists() and not list(tmp_path.glob(".fbv3-images-*"))


def test_image_stream_deadline_reaps_the_external_process_tree(tmp_path, monkeypatch):
    from test_process_tree import alive
    root, _, _ = environment(tmp_path, monkeypatch, save=False)
    child_pid = tmp_path / "child.pid"
    fake_docker(tmp_path, monkeypatch, "import pathlib,subprocess,sys,time\n"
                "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
                f"pathlib.Path({str(child_pid)!r}).write_text(str(p.pid))\n"
                "time.sleep(60)\n")
    with pytest.raises(TimeLimitReached, match="did not finish within the time limit"):
        transfer.export_images(root, tmp_path / "images", deadline=time.monotonic() + 0.08)
    assert not (tmp_path / "images").exists() and not list(tmp_path.glob(".fbv3-images-*"))
    pid = int(child_pid.read_text())
    deadline = time.monotonic() + 2
    while alive(pid) and time.monotonic() < deadline:
        time.sleep(0.02)
    assert not alive(pid), "the image export deadline left a child process running"


def test_corrupt_or_overbroad_image_archives_never_reach_docker_load(tmp_path, monkeypatch):
    root, installed, calls = environment(tmp_path, monkeypatch)
    out = tmp_path / "images"
    transfer.export_images(root, out, deadline=soon())
    archive(out / "images.tar.gz", [ALIAS, "unrelated:latest"])
    manifest = json.loads((out / "images.json").read_text())
    manifest.update(archive_bytes=(out / "images.tar.gz").stat().st_size, archive_sha256=triage.sha256(out / "images.tar.gz"))
    triage._json(out / "images.json", manifest)
    with pytest.raises(ConfigError, match="tags do not match"):
        transfer.import_images(out)
    assert not any(argv[0] == "load" for argv in calls)
    (out / "images.tar.gz").write_bytes(b"corrupt")
    with pytest.raises(ConfigError, match="SHA-256"):
        transfer.import_images(out)


def test_import_never_replaces_a_different_existing_alias(tmp_path, monkeypatch):
    root, installed, calls = environment(tmp_path, monkeypatch)
    out = tmp_path / "images"
    transfer.export_images(root, out, deadline=soon())
    installed[ALIAS] = {"id": "other", "content_sha256": "b" * 64}
    with pytest.raises(ConfigError, match="unrelated"):
        transfer.import_images(out)
    assert not any(argv[0] == "load" for argv in calls)


def test_report_image_resolution_finds_verified_offline_transfer_alias(monkeypatch):
    monkeypatch.setattr(triage, "_image_ref", lambda ref, **k: {"id": "new-engine-id", "content_sha256": DIGEST,
        "reference": ALIAS} if ref == ALIAS else {})
    resolved = triage.resolve_image(IDENTITY, "image:tag")
    assert resolved["reference"] == ALIAS and not resolved["changed"]


def test_oci_index_cannot_hide_extra_image_names(tmp_path):
    path = tmp_path / "oci.tar"
    archive(path, [ALIAS])
    def index(name):
        value = json.dumps({"schemaVersion": 2, "manifests": [{"annotations": {
            "io.containerd.image.name": name,
            "org.opencontainers.image.ref.name": name.rsplit(":", 1)[-1]}}]}).encode()
        with tarfile.open(path, "a") as tar:
            item = tarfile.TarInfo("index.json")
            item.size = len(value)
            tar.addfile(item, io.BytesIO(value))
    index("docker.io/library/" + ALIAS)
    transfer._archive_tags(path, {ALIAS})
    archive(path, [ALIAS])
    index("unrelated:latest")
    with pytest.raises(ConfigError, match="OCI archive names"):
        transfer._archive_tags(path, {ALIAS})


def test_reproduce_finds_the_images_an_export_put_beside_its_archive(tmp_path):
    assert transfer.images_beside(tmp_path / "run-reports.tar.gz") == tmp_path / "run-reports.images"
