import io
import json
import tarfile

import pytest

from fbv3 import image_transfer as transfer, triage
from fbv3.config import ConfigError

DIGEST = "a" * 64
ALIAS = "fbv3-evidence:sha256-" + DIGEST
IDENTITY = {"id": "sha256:original", "reference": "image@sha256:original", "requested": "image:tag", "content_sha256": DIGEST}


def archive(path, tags):
    value = json.dumps([{"Config": "config.json", "RepoTags": tags, "Layers": []}]).encode()
    with tarfile.open(path, "w") as tar:
        member = tarfile.TarInfo("manifest.json")
        member.size = len(value)
        tar.addfile(member, io.BytesIO(value))


def environment(tmp_path, monkeypatch):
    root = tmp_path / "report"
    triage._json(root / "results/environment/manifest.json", {"toolchain": IDENTITY, "runner": IDENTITY})
    installed, calls = {}, []
    monkeypatch.setattr(triage, "resolve_image", lambda *a, **k: dict(IDENTITY))
    monkeypatch.setattr(triage, "_image_ref", lambda ref, **k: installed.get(ref, {}))
    def docker(argv, deadline):
        calls.append(argv)
        if argv[0] == "tag":
            installed[argv[2]] = {**IDENTITY, "reference": argv[2]}
        elif argv[0] == "save":
            archive(argv[2], argv[3:])
        elif argv[0] == "load":
            installed[ALIAS] = {**IDENTITY, "id": "sha256:containerd", "reference": ALIAS}
        return ""
    monkeypatch.setattr(transfer, "_docker", docker)
    return root, installed, calls


def test_exact_images_are_deduplicated_saved_and_verified_after_load(tmp_path, monkeypatch):
    root, installed, calls = environment(tmp_path, monkeypatch)
    out = tmp_path / "images"
    saved = transfer.export_images(root, output=out)
    assert len(saved["images"]) == 1 and (out / "images.tar").is_file()
    assert calls == [["tag", "sha256:original", ALIAS], ["save", "--output", calls[1][2], ALIAS]]
    loaded = transfer.import_images(out)
    assert loaded["images"] == [{"reference": ALIAS, "id": "sha256:containerd", "content_sha256": DIGEST}]
    assert calls[-1] == ["load", "--input", str(out / "images.tar")]


def test_corrupt_or_overbroad_image_archives_never_reach_docker_load(tmp_path, monkeypatch):
    root, installed, calls = environment(tmp_path, monkeypatch)
    out = tmp_path / "images"
    transfer.export_images(root, output=out)
    archive(out / "images.tar", [ALIAS, "unrelated:latest"])
    manifest = json.loads((out / "images.json").read_text())
    manifest.update(archive_bytes=(out / "images.tar").stat().st_size, archive_sha256=triage.sha256(out / "images.tar"))
    triage._json(out / "images.json", manifest)
    with pytest.raises(ConfigError, match="tags do not match"):
        transfer.import_images(out)
    assert not any(argv[0] == "load" for argv in calls)
    (out / "images.tar").write_bytes(b"corrupt")
    with pytest.raises(ConfigError, match="SHA-256"):
        transfer.import_images(out)


def test_import_never_replaces_a_different_existing_alias(tmp_path, monkeypatch):
    root, installed, calls = environment(tmp_path, monkeypatch)
    out = tmp_path / "images"
    transfer.export_images(root, output=out)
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
