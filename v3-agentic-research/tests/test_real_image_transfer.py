"""Opt-in offline-image delivery from an already completed real clean scan."""

import hashlib
import json
import os
import subprocess
import tarfile
import uuid
from pathlib import Path

import pytest

from business_helpers import run_cli
from fbv3.common.config import ConfigError
from fbv3.triage.image_transfer import images_beside, import_images

pytestmark = pytest.mark.docker


def inspect_image(reference):
    result = subprocess.run(["docker", "image", "inspect", reference], capture_output=True,
                            text=True, check=True, timeout=60)
    item = json.loads(result.stdout)[0]
    return {name: item.get(name) for name in ("Architecture", "Os", "Variant", "RootFS", "Config")}


def test_offline_images_keep_the_real_recorded_execution_environment(tmp_path):
    selected = os.environ.get("FBV3_TEST_IMAGE_REPORT")
    if not selected:
        pytest.skip("set FBV3_TEST_IMAGE_REPORT to a completed real clean scan")
    report = Path(selected).resolve(strict=True)
    result = json.loads((report / "result.json").read_text())
    assert result["status"] == "completed" and not result.get("triage", {}).get("findings")
    assert not (report / "results/environment/manifest.json").exists()
    images = json.loads((report / "results/runtime-environment.json").read_text())["images"]
    originals = [inspect_image(image["id"]) for image in images.values()]
    assert originals
    preexported = os.environ.get("FBV3_TEST_IMAGE_BUNDLE")
    root = Path(os.environ.get("FBV3_TEST_IMAGE_OUTPUT", "runs/image-tests")).resolve()
    bundle = Path(preexported).resolve(strict=True) if preexported else root / ("image recipient-" + uuid.uuid4().hex[:12])
    log = tmp_path / "commands.log"
    if not preexported:
        exported = bundle.with_name(bundle.name + ".tar.gz")
        run_cli("export", report, "--with-images", "--time-limit", "20m", "-o", exported, timeout=1320, log_path=log)
        bundle = images_beside(exported)
    manifest = json.loads((bundle / "images.json").read_text())
    assert manifest["archive"] == "images.tar.gz"
    archive = bundle / manifest["archive"]
    assert archive.stat().st_size == manifest["archive_bytes"]
    with archive.open("rb") as stream:
        assert stream.read(2) == b"\x1f\x8b"
        stream.seek(0)
        assert hashlib.file_digest(stream, "sha256").hexdigest() == manifest["archive_sha256"]
    references = {item["reference"] for item in manifest["images"]}
    with tarfile.open(archive, "r:gz") as contents:
        docker_manifest = json.load(contents.extractfile("manifest.json"))
    tags = {tag.removeprefix("docker.io/library/") for item in docker_manifest for tag in item["RepoTags"]}
    assert tags == references
    assert all(inspect_image(reference) in originals for reference in references)
    loaded = import_images(bundle)
    assert {item["reference"] for item in loaded["images"]} == references
    assert all(inspect_image(reference) in originals for reference in references)

    corrupt = tmp_path / "corrupt delivery"
    corrupt.mkdir()
    (corrupt / "images.json").write_text(json.dumps(manifest))
    (corrupt / "images.tar.gz").write_bytes(b"corrupt")
    with pytest.raises(ConfigError, match="SHA-256"):
        import_images(corrupt)
    assert all(inspect_image(reference) in originals for reference in references)
