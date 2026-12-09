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
    environment = json.loads((report / "results/runtime-environment.json").read_text())
    assert environment["complete"] is True
    originals = [inspect_image(environment[kind]["id"]) for kind in ("toolchain", "runner")]
    preexported = os.environ.get("FBV3_TEST_IMAGE_BUNDLE")
    root = Path(os.environ.get("FBV3_TEST_IMAGE_OUTPUT", "runs/image-tests")).resolve()
    bundle = Path(preexported).resolve(strict=True) if preexported else root / ("image recipient-" + uuid.uuid4().hex[:12])
    log = tmp_path / "commands.log"
    if not preexported:
        run_cli("export-images", report, "--budget", "20", "-o", bundle, "--json",
                timeout=1320, log_path=log)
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
    loaded = json.loads(run_cli("import-images", bundle, "--budget", "20", "--json",
                                timeout=1320, log_path=log).stdout)
    assert {item["reference"] for item in loaded["images"]} == references
    assert all(inspect_image(reference) in originals for reference in references)

    corrupt = tmp_path / "corrupt delivery"
    corrupt.mkdir()
    (corrupt / "images.json").write_text(json.dumps(manifest))
    (corrupt / "images.tar.gz").write_bytes(b"corrupt")
    failed = run_cli("import-images", corrupt, "--json", expected=2, log_path=log)
    assert "SHA-256" in failed.stderr
    assert all(inspect_image(reference) in originals for reference in references)
