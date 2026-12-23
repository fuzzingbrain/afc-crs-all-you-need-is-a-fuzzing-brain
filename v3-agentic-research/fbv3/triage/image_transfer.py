"""Move only a saved report's exact Docker environments to another machine."""

from __future__ import annotations

import hashlib
import gzip
import json
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

from fbv3.triage import replay, triage
from fbv3.common.time_limit import TimeLimitReached, remaining_timeout, run_process
from fbv3.common.config import ConfigError

FORMAT = "fbv3-image-bundle-v1"
ARCHIVE = "images.tar.gz"


def _digest(path: Path, deadline: float | None) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while block := stream.read(8 * 1024 * 1024):
            remaining_timeout(1, deadline)
            digest.update(block)
    return digest.hexdigest()


def _docker(argv: list[str], deadline: float | None) -> str:
    try:
        result = run_process([shutil.which("docker") or "docker", "image", *argv],
                             timeout=remaining_timeout(1800, deadline), text=True)
    except subprocess.TimeoutExpired:
        raise TimeLimitReached("Docker image " + argv[0] + " did not finish within the time limit") from None
    if result.returncode:
        raise ConfigError("Docker image " + argv[0] + " failed: " + result.stderr.strip()[-1000:])
    return result.stdout.strip()


def _requirements(root: Path, finding_id: str) -> list[dict]:
    if finding_id or (root / "triage.json").is_file():
        findings = [replay._select(root, finding_id) / "triage.json"]
    else:
        findings = sorted((root / "results/findings").glob("*/triage.json"))
    environments = [replay._read(path)["verification_environment"] for path in findings]
    wanted = [(kind, environment.get(kind) or {}) for environment in environments for kind in ("toolchain", "runner")]
    if not findings:
        from fbv3.common.provenance import saved_images
        wanted = [("run", saved) for saved in saved_images(root).values()]
        if not wanted:
            raise ConfigError("the run built nothing, so it has no Docker image to export")
    records = {}
    for kind, saved in wanted:
        if not saved.get("id") and not saved.get("content_sha256"):
            raise ConfigError("the report has no exact " + kind + " image identity")
        records[json.dumps(saved, sort_keys=True)] = saved
    return list(records.values())


def _compressed_worker(output: str, references: list[str]) -> None:
    """Stream Docker's archive with bounded memory; the parent owns our process tree."""
    with tempfile.TemporaryFile() as errors:
        process = subprocess.Popen([shutil.which("docker") or "docker", "image", "save", *references],
                                   stdout=subprocess.PIPE, stderr=errors)
        try:
            with open(output, "xb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw,
                                                         compresslevel=1, mtime=0) as compressed:
                while block := process.stdout.read(1024 * 1024):
                    if shutil.disk_usage(Path(output).parent).free < 256 * 1024 * 1024:
                        raise OSError("image export stopped with less than 256 MiB of free disk space")
                    compressed.write(block)
            code = process.wait()
            if code:
                errors.seek(0, 2)
                errors.seek(max(0, errors.tell() - 65536))
                raise RuntimeError(errors.read().decode("utf-8", "replace").strip())
        finally:
            process.stdout.close()
            if process.poll() is None:
                process.kill()
                process.wait()


def _save_archive(path: Path, references: list[str], deadline: float) -> None:
    try:
        result = run_process([sys.executable, "-m", "fbv3.triage.image_transfer", str(path), *references],
                             timeout=remaining_timeout(1800, deadline), text=True)
    except subprocess.TimeoutExpired:
        raise TimeLimitReached("Docker image save did not finish within the time limit") from None
    if result.returncode:
        raise ConfigError("Docker image save failed: " + result.stderr.strip()[-1000:])


def _archive_tags(path: Path, expected: set[str], deadline: float | None = None) -> None:
    """A transfer may only create the content-addressed tags in its manifest."""
    try:
        documents = {}
        with path.open("rb") as raw:
            class Reader:
                def read(self, size=-1):
                    remaining_timeout(1, deadline)
                    return raw.read(size)
            with tarfile.open(fileobj=Reader(), mode="r|*") as archive:
                for member in archive:
                    name = member.name
                    if name not in ("manifest.json", "index.json", "repositories"):
                        continue
                    if name in documents or not member.isfile() or member.size > 10 * 1024 * 1024:
                        raise ValueError("repeated or invalid " + name)
                    with archive.extractfile(member) as stream:
                        documents[name] = json.load(stream)
        manifest = documents.get("manifest.json")
        index, repositories = documents.get("index.json"), documents.get("repositories")
        def normalized(ref):
            for prefix in ("docker.io/library/", "index.docker.io/library/"):
                if ref.startswith(prefix):
                    return ref[len(prefix):]
            return ref
        if not isinstance(manifest, list) or not manifest:
            raise ValueError("empty Docker manifest")
        tags = []
        for item in manifest:
            values = item.get("RepoTags") if isinstance(item, dict) else None
            if not isinstance(values, list) or not values or any(not isinstance(value, str) for value in values):
                raise ValueError("an image has no declared tags")
            tags.extend(normalized(value) for value in values)
        if set(tags) != expected or len(tags) != len(expected):
            raise ValueError("Docker archive tags do not match the saved image manifest")
        if index is not None:
            descriptors = index.get("manifests") if isinstance(index, dict) else None
            if not isinstance(descriptors, list) or not descriptors:
                raise ValueError("invalid OCI image index")
            oci_tags = []
            for descriptor in descriptors:
                annotations = (descriptor.get("annotations") or {}) if isinstance(descriptor, dict) else {}
                if not isinstance(annotations, dict):
                    raise ValueError("invalid OCI image annotations")
                name = annotations.get("io.containerd.image.name", "")
                refname = annotations.get("org.opencontainers.image.ref.name", "")
                if not isinstance(name, str) or not isinstance(refname, str):
                    raise ValueError("invalid OCI image name")
                candidates = [ref for ref in expected if refname in (ref, ref.rsplit(":", 1)[-1]) or normalized(refname) == ref]
                ref = normalized(name) if name else candidates[0] if len(candidates) == 1 else ""
                if ref not in expected or (refname and ref not in candidates):
                    raise ValueError("OCI archive names do not match the saved image manifest")
                oci_tags.append(ref)
            if set(oci_tags) != expected or len(oci_tags) != len(expected):
                raise ValueError("OCI archive names do not match the saved image manifest")
        if repositories is not None:
            if not isinstance(repositories, dict) or any(not isinstance(tags, dict) for tags in repositories.values()):
                raise ValueError("invalid legacy Docker repositories")
            legacy = {normalized(repo + ":" + tag) for repo, tags in repositories.items() for tag in tags}
            if legacy != expected:
                raise ValueError("legacy Docker archive tags do not match the saved image manifest")
    except (OSError, KeyError, ValueError, RecursionError, tarfile.TarError) as exc:
        raise ConfigError(f"invalid image archive: {exc}") from exc


def images_beside(archive: Path) -> Path:
    """Where `export --with-images` puts the images of an archive, and `reproduce` looks for them."""
    return archive.with_name(archive.name.removesuffix(".tar.gz") + ".images")


def export_images(report_path: Path, output: Path, *, finding_id: str = "", deadline: float) -> dict:
    from fbv3.common.provenance import runtime_info
    path = report_path.resolve()
    root = output.resolve()
    if root.exists() or root.is_symlink() or (path.is_dir() and root.is_relative_to(path)):
        raise ConfigError("image export needs a new directory outside the saved report")
    root.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=".fbv3-images-", dir=root.parent))
    try:
        requirements = _requirements(path, finding_id)
        images = {}
        for saved in requirements:
            actual = triage.resolve_image(saved, saved.get("requested", ""), deadline=deadline)
            alias = triage.evidence_image_ref(actual)
            if not alias:
                raise ConfigError("cannot fingerprint the saved Docker image")
            if alias not in images:
                existing = triage._image_ref(alias, deadline=deadline)
                if existing.get("id") and existing.get("content_sha256") != actual["content_sha256"]:
                    raise ConfigError("content-addressed image tag is occupied by different content: " + alias)
                if not existing.get("id"):
                    _docker(["tag", actual["id"], alias], deadline)
                images[alias] = {"reference": alias, "identity": actual, "originals": []}
            images[alias]["originals"].append(saved)
        archive = staging / ARCHIVE
        _save_archive(archive, list(images), deadline)
        archive.chmod(0o600)
        _archive_tags(archive, set(images), deadline)
        result = {"format": FORMAT, "archive": archive.name, "archive_bytes": archive.stat().st_size,
                  "archive_sha256": _digest(archive, deadline), "images": list(images.values()), "fbv3": runtime_info()}
        triage._json(staging / "images.json", result)
        staging.rename(root)
        return {**result, "directory": str(root)}
    finally:
        if staging.exists():
            shutil.rmtree(staging)


def import_images(directory: Path, *, deadline: float | None = None) -> dict:
    root = directory.resolve(strict=True)
    if (root / "images.json").is_symlink():
        raise ConfigError("image bundle metadata must be a regular file")
    manifest = replay._read(root / "images.json")
    records = manifest.get("images")
    if (manifest.get("format") != FORMAT or manifest.get("archive") != ARCHIVE
            or not isinstance(records, list) or not records):
        raise ConfigError("unsupported image bundle manifest")
    refs = {}
    for item in records:
        if not isinstance(item, dict) or not isinstance(item.get("identity"), dict):
            raise ConfigError("invalid image identity")
        ref = triage.evidence_image_ref(item["identity"])
        if not ref or item.get("reference") != ref or ref in refs:
            raise ConfigError("invalid or duplicate content-addressed image reference")
        refs[ref] = item["identity"]["content_sha256"]
    archive = root / manifest["archive"]
    if archive.is_symlink() or not archive.is_file() or archive.stat().st_size != manifest.get("archive_bytes") or _digest(archive, deadline) != manifest.get("archive_sha256"):
        raise ConfigError("image archive size or SHA-256 does not match")
    _archive_tags(archive, set(refs), deadline)
    for ref, expected in refs.items():
        existing = triage._image_ref(ref, deadline=deadline)
        if existing.get("id") and existing.get("content_sha256") != expected:
            raise ConfigError("refusing to replace an unrelated installed image: " + ref)
    _docker(["load", "--input", str(archive)], deadline)
    loaded = []
    for ref, expected in refs.items():
        actual = triage._image_ref(ref, deadline=deadline)
        if not actual.get("id") or actual.get("content_sha256") != expected:
            raise ConfigError("loaded image execution content does not match: " + ref)
        loaded.append({"reference": ref, "id": actual["id"], "content_sha256": expected})
    return {"directory": str(root), "archive_sha256": manifest["archive_sha256"], "images": loaded}


if __name__ == "__main__":
    if len(sys.argv) < 3:
        raise SystemExit("internal image export worker needs an output and image references")
    _compressed_worker(sys.argv[1], sys.argv[2:])
