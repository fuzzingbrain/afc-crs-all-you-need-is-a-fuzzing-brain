"""Move only a saved report's exact Docker environments to another machine."""

from __future__ import annotations

import hashlib
import json
import shutil
import tarfile
import tempfile
import time
import uuid
from pathlib import Path

from fbv3 import replay, triage
from fbv3.budget import remaining_timeout, run_process
from fbv3.config import ConfigError

FORMAT = "fbv3-image-bundle-v1"


def _digest(path: Path, deadline: float) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while block := stream.read(8 * 1024 * 1024):
            remaining_timeout(1, deadline)
            digest.update(block)
    return digest.hexdigest()


def _docker(argv: list[str], deadline: float) -> str:
    result = run_process(["docker", "image", *argv], timeout=remaining_timeout(1800, deadline), text=True)
    if result.returncode:
        raise ConfigError("Docker image " + argv[0] + " failed: " + result.stderr.strip()[-1000:])
    return result.stdout.strip()


def _requirements(root: Path, finding_id: str) -> list[dict]:
    if finding_id or (root / "triage.json").is_file():
        finding = replay._select(root, finding_id)
        manifest = replay._read(finding.parent.parent / "environment/manifest.json")
        environments = [replay._read(finding / "triage.json").get("verification_environment") or manifest]
    else:
        manifest = replay._read(root / "results/environment/manifest.json")
        environments = [replay._read(path).get("verification_environment") or manifest
                        for path in sorted((root / "results/findings").glob("*/triage.json"))] or [manifest]
    records = {}
    for environment in environments:
        for kind in ("toolchain", "runner"):
            saved = environment.get(kind) or {}
            if not saved.get("id") and not saved.get("content_sha256"):
                raise ConfigError("the report has no exact " + kind + " image identity")
            key = json.dumps(saved, sort_keys=True)
            records[key] = saved
    return list(records.values())


def _archive_tags(path: Path, expected: set[str]) -> None:
    """A transfer may only create the content-addressed tags in its manifest."""
    try:
        with tarfile.open(path, "r:*") as archive:
            members = archive.getmembers()
            def read(name, required=False):
                matches = [item for item in members if item.name == name]
                if not matches and not required:
                    return None
                if len(matches) != 1 or not matches[0].isfile() or matches[0].size > 10 * 1024 * 1024:
                    raise ValueError("missing, repeated, or invalid " + name)
                with archive.extractfile(matches[0]) as stream:
                    return json.load(stream)
            manifest = read("manifest.json", True)
            index, repositories = read("index.json"), read("repositories")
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
    except (OSError, KeyError, ValueError, tarfile.TarError) as exc:
        raise ConfigError(f"invalid image archive: {exc}") from exc


def export_images(report_path: Path, *, finding_id: str = "", budget: float = 20,
                  output: Path | None = None) -> dict:
    from fbv3.cli import _budget_seconds
    from fbv3.provenance import runtime_info
    deadline = time.monotonic() + _budget_seconds(budget)
    path = report_path.resolve()
    root = (output or Path("image-bundles") / (time.strftime("%Y%m%d-%H%M%S", time.gmtime()) + "-" + uuid.uuid4().hex[:8])).resolve()
    if root.exists() or root.is_symlink() or (path.is_dir() and root.is_relative_to(path)):
        raise ConfigError("image export needs a new directory outside the saved report")
    root.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=".fbv3-images-", dir=root.parent))
    try:
        if path.is_file():
            from fbv3.bundles import verify_bundle
            verify_bundle(path, deadline=deadline)
            replay._extract(path, staging / "report", deadline=deadline)
            requirements = _requirements(staging / "report", finding_id)
            shutil.rmtree(staging / "report")
        else:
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
        archive = staging / "images.tar"
        _docker(["save", "--output", str(archive), *images], deadline)
        archive.chmod(0o600)
        _archive_tags(archive, set(images))
        result = {"format": FORMAT, "archive": "images.tar", "archive_bytes": archive.stat().st_size,
                  "archive_sha256": _digest(archive, deadline), "images": list(images.values()), "fbv3": runtime_info()}
        triage._json(staging / "images.json", result)
        staging.rename(root)
        return {**result, "directory": str(root)}
    finally:
        if staging.exists():
            shutil.rmtree(staging)


def import_images(directory: Path, *, budget: float = 20) -> dict:
    from fbv3.cli import _budget_seconds
    deadline = time.monotonic() + _budget_seconds(budget)
    root = directory.resolve(strict=True)
    if (root / "images.json").is_symlink():
        raise ConfigError("image bundle metadata must be a regular file")
    manifest = replay._read(root / "images.json")
    records = manifest.get("images")
    if manifest.get("format") != FORMAT or manifest.get("archive") != "images.tar" or not isinstance(records, list) or not records:
        raise ConfigError("unsupported image bundle manifest")
    refs = {}
    for item in records:
        if not isinstance(item, dict) or not isinstance(item.get("identity"), dict):
            raise ConfigError("invalid image identity")
        ref = triage.evidence_image_ref(item["identity"])
        if not ref or item.get("reference") != ref or ref in refs:
            raise ConfigError("invalid or duplicate content-addressed image reference")
        refs[ref] = item["identity"]["content_sha256"]
    archive = root / "images.tar"
    if archive.is_symlink() or not archive.is_file() or archive.stat().st_size != manifest.get("archive_bytes") or _digest(archive, deadline) != manifest.get("archive_sha256"):
        raise ConfigError("image archive size or SHA-256 does not match")
    _archive_tags(archive, set(refs))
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


def command(args) -> int:
    result = (export_images(Path(args.report_path), finding_id=args.finding or "", budget=args.budget,
                            output=Path(args.output) if args.output else None)
              if args.command == "export-images" else import_images(Path(args.directory), budget=args.budget))
    print(json.dumps(result, indent=2) if args.json else
          f"{len(result['images'])} exact image(s): {result['directory']}\n" + "\n".join(item["reference"] for item in result["images"]))
    return 0


def add_commands(sub) -> None:
    export = sub.add_parser("export-images", help="save the exact Docker images needed by a report for offline transfer")
    export.add_argument("report_path")
    export.add_argument("--finding", help="select one finding's environments")
    export.add_argument("-o", "--output", help="new directory containing images.tar and images.json")
    load = sub.add_parser("import-images", help="verify and load an exported report's exact Docker images")
    load.add_argument("directory")
    for parser in (export, load):
        parser.add_argument("--budget", type=float, default=20, metavar="MINUTES")
        parser.add_argument("--json", action="store_true")
        parser.set_defaults(func=command)
