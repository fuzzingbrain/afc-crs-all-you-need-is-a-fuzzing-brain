"""Identify the exact FBv3 implementation and Python environment behind a run."""

from __future__ import annotations

import hashlib
import importlib.metadata
import platform
import re
import sys
import threading
import urllib.parse
from functools import lru_cache
from pathlib import Path


def source_web_links(info: dict) -> dict[str, str]:
    """Link recorded source identities without guessing a forge or revision."""
    from fbv3.discovery.policy import github_repository
    from fbv3.common.source import public_repository_url
    from fbv3.triage.upstream_repositories import GITLAB_HOSTS
    remote = info.get("source_repository_url") or ""
    if not isinstance(remote, str):
        return {}
    repository = github_repository(remote)
    base, commit_path = "", "/commit/"
    if repository:
        base = "https://github.com/" + repository
    else:
        parsed = urllib.parse.urlsplit(public_repository_url(remote))
        path = parsed.path.strip("/").removesuffix(".git")
        if (parsed.hostname in GITLAB_HOSTS and parsed.port in (None, {"http": 80, "https": 443, "ssh": 22, "git": 9418}.get(parsed.scheme))
                and re.fullmatch(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+", path)
                and all(part not in (".", "..") for part in path.split("/"))):
            base, commit_path = "https://" + parsed.hostname + "/" + path, "/-/commit/"
    if not base:
        return {}
    result = {"repository": base}
    commit = info.get("source_commit") or ""
    if isinstance(commit, str) and re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", commit):
        result["commit"] = base + commit_path + commit
    return result


def _source_tree_items(source: Path, *, deadline=None, stopped=None):
    """Yield the existing source identity records without reading a file twice."""
    import os
    import stat
    from fbv3.common.time_limit import remaining_timeout
    root = Path(source).resolve()
    for parent, directories, files in os.walk(root, followlinks=False):
        directories[:] = sorted(name for name in directories if name != ".git")
        for name in sorted([*directories, *files]):
            if name == ".git":
                continue
            remaining_timeout(1, deadline, stopped)
            path = Path(parent) / name
            relative = path.relative_to(root).as_posix()
            mode = path.lstat().st_mode
            if stat.S_ISLNK(mode):
                item = (relative, "symlink", str(path.readlink()))
            elif stat.S_ISREG(mode):
                content = hashlib.sha256()
                with path.open("rb") as stream:
                    while chunk := stream.read(1024 * 1024):
                        remaining_timeout(1, deadline, stopped)
                        content.update(chunk)
                item = (relative, "file", bool(mode & stat.S_IXUSR), content.hexdigest())
            else:
                item = (relative, "directory")
            yield item


def source_fingerprint(source: Path, *, deadline=None, stopped=None) -> str:
    """Exact tree identity, including file executability and excluding Git data."""
    import json
    digest = hashlib.sha256()
    for item in _source_tree_items(source, deadline=deadline, stopped=stopped):
        digest.update(json.dumps(item, separators=(",", ":")).encode() + b"\n")
    return digest.hexdigest()


def source_fingerprints(source: Path, *, deadline=None, stopped=None) -> dict[str, str]:
    """Record exact identity and a diagnostic identity portable across mode changes.

    The portable identity still binds paths, file bytes and symlink targets. It
    is supplemental evidence, never a replacement for runtime or resume checks.
    """
    import json
    exact, portable = hashlib.sha256(), hashlib.sha256()
    for item in _source_tree_items(source, deadline=deadline, stopped=stopped):
        exact.update(json.dumps(item, separators=(",", ":")).encode() + b"\n")
        portable_item = (item[0], item[1], item[3]) if item[1] == "file" else item
        portable.update(json.dumps(portable_item, separators=(",", ":")).encode() + b"\n")
    return {"source_content_sha256": exact.hexdigest(),
            "source_portable_content_sha256": portable.hexdigest(),
            "source_portable_content_format": "fbv3-source-bytes-v1"}


def record_source(run_dir: Path, source: Path, *, requested_revision: str = "", recovered: bool = False,
                  deadline=None, stopped=None) -> dict:
    import json
    from fbv3.common.files import atomic_text
    from fbv3.common.source import dependency_metadata, git_metadata, missing_submodules
    path = Path(run_dir) / "results/source.json"
    if path.is_file():
        return json.loads(path.read_text(encoding="utf-8"))
    dependencies = dependency_metadata(source, deadline=deadline, stopped=stopped)
    info = {**git_metadata(source, deadline=deadline, stopped=stopped),
            "source_dependencies": dependencies,
            "missing_submodules": missing_submodules(source, dependencies=dependencies, deadline=deadline, stopped=stopped),
            **source_fingerprints(source, deadline=deadline, stopped=stopped),
            "requested_revision": requested_revision,
            "recorded_from": "saved_source_after_run" if recovered else "initial_source_snapshot"}
    atomic_text(path, json.dumps(info, indent=2, ensure_ascii=False) + "\n")
    return info


def package_version(name: str) -> str:
    try:
        return importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        return "uninstalled"


def code_repository(root: Path, contents: dict[str, bytes]) -> dict:
    """Identify tracked FBv3 code without attributing an installed package to its caller's repository."""
    import os
    import subprocess
    from fbv3.common.source import git_environment, source_git
    environment = git_environment()
    def run(argv):
        return subprocess.run(argv,capture_output=True,timeout=5,check=False,env=environment)
    try:
        top = run(["git","-c","core.fsmonitor=false","-c","core.hooksPath="+os.devnull,
                   "-C",str(root),"rev-parse","--show-toplevel"])
        if top.returncode:
            return {}
        repository = Path(os.fsdecode(top.stdout.removesuffix(b"\n").removesuffix(b"\r"))).resolve()
        relative = root.resolve().relative_to(repository).as_posix()
        prefix = [*source_git(repository),"-C",str(repository)]
        revision = run([*prefix,"rev-parse","--verify","HEAD"])
        commit = revision.stdout.decode("ascii",errors="replace").strip()
        if revision.returncode or not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})",commit):
            return {}
        tree = run([*prefix,"--literal-pathspecs","ls-tree","-rz","--full-tree",commit,"--",relative])
        if tree.returncode:
            return {}
        entries = {}
        path_prefix = "" if relative=="." else relative+"/"
        for entry in tree.stdout.split(b"\0"):
            if not entry:
                continue
            metadata,name = entry.split(b"\t",1)
            mode,kind,object_id = metadata.split(b" ")
            path = os.fsdecode(name)
            if kind == b"blob" and mode in (b"100644",b"100755") and path.startswith(path_prefix):
                entries[path[len(path_prefix):]] = object_id.decode("ascii")
        if "__init__.py" not in entries:
            return {}
        algorithm = "sha1" if len(commit)==40 else "sha256"
        expected = entries
        actual = {name:hashlib.new(algorithm,b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()
                  for name,data in contents.items()}
        return {"code_revision":commit,"code_dirty":actual!=expected}
    except (OSError,ValueError,subprocess.SubprocessError):
        return {}


def pin_images(task, *, deadline=None) -> None:
    """Hold on to the exact images the user named, whatever happens to their tags during the run."""
    from fbv3.triage.triage import _image_ref
    for name in ("builder_image", "runner_image"):
        if chosen := getattr(task, name):
            setattr(task, name, _image_ref(chosen, deadline=deadline).get("id") or chosen)


IMAGES = "results/runtime-environment.json"
PROJECT_IMAGES = "fbv3-project"  # the images the build agent's installs are kept in
IMAGES_FORMAT = "fbv3-runtime-environment-v2"
_IMAGES_LOCK = threading.Lock()


def saved_images(run_dir: Path) -> dict[str, dict]:
    """The identity of every image this run's targets were built or run in, by the name the run uses."""
    from fbv3.triage.triage import _read
    saved = _read(Path(run_dir) / IMAGES)
    return saved.get("images") or {} if saved.get("format") == IMAGES_FORMAT else {}


def record_image(run_dir: Path, image: str, *, deadline=None) -> None:
    import json
    from fbv3.common.files import atomic_text
    from fbv3.triage.triage import _image_ref
    with _IMAGES_LOCK:
        images = saved_images(run_dir)
        if image and image not in images:
            images[image] = _image_ref(image, deadline=deadline)
            path = Path(run_dir) / IMAGES
            path.parent.mkdir(parents=True, exist_ok=True)
            atomic_text(path, json.dumps({"format": IMAGES_FORMAT, "images": images}, indent=2) + "\n")
            with _image_users().open("a", encoding="utf-8") as stream:
                stream.write(json.dumps({"image": images[image].get("id", ""), "run": str(Path(run_dir).resolve())}) + "\n")


def _image_users() -> Path:
    """Which run uses which image, so that `fbv3 clean` can tell what no saved run needs."""
    from fbv3.common.files import data_dir
    path = data_dir() / "image_users.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def remove_unused_images() -> list[str]:
    """Remove the project images whose runs have all been deleted; returns their names."""
    import json
    from fbv3.common.sandbox import docker
    path = _image_users()
    users = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()] if path.is_file() else []
    users = [user for user in users if Path(user["run"]).is_dir()]
    path.write_text("".join(json.dumps(user) + "\n" for user in users), encoding="utf-8")
    needed = {user["image"] for user in users}
    listed = docker.run(["docker", "image", "ls", "--no-trunc", "--format", "{{.Repository}}:{{.Tag}} {{.ID}}", PROJECT_IMAGES], timeout=60)
    if listed.returncode:
        raise RuntimeError(listed.stderr.decode(errors="replace").strip()[-300:] or "docker is not usable")
    removed = []
    for name, identity in (line.split() for line in listed.stdout.decode().splitlines()):
        # Docker itself keeps an image that a container still uses.
        if identity not in needed and docker.run(["docker", "image", "rm", name], timeout=300).returncode == 0:
            removed.append(name)
    return removed


@lru_cache(maxsize=1)
def runtime_info() -> dict:
    root = Path(__file__).resolve().parents[1]
    digest = hashlib.sha256()
    contents = {}
    paths = [path for path in root.rglob("*") if path.is_file() and "__pycache__" not in path.parts]
    for path in sorted(paths):
        relative = path.relative_to(root).as_posix().encode()
        digest.update(len(relative).to_bytes(4, "big"))
        digest.update(relative)
        content = path.read_bytes()
        contents[path.relative_to(root).as_posix()] = content
        digest.update(len(content).to_bytes(8, "big"))
        digest.update(content)
    return {"name": "FBv3", "version": package_version("fbv3"), "code_sha256": digest.hexdigest(),
            **code_repository(root,contents),
            "python": platform.python_version(), "platform": sys.platform, "machine": platform.machine(),
            "dependencies": {name: package_version(name) for name in ("fastmcp", "PyYAML")}}

