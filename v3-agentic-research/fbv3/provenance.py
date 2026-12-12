"""Identify the exact FBv3 implementation and Python environment behind a run."""

from __future__ import annotations

import hashlib
import importlib.metadata
import platform
import re
import sys
import urllib.parse
from functools import lru_cache
from pathlib import Path

RUNTIME_RESOURCES = ("sandbox/msan-seccomp.json", "jvm/jazzer.Dockerfile",
                     "jvm/java-builder.Dockerfile", "jvm/native-builder.Dockerfile",
                     "jvm/coverage-fix.Dockerfile", "jvm/coverage-counters.patch", "jvm/runtime-jdk.Dockerfile",
                     "jvm/utf8.Dockerfile", "jvm/coverage-java27.Dockerfile", "jvm/java27-dependencies.patch",
                     "jvm/runtime-engine.Dockerfile", "jvm/fault-types.Dockerfile", "jvm/fault-types.patch",
                     "jvm/unsafe-widths.Dockerfile", "jvm/unsafe-widths.patch")

def source_web_links(info: dict) -> dict[str, str]:
    """Link recorded source identities without guessing a forge or revision."""
    from fbv3.policy import github_repository
    from fbv3.source import public_repository_url
    remote = info.get("source_repository_url") or ""
    if not isinstance(remote, str):
        return {}
    repository = github_repository(remote)
    legacy = info.get("source_repository") or ""
    if not remote and isinstance(legacy, str) and re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", legacy):
        repository = github_repository("https://github.com/" + legacy)
    base, commit_path = "", "/commit/"
    if repository:
        base = "https://github.com/" + repository
    else:
        parsed = urllib.parse.urlsplit(public_repository_url(remote))
        path = parsed.path.strip("/").removesuffix(".git")
        if (parsed.hostname == "gitlab.com" and parsed.port in (None, {"http": 80, "https": 443, "ssh": 22, "git": 9418}.get(parsed.scheme))
                and re.fullmatch(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+", path)
                and all(part not in (".", "..") for part in path.split("/"))):
            base, commit_path = "https://gitlab.com/" + path, "/-/commit/"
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
    from fbv3.budget import remaining_timeout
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
    from fbv3.files import atomic_text
    from fbv3.source import dependency_metadata, git_metadata, missing_submodules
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
    from fbv3.source import git_environment, source_git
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
        expected = {name:value for name,value in entries.items()
                    if name.endswith(".py") or name in RUNTIME_RESOURCES}
        actual = {name:hashlib.new(algorithm,b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()
                  for name,data in contents.items()}
        return {"code_revision":commit,"code_dirty":actual!=expected}
    except (OSError,ValueError,subprocess.SubprocessError):
        return {}


def pin_runtime_images(task, run_dir: Path, *, deadline=None) -> dict:
    """Record selected Docker content before work starts, including clean runs."""
    import json
    from fbv3.files import atomic_text
    from fbv3.triage import _image_ref

    toolchain = (task.integrate.base_image if "integrate" in task.stages
                 else task.builder_image or task.integrate.base_image)
    runner = task.runner_image or task.builder_image or task.integrate.base_image
    references = dict.fromkeys(filter(None, (task.builder_image, toolchain, runner)))
    identities = {reference: _image_ref(reference, deadline=deadline) for reference in references}
    result = {"format": "fbv3-runtime-environment-v1", "complete": all(item.get("id") for item in identities.values()),
              "toolchain": identities[toolchain],
              "runner": identities[runner]}
    if task.builder_image:
        result["builder"] = identities[task.builder_image]
        task.builder_image = result["builder"].get("id") or task.builder_image
    if "integrate" in task.stages:
        task.integrate.base_image = result["toolchain"].get("id") or task.integrate.base_image
    task.runner_image = result["runner"].get("id") or runner
    atomic_text(run_dir / "results/runtime-environment.json", json.dumps(result, indent=2) + "\n")
    return result


@lru_cache(maxsize=1)
def runtime_info() -> dict:
    root = Path(__file__).resolve().parent
    digest = hashlib.sha256()
    contents = {}
    paths = [*root.rglob("*.py"), *(root / name for name in RUNTIME_RESOURCES)]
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


def command(args) -> int:
    import json
    info = runtime_info()
    revision = ("\nSource commit " + info["code_revision"] + (" (modified code)" if info["code_dirty"] else "")) if "code_revision" in info else ""
    print(json.dumps(info, indent=2) if args.json else
          f"FBv3 {info['version']} ({info['code_sha256'][:12]}){revision}\nPython {info['python']} on {info['platform']}/{info['machine']}")
    return 0
