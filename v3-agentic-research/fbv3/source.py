"""Freeze a selected source tree before running agents or building binaries."""

from __future__ import annotations

import os
import json
import shutil
import subprocess
import urllib.parse
from pathlib import Path

from fbv3.config import ConfigError


def _copy_file(source: str, destination: str) -> str:
    """Use a copy-on-write clone where supported, never a shared hard link."""
    try:
        import fcntl
        with open(source, "rb") as src, open(destination, "wb") as dst:
            fcntl.ioctl(dst.fileno(), 0x40049409, src.fileno())  # Linux FICLONE
        shutil.copystat(source, destination)
        return destination
    except (ImportError, OSError):
        return shutil.copy2(source, destination)


def _snapshot_tree(source: Path, destination: Path, *, exclude=()) -> Path:
    """Copy the working tree without following links beyond the selected tree.

    Excluding FBv3 output directories also makes `cd library; fbv3 scan .`
    safe: the newly created run must never be copied into its own source tree.
    """
    source = source.resolve(strict=True)
    destination = destination.resolve()
    excluded = tuple(Path(os.path.abspath(path)) for path in exclude)
    if source == destination or source.is_relative_to(destination):
        raise ConfigError("source snapshot destination must not contain the source tree")
    if not source.is_dir():
        raise ConfigError(f"source is not a directory: {source}")
    if destination.exists() and any(destination.iterdir()):
        raise ConfigError(f"source snapshot destination is not empty: {destination}")
    links: dict[Path, Path] = {}

    def ignored(directory, names):
        skipped = set()
        for name in names:
            path = Path(directory) / name
            if (path == destination or any(path == item or path.is_relative_to(item) for item in excluded)
                    or (not path.is_symlink() and path.is_dir() and (path / ".fbv3-run").is_file())):
                skipped.add(name)
                continue
            if path.is_symlink():
                try:
                    target = path.resolve()
                except (OSError, RuntimeError) as exc:
                    raise ConfigError(f"source symlink cannot be resolved: {path.relative_to(source)}") from exc
                if not target.is_relative_to(source) or any(target == item or target.is_relative_to(item) for item in excluded):
                    raise ConfigError(f"source symlink leaves the selected tree: {path.relative_to(source)}; copy the dependency into the source tree")
                links[path.relative_to(source)] = target.relative_to(source)
        return skipped

    # Validate before writing any file, so an invalid link cannot leave a
    # half-copied source snapshot that looks ready for a later retry.
    for directory, directories, files in os.walk(source, followlinks=False):
        skip = ignored(directory, [*directories, *files])
        directories[:] = [name for name in directories if name not in skip]
    if destination.exists():
        destination.rmdir()
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(source, destination, symlinks=True, copy_function=_copy_file, ignore=ignored)
    for relative, target in links.items():
        path = destination / relative
        if path.is_symlink():
            path.unlink()
            path.symlink_to(os.path.relpath(destination / target, path.parent), target_is_directory=(destination / target).is_dir())
    return destination


def git_environment() -> dict[str, str]:
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_SYSTEM=os.devnull,
               GIT_OPTIONAL_LOCKS="0", GIT_TERMINAL_PROMPT="0", GIT_NO_LAZY_FETCH="1")
    return env


def _config_value(config: Path, name: str) -> str:
    if not config.is_file() or not config.resolve().is_relative_to(config.parent.resolve()):
        return ""
    result = subprocess.run(["git", "config", "--file", str(config), "--no-includes", "--get", name],
                            capture_output=True, text=True, timeout=30, check=False, env=git_environment())
    return result.stdout.strip() if result.returncode == 0 else ""


def _safe_remote(value: str) -> str:
    if any(ord(char) < 32 for char in value):
        return ""
    if "://" in value:
        try:
            parsed = urllib.parse.urlsplit(value)
            host = parsed.hostname or ""
            if ":" in host:
                host = "[" + host + "]"
            if parsed.port:
                host += ":" + str(parsed.port)
        except ValueError:
            return ""
        return urllib.parse.urlunsplit((parsed.scheme, host, parsed.path, "", ""))
    if "@" in value and ":" in value:
        return "git@" + value.split("@", 1)[1].split("?", 1)[0].split("#", 1)[0]
    return value.split("?", 1)[0].split("#", 1)[0]


def _git_metadata(source: Path) -> tuple[Path, Path] | None:
    marker = source / ".git"
    if marker.is_dir():
        directory = marker.resolve()
    elif marker.is_file():
        with marker.open() as stream:
            text = stream.read(4097).strip()
        if len(text) > 4096 or not text.startswith("gitdir: "):
            raise ConfigError("the source .git file is not a valid Git directory reference")
        directory = (source / text.removeprefix("gitdir: ")).resolve()
    else:
        return None
    common_file = directory / "commondir"
    common = (directory / common_file.read_text().strip()).resolve() if common_file.is_file() else directory
    if not (directory / "HEAD").is_file() or not (common / "objects").is_dir():
        raise ConfigError("the selected source has incomplete Git metadata")
    return directory, common


def _copy_git_metadata(directory: Path, common: Path, destination: Path) -> None:
    transient = {"config", "config.worktree", "hooks", "logs", "worktrees", "modules", "FETCH_HEAD",
        "ORIG_HEAD", "MERGE_HEAD", "MERGE_MSG", "MERGE_MODE", "CHERRY_PICK_HEAD", "REVERT_HEAD",
        "REBASE_HEAD", "AUTO_MERGE", "COMMIT_EDITMSG", "rebase-apply", "rebase-merge", "sequencer"}
    omitted = tuple(common / name for name in transient)
    _snapshot_tree(common, destination, exclude=omitted)
    if directory != common:
        for item in directory.iterdir():
            if item.name in transient | {"commondir", "gitdir", "locked"} or item.name.endswith(".lock"):
                continue
            target = destination / item.name
            if item.is_symlink():
                raise ConfigError(f"unsupported symbolic link in worktree Git metadata: {item.name}")
            if item.is_dir():
                if target.exists():
                    shutil.rmtree(target)
                _snapshot_tree(item, target)
            elif item.is_file():
                _copy_file(str(item), str(target))
    for path in destination.rglob("*.lock"):
        if path.is_file() or path.is_symlink():
            path.unlink()
    origin = _safe_remote(_config_value(common / "config", "remote.origin.url"))
    object_format = _config_value(common / "config", "extensions.objectFormat")
    ref_storage = _config_value(common / "config", "extensions.refStorage")
    extensions = {key: value for key, value in (("objectFormat", object_format), ("refStorage", ref_storage))
                  if value in ("sha256", "reftable")}
    config = "[core]\n\trepositoryformatversion = " + ("1" if extensions else "0") + "\n\tbare = false\n\tfilemode = false\n"
    if origin:
        config += "[remote \"origin\"]\n\turl = " + json.dumps(origin, ensure_ascii=False) + "\n"
    if extensions:
        config += "[extensions]\n" + "".join(f"\t{key} = {value}\n" for key, value in extensions.items())
    (destination / "config").write_text(config)
    alternates = destination / "objects/info/alternates"
    if alternates.is_file():
        # The copied configuration has no hooks, filters, remote helpers, or
        # credentials. Materialize reachable alternate objects before removing
        # the reference to the original checkout's object storage.
        references = []
        for line in alternates.read_text().splitlines():
            if line:
                value = json.loads(line) if line.startswith('"') else line
                references.append(json.dumps(str((common / "objects" / value).resolve()), ensure_ascii=False))
        alternates.write_text("\n".join(references) + "\n")
        result = subprocess.run(["git", "--git-dir", str(destination), "-c", "pack.threads=1",
            "-c", "pack.windowMemory=64m", "repack", "-a", "-d"], capture_output=True,
            timeout=1800, check=False, env=git_environment())
        if result.returncode:
            raise ConfigError("could not make the source Git object store self-contained")
        alternates.unlink()


def snapshot_source(source: Path, destination: Path, *, exclude=()) -> Path:
    """Freeze source and portable Git metadata without sharing writable inodes."""
    source = source.resolve(strict=True)
    repositories = {}
    for directory, directories, files in os.walk(source, followlinks=False):
        root = Path(directory)
        if ".git" in directories or ".git" in files:
            try:
                metadata = _git_metadata(root)
            except ConfigError:
                if root == source:
                    raise
                metadata = None  # a source fixture can be named .git
            if metadata:
                repositories[root.relative_to(source)] = metadata
            if ".git" in directories:
                directories.remove(".git")
        directories[:] = [name for name in directories
            if not any((root / name).resolve() == Path(item).resolve() for item in exclude)
            and not ((root / name) / ".fbv3-run").is_file()]
    omissions = (*exclude, *(source / relative / ".git" for relative in repositories))
    result = _snapshot_tree(source, destination, exclude=omissions)
    for relative, metadata in repositories.items():
        _copy_git_metadata(*metadata, result / relative / ".git")
    return result


def git_metadata(source: Path) -> dict:
    """Read version information without running configured hooks or filters."""
    prefix = ["git", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=" + os.devnull,
              "-c", "core.pager=cat", "-C", str(source)]
    env = git_environment()
    try:
        filters = subprocess.run([*prefix, "config", "--name-only", "--get-regexp",
            r"^filter\..*\.(clean|smudge|process|required)$"], capture_output=True, text=True,
            timeout=30, check=False, env=env)
        for driver in sorted({key.rsplit(".", 1)[0] for key in filters.stdout.splitlines()}):
            prefix[1:1] = ["-c", driver + ".clean=cat", "-c", driver + ".smudge=cat",
                           "-c", driver + ".process=", "-c", driver + ".required=false"]
        def output(*args):
            result = subprocess.run([*prefix, *args], capture_output=True, text=True,
                                    timeout=30, check=False, env=env)
            return result.stdout.strip() if result.returncode == 0 else None
        commit = output("rev-parse", "HEAD") or ""
        dirty = output("status", "--porcelain") if commit else None
        return {"source_commit": commit, "source_dirty": None if dirty is None else bool(dirty)}
    except (OSError, subprocess.TimeoutExpired):
        return {"source_commit": "", "source_dirty": None}
