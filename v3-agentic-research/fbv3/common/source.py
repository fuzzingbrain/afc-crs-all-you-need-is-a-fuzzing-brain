"""Freeze a selected source tree before running agents or building binaries."""

from __future__ import annotations

import errno
import os
import json
import re
import shutil
import stat
import subprocess
import urllib.parse
import uuid
from pathlib import Path

from fbv3.common.config import ConfigError
from fbv3.common.time_limit import remaining_timeout, run_process
from fbv3.common.files import remove_tree


def validate_repository(url: str, revision: str = "") -> None:
    try:
        parsed = urllib.parse.urlsplit(url)
        valid = (parsed.scheme == "https" and parsed.hostname and parsed.path.strip("/")
                 and not parsed.username and not parsed.password and not parsed.query and not parsed.fragment)
        parsed.port
    except ValueError:
        valid = False
    if not valid or any(ord(char) < 33 or ord(char) == 127 for char in url):
        raise ConfigError("repository_url must be an HTTPS Git URL without credentials, query, or fragment")
    if revision and (revision.startswith("-") or ".." in revision or "@{" in revision or
                     any(ord(char) < 33 or char in ":\\~^?*[" or ord(char) == 127 for char in revision)):
        raise ConfigError("revision must be one Git branch, tag, or commit")


def validate_submodules(submodules: dict[str, str]) -> None:
    """Require explicit, portable paths and repository URLs for every fetch."""
    seen = set()
    for path, url in submodules.items():
        parts = path.split("/")
        if (not path or any(ord(c) < 32 or ord(c) == 127 or c in "\\:*?\"<>|" for c in path)
                or any(p in ("", ".", "..") or p.casefold() == ".git" or p.endswith((".", " "))
                       or re.fullmatch(r"(?i)(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\..*)?", p)
                       for p in parts) or path.casefold() in seen):
            raise ConfigError("repository_submodules paths must be unique portable relative Git paths")
        seen.add(path.casefold())
        validate_repository(url)


def _repository_git(*arguments: str, timeout: int = 60, stopped=None) -> subprocess.CompletedProcess:
    return run_process(["git", "-c", "core.hooksPath=" + os.devnull, "-c", "core.fsmonitor=false",
        "-c", "protocol.allow=never", "-c", "protocol.https.allow=always",
        "-c", "http.lowSpeedLimit=1", "-c", "http.lowSpeedTime=30", *arguments],
        text=True, timeout=timeout, stopped=stopped, env=git_environment())


def check_repository(url: str, revision: str = "", *, deadline=None) -> str:
    validate_repository(url, revision)
    pinned = bool(re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", revision))
    refs = (revision, "refs/heads/" + revision, "refs/tags/" + revision) if revision and not pinned else ("HEAD",)
    result = _repository_git("ls-remote", "--exit-code", "--", url, *refs, timeout=remaining_timeout(60, deadline))
    if result.returncode:
        if result.returncode == 2 and revision and not pinned:
            raise ConfigError(f"the selected Git branch or tag is not advertised: {revision}")
        raise ConfigError("cannot access the selected Git repository: " + result.stderr.strip()[-600:])
    return url + (" at " + revision if revision else " at remote HEAD")


def _fetch_repository(url: str, revision: str, destination: Path, *, deadline=None, stopped=None) -> None:
    for arguments in (("init", "--quiet", str(destination)),
            ("-C", str(destination), "remote", "add", "origin", url),
            ("-C", str(destination), "fetch", "--quiet", "--depth=1", "--no-tags", "--", "origin", revision or "HEAD"),
            ("-C", str(destination), "checkout", "--quiet", "--detach", "FETCH_HEAD")):
        try:
            result = _repository_git(*arguments, timeout=remaining_timeout(1800, deadline, stopped), stopped=stopped)
        except subprocess.TimeoutExpired as exc:
            remaining_timeout(1, deadline, stopped)
            raise ConfigError("fetching the selected Git repository timed out") from exc
        if result.returncode:
            remaining_timeout(1, deadline, stopped)
            raise ConfigError("could not prepare the selected Git revision: " + result.stderr.strip()[-1000:])
    if re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", revision):
        result = _repository_git("-C", str(destination), "rev-parse", "--verify", "HEAD",
                                 timeout=remaining_timeout(60, deadline, stopped), stopped=stopped)
        if result.returncode or result.stdout.strip() != revision:
            raise ConfigError("the fetched Git revision does not match the selected commit")


def _checkout_submodules(root: Path, submodules: dict[str, str], *, deadline=None, stopped=None) -> None:
    checked_out = [root]
    for path, url in sorted(submodules.items(), key=lambda item: (item[0].count("/"), item[0])):
        destination = root / path
        parent = max((repo for repo in checked_out if destination.is_relative_to(repo)), key=lambda p: len(p.parts))
        relative = destination.relative_to(parent).as_posix()
        result = _repository_git("-C", str(parent), "--literal-pathspecs", "ls-tree", "-z", "HEAD", "--", relative,
                                 timeout=remaining_timeout(60, deadline, stopped), stopped=stopped)
        match = re.fullmatch(r"160000 commit ([0-9a-f]{40}|[0-9a-f]{64})\t" + re.escape(relative) + "\x00", result.stdout)
        if result.returncode or not match:
            raise ConfigError(f"selected submodule is not a pinned Git submodule: {path}")
        if destination.resolve() != destination or (destination.exists() and (not destination.is_dir() or any(destination.iterdir()))):
            raise ConfigError(f"selected submodule destination is not an empty directory: {path}")
        destination.mkdir(parents=True, exist_ok=True)
        _fetch_repository(url, match[1], destination, deadline=deadline, stopped=stopped)
        checked_out.append(destination)


def checkout_repository(url: str, revision: str, destination: Path, *, submodules: dict[str, str] | None = None,
                        deadline=None, stopped=None) -> Path:
    """Fetch only the selected repository, then publish its frozen source tree."""
    validate_repository(url, revision)
    validate_submodules(submodules or {})
    destination = destination.resolve()
    staging = destination.with_name(".fbv3-checkout-" + uuid.uuid4().hex)
    staging.mkdir(parents=True)
    try:
        _fetch_repository(url, revision, staging, deadline=deadline, stopped=stopped)
        _checkout_submodules(staging, submodules or {}, deadline=deadline, stopped=stopped)
        return snapshot_source(staging, destination, deadline=deadline, stopped=stopped)
    finally:
        remove_tree(staging, ignore_errors=True)


def _copy_file(source: str, destination: str, *, deadline=None, stopped=None) -> str:
    """Use a copy-on-write clone where supported, never a shared hard link."""
    remaining_timeout(1, deadline, stopped)
    try:
        import fcntl
        with open(source, "rb") as src, open(destination, "wb") as dst:
            fcntl.ioctl(dst.fileno(), 0x40049409, src.fileno())  # Linux FICLONE
    except (ImportError, OSError):
        if deadline is None and stopped is None:
            return shutil.copy2(source, destination)
        with open(source, "rb") as src, open(destination, "wb") as dst:
            while True:
                remaining_timeout(1, deadline, stopped)
                block = src.read(8 * 1024 * 1024)
                if not block:
                    break
                dst.write(block)
    remaining_timeout(1, deadline, stopped)
    shutil.copystat(source, destination)
    return destination


def _snapshot_tree(source: Path, destination: Path, *, exclude=(), deadline=None, stopped=None) -> Path:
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
        remaining_timeout(1, deadline, stopped)
        skipped = set()
        for name in names:
            path = Path(directory) / name
            if path == destination or any(path == item or path.is_relative_to(item) for item in excluded):
                skipped.add(name)
                continue
            mode = path.lstat().st_mode
            if stat.S_ISDIR(mode) and (path / ".fbv3-run").is_file():
                skipped.add(name)
                continue
            if stat.S_ISLNK(mode):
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
    shutil.copytree(source, destination, symlinks=True,
                    copy_function=lambda src, dst: _copy_file(src, dst, deadline=deadline, stopped=stopped), ignore=ignored)
    for relative, target in links.items():
        remaining_timeout(1, deadline, stopped)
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


def source_git(source: Path) -> list[str]:
    """Select exactly this source root, including a linked-worktree gitfile."""
    root = source.resolve()
    return ["git", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=" + os.devnull,
            "-c", "core.pager=cat", "--git-dir=" + str(root / ".git"), "--work-tree=" + str(root)]


def _config_value(config: Path, name: str, *, deadline=None, stopped=None) -> str:
    if not config.is_file() or not config.resolve().is_relative_to(config.parent.resolve()):
        return ""
    result = subprocess.run(["git", "config", "--file", str(config), "--no-includes", "--get", name],
                            capture_output=True, text=True, timeout=remaining_timeout(30, deadline, stopped), check=False, env=git_environment())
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


def public_repository_url(value: str) -> str:
    """A credential-free remote URI, excluding local filesystem locations."""
    if not isinstance(value, str):
        return ""
    value = _safe_remote(value)
    if value.startswith("git@") and ":" in value:
        host, path = value[4:].split(":", 1)
        value = "ssh://" + host + "/" + path.lstrip("/")
    try:
        parsed = urllib.parse.urlsplit(value)
        return value if parsed.scheme in ("http", "https", "ssh", "git") and parsed.hostname else ""
    except ValueError:
        return ""


def repository_identity(value: str) -> str:
    """Compare remote identities across HTTPS and SSH transport spellings."""
    from fbv3.discovery.policy import github_repository
    if not isinstance(value, str):
        return ""
    if canonical := github_repository(value):
        return canonical
    url = public_repository_url(value)
    if not url:
        return ""
    parsed = urllib.parse.urlsplit(url)
    host = parsed.hostname.lower()
    if ":" in host:
        host = "[" + host + "]"
    if parsed.port and parsed.port != {"http": 80, "https": 443, "ssh": 22, "git": 9418}.get(parsed.scheme):
        host += ":" + str(parsed.port)
    return host + "/" + parsed.path.strip("/").removesuffix(".git")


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


def _preserves_executable_bits(directory: Path) -> bool:
    probe = directory / (".fbv3-filemode-" + uuid.uuid4().hex)
    with probe.open("xb"):
        pass
    try:
        probe.chmod(0o600)
        if probe.stat().st_mode & stat.S_IXUSR:
            return False
        probe.chmod(0o700)
        return bool(probe.stat().st_mode & stat.S_IXUSR)
    except OSError as exc:
        if exc.errno in {errno.ENOTSUP, errno.EOPNOTSUPP, errno.ENOSYS, errno.EPERM}:
            return False
        raise
    finally:
        probe.unlink(missing_ok=True)


def adapt_copied_git_file_modes(tree: Path, *, deadline=None) -> list[str]:
    """Adapt owned image copies to filesystems that cannot store Unix modes.

    Git probes this when creating a checkout, but docker cp carries the old
    filesystem's setting along with .git. Content changes remain detectable.
    """
    tree = tree.resolve()
    remaining_timeout(1, deadline)
    if _preserves_executable_bits(tree):
        return []
    configured = []
    for directory, directories, files in os.walk(tree, followlinks=False):
        remaining_timeout(1, deadline)
        root = Path(directory)
        marker = ".git" in directories or ".git" in files
        directories[:] = [name for name in directories if name != ".git"]
        if not marker or (root / ".git").is_symlink():
            continue
        try:
            metadata = _git_metadata(root)
        except ConfigError:
            continue
        if not metadata:
            continue
        directory, common = metadata
        config = common / "config"
        if (not directory.is_relative_to(tree) or not common.is_relative_to(tree)
                or config.is_symlink()):
            raise ConfigError("copied source Git metadata leaves its owned tree")
        result = run_process(["git", "config", "--file", str(config), "--replace-all", "core.filemode", "false"],
                             text=True, timeout=remaining_timeout(30, deadline), env=git_environment())
        if result.returncode:
            raise ConfigError("could not adapt copied source Git file modes: " + result.stderr.strip()[-500:])
        configured.append(root.relative_to(tree).as_posix())
    return configured


def _portable_git_refs(directory: Path, *, deadline=None, stopped=None) -> tuple[str, str, dict[str, str]]:
    """Export logical refs, merging shared and selected-worktree ref stores."""
    prefix = ["git", "-c", "core.hooksPath=" + os.devnull, "-c", "core.fsmonitor=false",
              "--git-dir=" + str(directory)]

    def command(*args):
        return run_process([*prefix, *args], text=True,
            timeout=remaining_timeout(30, deadline, stopped), stopped=stopped, env=git_environment())

    def refname(value):
        return (value.startswith("refs/") and not any(ord(c) < 33 or ord(c) == 127 for c in value)
                and "\\" not in value and all(part not in ("", ".", "..") for part in value.split("/")))

    def object_id(value):
        return re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", value) is not None

    result = command("for-each-ref", "--format=%(objectname)%09%(refname)%09%(symref)")
    if result.returncode:
        raise ConfigError("could not read the selected source Git references")
    packed, symbolic = [], {}
    for line in result.stdout.splitlines():
        fields = line.split("\t")
        if len(fields) != 3 or not object_id(fields[0]) or not refname(fields[1]) or (fields[2] and not refname(fields[2])):
            raise ConfigError("the selected source has unsupported Git references")
        oid, name, target = fields
        if target:
            symbolic[name] = target
        else:
            packed.append((name, oid))
    head = command("symbolic-ref", "-q", "HEAD")
    if head.returncode == 0 and refname(head.stdout.strip()):
        head_text = "ref: " + head.stdout.strip() + "\n"
    else:
        head = command("rev-parse", "--verify", "HEAD")
        if head.returncode or not object_id(head.stdout.strip()):
            raise ConfigError("could not read the selected source Git HEAD")
        head_text = head.stdout.strip() + "\n"
    return head_text, "".join(oid + " " + name + "\n" for name, oid in sorted(packed)), symbolic


def _copy_git_metadata(directory: Path, common: Path, destination: Path, *, deadline=None, stopped=None) -> None:
    head, packed_refs, symbolic_refs = _portable_git_refs(directory, deadline=deadline, stopped=stopped)
    transient = {"config", "config.worktree", "hooks", "logs", "worktrees", "modules", "FETCH_HEAD",
        "ORIG_HEAD", "MERGE_HEAD", "MERGE_MSG", "MERGE_MODE", "CHERRY_PICK_HEAD", "REVERT_HEAD",
        "REBASE_HEAD", "AUTO_MERGE", "COMMIT_EDITMSG", "rebase-apply", "rebase-merge", "sequencer",
        "HEAD", "refs", "packed-refs", "reftable"}
    omitted = tuple(common / name for name in transient)
    _snapshot_tree(common, destination, exclude=omitted, deadline=deadline, stopped=stopped)
    if directory != common:
        for item in directory.iterdir():
            remaining_timeout(1, deadline, stopped)
            if item.name in transient | {"commondir", "gitdir", "locked"} or item.name.endswith(".lock"):
                continue
            target = destination / item.name
            if item.is_symlink():
                raise ConfigError(f"unsupported symbolic link in worktree Git metadata: {item.name}")
            if item.is_dir():
                if target.exists():
                    remove_tree(target)
                _snapshot_tree(item, target, deadline=deadline, stopped=stopped)
            elif item.is_file():
                _copy_file(str(item), str(target), deadline=deadline, stopped=stopped)
    for path in destination.rglob("*.lock"):
        if path.is_file() or path.is_symlink():
            path.unlink()
    origin = _safe_remote(_config_value(common / "config", "remote.origin.url", deadline=deadline, stopped=stopped))
    object_format = _config_value(common / "config", "extensions.objectFormat", deadline=deadline, stopped=stopped)
    extensions = {"objectFormat": "sha256"} if object_format == "sha256" else {}
    config = "[core]\n\trepositoryformatversion = " + ("1" if extensions else "0") + "\n\tbare = false\n\tfilemode = false\n"
    if origin:
        config += "[remote \"origin\"]\n\turl = " + json.dumps(origin, ensure_ascii=False) + "\n"
    if extensions:
        config += "[extensions]\n" + "".join(f"\t{key} = {value}\n" for key, value in extensions.items())
    (destination / "config").write_text(config)
    # Store refs in the files format so older Git installations in build images
    # can read a source checkout created with the reftable backend.
    (destination / "refs").mkdir()
    (destination / "HEAD").write_text(head, encoding="utf-8")
    (destination / "packed-refs").write_text(packed_refs, encoding="utf-8")
    for name, target in symbolic_refs.items():
        path = destination / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("ref: " + target + "\n", encoding="utf-8")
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
            timeout=remaining_timeout(1800, deadline, stopped), check=False, env=git_environment())
        if result.returncode:
            raise ConfigError("could not make the source Git object store self-contained")
        alternates.unlink()


def _snapshot_source_into(source: Path, destination: Path, *, exclude=(), deadline=None, stopped=None) -> Path:
    """Freeze source and portable Git metadata without sharing writable inodes."""
    source = source.resolve(strict=True)
    repositories = {}
    for directory, directories, files in os.walk(source, followlinks=False):
        remaining_timeout(1, deadline, stopped)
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
    result = _snapshot_tree(source, destination, exclude=omissions, deadline=deadline, stopped=stopped)
    for relative, metadata in repositories.items():
        _copy_git_metadata(*metadata, result / relative / ".git", deadline=deadline, stopped=stopped)
    return result


def snapshot_source(source: Path, destination: Path, *, exclude=(), deadline=None, stopped=None) -> Path:
    """Publish only a complete source snapshot; cancellation leaves no partial tree."""
    source, destination = source.resolve(strict=True), destination.resolve()
    if source == destination or source.is_relative_to(destination):
        raise ConfigError("source snapshot destination must not contain the source tree")
    if destination.exists() and (not destination.is_dir() or any(destination.iterdir())):
        raise ConfigError(f"source snapshot destination is not empty: {destination}")
    staging = destination.with_name(".fbv3-source-" + uuid.uuid4().hex)
    try:
        _snapshot_source_into(source, staging, exclude=(*exclude, destination), deadline=deadline, stopped=stopped)
        remaining_timeout(1, deadline, stopped)
        if destination.exists():
            destination.rmdir()
        staging.rename(destination)
        return destination
    finally:
        if staging.exists():
            remove_tree(staging)


def git_metadata(source: Path, *, deadline=None, stopped=None) -> dict:
    """Read version information without running configured hooks or filters."""
    prefix = source_git(source)
    env = git_environment()
    try:
        filters = run_process([*prefix, "config", "--name-only", "--get-regexp",
            r"^filter\..*\.(clean|smudge|process|required)$"], text=True,
            timeout=remaining_timeout(30, deadline, stopped), stopped=stopped, env=env)
        for driver in sorted({key.rsplit(".", 1)[0] for key in filters.stdout.splitlines()}):
            prefix[1:1] = ["-c", driver + ".clean=cat", "-c", driver + ".smudge=cat",
                           "-c", driver + ".process=", "-c", driver + ".required=false"]
        def output(*args):
            result = run_process([*prefix, *args], text=True,
                                 timeout=remaining_timeout(30, deadline, stopped), stopped=stopped, env=env)
            return result.stdout.strip() if result.returncode == 0 else None
        commit = output("rev-parse", "HEAD") or ""
        dirty = output("status", "--porcelain") if commit else None
        from fbv3.discovery.policy import github_repository
        remote = public_repository_url(output("remote", "get-url", "origin") or "")
        return {"source_commit": commit, "source_dirty": None if dirty is None else bool(dirty),
                "source_repository": github_repository(remote), "source_repository_url": remote}
    except (OSError, subprocess.TimeoutExpired):
        return {"source_commit": "", "source_dirty": None, "source_repository": "", "source_repository_url": ""}


def dependency_metadata(source: Path, *, deadline=None, stopped=None) -> list[dict]:
    """Record checked-out nested repositories without fetching missing modules."""
    source = source.resolve()
    dependencies = []
    for directory, directories, files in os.walk(source, followlinks=False):
        remaining_timeout(1, deadline, stopped)
        root = Path(directory)
        marker = ".git" in directories or ".git" in files
        directories[:] = sorted(name for name in directories if name != ".git")
        if root == source or not marker:
            continue
        try:
            metadata = _git_metadata(root)
        except (ConfigError, OSError):
            continue
        if metadata:
            info = git_metadata(root, deadline=deadline, stopped=stopped)
            if info.get("source_commit"):
                dependencies.append({"path": root.relative_to(source).as_posix(), **info})
    return dependencies


def missing_submodules(source: Path, *, dependencies=None, deadline=None, stopped=None) -> list[dict]:
    """List absent gitlinks and their declared URLs without contacting them."""
    source = source.resolve()
    dependencies = dependency_metadata(source, deadline=deadline, stopped=stopped) if dependencies is None else dependencies
    initialized = {item["path"] for item in dependencies}
    result = []
    for relative_root in ("", *(item["path"] for item in dependencies)):
        root = source / relative_root
        try:
            if not _git_metadata(root):
                continue
        except (ConfigError, OSError):
            continue
        def git(*args):
            return _repository_git("-C", str(root), *args,
                                   timeout=remaining_timeout(60, deadline, stopped), stopped=stopped)
        tree = git("ls-tree", "-r", "-z", "HEAD")
        if tree.returncode:
            continue
        declarations = git("config", "--blob", "HEAD:.gitmodules", "--no-includes", "--null", "--get-regexp",
                           r"^submodule\..*\.(path|url)$")
        modules = {}
        for field in declarations.stdout.split("\x00"):
            key, separator, value = field.partition("\n")
            if separator:
                name, _, attribute = key.rpartition(".")
                modules.setdefault(name, {})[attribute] = value
        urls = {item.get("path"): item.get("url", "") for item in modules.values()}
        origin = git("remote", "get-url", "origin")
        remote = _safe_remote(origin.stdout.strip()) if not origin.returncode else ""
        for field in tree.stdout.split("\x00"):
            match = re.fullmatch(r"160000 commit ([0-9a-f]{40}|[0-9a-f]{64})\t(.+)", field)
            if not match:
                continue
            path = "/".join(part for part in (relative_root, match[2]) if part)
            if path in initialized:
                continue
            url = urls.get(match[2], "")
            if url.startswith(("./", "../")) and remote.startswith("https://"):
                url = urllib.parse.urljoin(remote.rstrip("/") + "/", url)
            try:
                validate_submodules({path: url})
            except ConfigError:
                url = ""
            result.append({"path": path, "pinned_commit": match[1], "repository_url": url})
    return sorted(result, key=lambda item: item["path"])
