"""Entrypoint used by the portable Docker launchers."""

from __future__ import annotations

import ntpath
import base64
import binascii
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path, PurePosixPath

from fbv3 import cli
from fbv3.config import ConfigError, IntegrateConfig
from fbv3.runtime import auth
from fbv3.sandbox import docker, image

PATH_ARGUMENTS = ("task", "src", "prebuilt", "coverage_build", "harness", "output",
                  "output_file", "run_dir", "directory", "archive", "file", "message_file", "response_file", "patch", "policy_dir", "report_path", "corpus")


def workspace_path(value: str, host_workspace: str) -> str:
    """Map a Windows/macOS/Linux host path into the mounted workspace."""
    if not value:
        return value
    windows = bool(ntpath.splitdrive(host_workspace)[0])
    if windows:
        path = value.replace("\\", "/")
        base = host_workspace.replace("\\", "/").rstrip("/")
        if ntpath.isabs(value) and not path.startswith("/workspace/") and path != "/workspace":
            try:
                if ntpath.normcase(ntpath.commonpath([value, host_workspace])) != ntpath.normcase(ntpath.normpath(host_workspace)):
                    raise ValueError
                path = ntpath.relpath(value, host_workspace).replace("\\", "/")
            except ValueError:
                raise ConfigError(f"path is outside the mounted workspace {base}: {value}") from None
    else:
        path = value
        if path.startswith("/") and not (path == "/workspace" or path.startswith("/workspace/")):
            try:
                path = str(Path(path).relative_to(Path(host_workspace)))
            except ValueError:
                raise ConfigError(f"path is outside the mounted workspace {host_workspace}: {value}") from None
    # Resolve lexically; host and container filesystems need not be the same.
    from posixpath import normpath
    result = normpath(path if path.startswith("/") else "/workspace/" + path)
    if result != "/workspace" and not result.startswith("/workspace/"):
        raise ConfigError(f"path leaves the mounted workspace: {value}")
    return str(PurePosixPath(result))


def map_task_config(data: dict, host_workspace: str, base: Path) -> dict:
    """Normalize path-valued task fields, including Windows-authored JSON."""
    import copy
    result = copy.deepcopy(data)

    def convert(value):
        if not value:
            return value
        absolute = ntpath.isabs(value) if ntpath.splitdrive(host_workspace)[0] else value.startswith("/")
        return workspace_path(value if absolute else str(base / value.replace("\\", "/")), host_workspace)

    for key in ("source_dir", "output"):
        if result.get(key):
            result[key] = convert(result[key])
    for prebuilt in result.get("prebuilt") or []:
        for key in ("asan_out", "coverage_out", "source_dir"):
            if prebuilt.get(key):
                prebuilt[key] = convert(prebuilt[key])
        if prebuilt.get("harness_sources"):
            prebuilt["harness_sources"] = [convert(value) for value in prebuilt["harness_sources"]]
        if prebuilt.get("corpus_dirs"):
            prebuilt["corpus_dirs"] = [convert(value) for value in prebuilt["corpus_dirs"]]
    if (result.get("directed") or {}).get("corpus_dirs"):
        result["directed"]["corpus_dirs"] = [convert(value) for value in result["directed"]["corpus_dirs"]]
    if (result.get("integrate") or {}).get("initial_build"):
        result["integrate"]["initial_build"] = convert(result["integrate"]["initial_build"])
    for key in ("policy_dir", "security_proxy"):
        if (result.get("triage") or {}).get(key):
            result["triage"][key] = convert(result["triage"][key])
    return result


def setup() -> int:
    base = IntegrateConfig().base_image
    if not docker.image_exists(base):
        rc = subprocess.call(["docker", "pull", "--platform", "linux/amd64", base])
        if rc:
            return rc
    image.ensure_image()
    print("Toolchain and workspace images are ready. Run `login claude` or `login codex` next.")
    return 0


def import_login(backend: str) -> int:
    """Import only the selected CLI credential file, never the host home tree."""
    if backend not in auth.CHECKS:
        raise ConfigError("import-login expects claude or codex")
    raw = sys.stdin.buffer.read(1024 * 1024 + 1)
    if len(raw) > 1024 * 1024:
        raise ConfigError("credential file is too large")
    try:
        value = json.loads(raw)
    except ValueError as exc:
        raise ConfigError("credential input is not valid JSON") from exc
    if not isinstance(value, dict):
        raise ConfigError("credential input must be a JSON object")
    relative = ".codex/auth.json" if backend == "codex" else ".claude/.credentials.json"
    path = Path.home() / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    old = path.read_bytes() if path.is_file() else None

    def replace(contents: bytes):
        fd, temporary = tempfile.mkstemp(prefix=".login-", dir=path.parent)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(contents)
            os.replace(temporary, path)
        finally:
            Path(temporary).unlink(missing_ok=True)

    replace(raw)
    try:
        result = auth.CHECKS[backend]()
    except Exception:
        if old is None:
            path.unlink(missing_ok=True)
        else:
            replace(old)
        raise ConfigError(f"the imported {backend} credential did not authenticate a subscription; previous login restored") from None
    print(result)
    return 0


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "--encoded-argv":
        try:
            if len(argv) != 2 or len(argv[1]) > 1400000:
                raise ValueError("invalid size")
            decoded = json.loads(base64.b64decode(argv[1], validate=True).decode("utf-8"))
            if not isinstance(decoded, list) or any(not isinstance(value, str) or "\0" in value for value in decoded):
                raise ValueError("expected a string array")
            argv = decoded
        except (ValueError, UnicodeError, binascii.Error) as exc:
            print(f"configuration error: invalid encoded arguments: {exc}", file=sys.stderr)
            return 2
    if not argv:
        argv = ["--help"]
    if argv == ["setup"]:
        return setup()
    if argv and argv[0] == "import-login":
        try:
            if len(argv) != 2:
                raise ConfigError("usage: import-login claude|codex")
            return import_login(argv[1])
        except ConfigError as exc:
            print(f"configuration error: {exc}", file=sys.stderr)
            return 2
    if argv and argv[0] == "login":
        if len(argv) != 2 or argv[1] not in auth.CHECKS:
            print("usage: login claude|codex", file=sys.stderr)
            return 2
        command = (["codex", "login", "--device-auth"] if argv[1] == "codex" else
                   ["claude", "auth", "login", "--claudeai"])
        return subprocess.call(command, env=auth.scrubbed_env())
    if argv == ["shell"]:
        return subprocess.call(["bash", "-l"], env=auth.scrubbed_env())
    if argv and argv[0] == "engine":
        return subprocess.call(["docker", *argv[1:]], env=auth.scrubbed_env())
    args = cli.build_parser().parse_args(argv)
    host = os.environ.get("FBV3_HOST_WORKSPACE", "")
    try:
        if host:
            for name in PATH_ARGUMENTS:
                value = getattr(args, name, None)
                if isinstance(value, list):
                    setattr(args, name, [workspace_path(v, host) for v in value])
                elif isinstance(value, str) and value:
                    setattr(args, name, workspace_path(value, host))
        return cli.dispatch(args)
    except ConfigError as exc:
        print(f"configuration error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
