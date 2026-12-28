"""Independent checks for user-facing acceptance tests.

Keep this module free of FBv3 imports: its job is to check the delivered bytes
and public process behavior without asking the implementation for the answer.
"""

from __future__ import annotations

import hashlib
import json
import os
import signal
import sqlite3
import subprocess
import sys
import tarfile
import uuid
from pathlib import Path, PurePosixPath


SILENT_CLAUDE = """import json, pathlib, sys
if sys.argv[1:] == ["auth", "status", "--json"]:
    print(json.dumps({"loggedIn": True, "authMethod": "oauth", "subscriptionType": "test"}))
elif sys.argv[1:] == ["--version"]:
    print("2.1.339")
else:
    pathlib.Path("seeds").mkdir(exist_ok=True)  # all the corpus agent has to do
    pathlib.Path("seeds/one").write_bytes(b"a small corpus input")
    print(json.dumps({"type": "system", "subtype": "init", "apiKeySource": "none"}))
    print(json.dumps({"type": "result", "subtype": "success", "is_error": False, "result": "nothing to add"}))
"""


def silent_claude(directory):
    """A directory with a `claude` that speaks the real protocol, writes one input and hands in nothing else."""
    directory.mkdir()
    executable = directory / "claude"
    executable.write_text(f"#!{sys.executable}\n" + SILENT_CLAUDE)
    executable.chmod(0o755)
    return directory


def only_read_rules(result):
    """No agent took part in the scan, apart from those that read the project's security rules, write the corpus and review its crashes."""
    allowed = {"security_rules_reader", "corpus"} | ({"crash_auditor", "triager"} if any(
        group.get("crashes") for group in result.get("harness_runs") or []) else set())
    return set(result["sessions"].get("by_role") or {}) <= allowed


def retain_acceptance_evidence(root, name, *, failed=False):
    """Keep real Docker failures and crash evidence outside pytest retention."""
    root = Path(root)
    meaningful = failed or any(root.rglob("triage.json"))
    if not meaningful:
        meaningful = any(path.is_file() for path in root.rglob("crash-*")
                         if "crashes" in path.parts)
    if not meaningful:
        for database in root.rglob("fbv3.sqlite"):
            try:
                with sqlite3.connect(database.resolve().as_uri() + "?mode=ro", uri=True) as db:
                    meaningful = db.execute("SELECT 1 FROM crashes LIMIT 1").fetchone() is not None
            except sqlite3.Error:
                # Preserve an unreadable real test database for investigation.
                meaningful = True
            if meaningful:
                break
    if not meaningful:
        return None
    destination = Path(os.environ.get("FBV3_TEST_ACCEPTANCE_EVIDENCE", "runs/acceptance-evidence")).resolve()
    assert not destination.is_relative_to(root.resolve()), "evidence output must be outside pytest's temporary tree"
    destination.mkdir(parents=True, exist_ok=True)
    safe = "".join(character if character.isascii() and (character.isalnum() or character in "-_")
                   else "_" for character in name)[:100]
    archive = destination / (safe + "-" + uuid.uuid4().hex[:12] + ".tar.gz")
    temporary = archive.with_suffix(".gz.partial")
    try:
        with tarfile.open(temporary, "w:gz", compresslevel=1) as output:
            output.add(root, arcname="evidence")
        temporary.replace(archive)
    finally:
        temporary.unlink(missing_ok=True)
    with archive.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    Path(str(archive) + ".sha256").write_text(digest + "  " + archive.name + "\n")
    return archive


def run_cli(*args, cwd=None, timeout=120, log_path=None, expected=0, env=None, prefix=None):
    argv = [*(prefix or [sys.executable, "-m", "fbv3"]), *map(str, args)]
    options = dict(cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                   text=True, encoding="utf-8", errors="replace")
    if os.name != "nt":
        options["start_new_session"] = True
    process = subprocess.Popen(argv, **options)
    try:
        stdout, stderr = process.communicate(timeout=timeout)
    except BaseException as exc:
        def stop(force=False):
            try:
                if os.name == "nt":
                    process.kill()
                else:
                    os.killpg(process.pid, signal.SIGKILL if force else signal.SIGTERM)
            except ProcessLookupError:
                pass
        stop()
        try:
            stdout, stderr = process.communicate(timeout=15)
        except subprocess.TimeoutExpired:
            stop(force=True)
            stdout, stderr = process.communicate()
        if log_path:
            reason = "TIMEOUT" if isinstance(exc, subprocess.TimeoutExpired) else "INTERRUPTED: " + type(exc).__name__
            with Path(log_path).open("a", encoding="utf-8") as log:
                log.write(f"$ {' '.join(argv)}\n{stdout}{stderr}\n{reason}\n")
        if isinstance(exc, subprocess.TimeoutExpired):
            raise AssertionError(f"CLI exceeded {timeout}s: {argv}; {stderr[-2000:]}") from None
        raise
    if log_path:
        with Path(log_path).open("a", encoding="utf-8") as log:
            log.write(f"$ {' '.join(argv)}\n{stdout}{stderr}\nexit: {process.returncode}\n")
    if expected is not None:
        assert process.returncode == expected, (
            f"CLI exited {process.returncode}, expected {expected}: {argv}\n"
            f"{stdout[-3000:]}\n{stderr[-3000:]}")
    return subprocess.CompletedProcess(argv, process.returncode, stdout, stderr)


def inspect_archive(path, *, current_format=True):
    """Read and hash every member independently of FBv3's bundle verifier."""
    actual, names, documents = {}, set(), {}
    with tarfile.open(path, "r:gz") as archive:
        for member in archive:
            name = member.name
            assert name not in names, f"duplicate archive member: {name}"
            names.add(name)
            parts = PurePosixPath(name).parts
            assert parts and not name.startswith("/") and ".." not in parts
            assert "\\" not in name and "\0" not in name
            if member.isdir():
                actual[name] = {"directory": True}
            elif member.issym():
                assert not member.linkname.startswith("/")
                actual[name] = {"symlink": member.linkname}
            else:
                assert member.isfile(), f"unsupported archive member: {name}"
                stream = archive.extractfile(member)
                digest, size, content = hashlib.sha256(), 0, bytearray()
                keep = name in {"bundle-manifest.json", "result.json", "results/source.json", "results/tool.json", "results.sarif"}
                while chunk := stream.read(1024 * 1024):
                    digest.update(chunk)
                    size += len(chunk)
                    if keep:
                        content.extend(chunk)
                assert size == member.size
                if keep:
                    documents[name] = json.loads(content)
                if name != "bundle-manifest.json":
                    actual[name] = {"sha256": digest.hexdigest(), "size": size}
    manifest = documents["bundle-manifest.json"]
    assert manifest["format"] == "fbv3-report-bundle-v1"
    assert manifest["files"] == actual, "archive bytes disagree with the published manifest"
    assert manifest["run_id"] == documents["result.json"]["run_id"]
    assert {"result.json", "report.md", "results/source.json", "results/tool.json"} <= names
    # A retained source snapshot may legitimately contain Git metadata used by
    # its build. The report envelope must not include the live FBv3 workspace.
    assert not any(PurePosixPath(name).parts[0] in
                   {".git", ".claude", ".codex", "fbv3.sqlite", "shared", "harness", "sessions"}
                   for name in names)
    if current_format and "results.sarif" in documents:
        from sarif_contract import validate_if_selected
        validate_if_selected(documents["results.sarif"])
    return {"names": names, "documents": documents, "manifest": manifest}


def assert_git_source(source, revision):
    """Git, rather than the generated FBv3 summary, identifies the source."""
    def git(*args):
        return subprocess.run(["git", "-C", str(source), *args], check=True,
                              capture_output=True, text=True, timeout=30).stdout.strip()
    assert git("rev-parse", "HEAD") == revision
    assert not git("status", "--porcelain", "--untracked-files=no")
    git("diff", "--exit-code", revision, "--")
