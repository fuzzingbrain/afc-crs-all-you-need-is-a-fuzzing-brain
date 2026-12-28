"""The package a maintainer receives for one confirmed defect.

``issue.md`` has one fixed form, ``repro.sh`` holds every command, and the crashing input,
the sources they need and the harness lie next to them. The commands are run in a fresh
container before the package counts as complete.
"""

from __future__ import annotations

import re
import shutil
from pathlib import Path

from fbv3.common.files import atomic_create_text, data_dir
from fbv3.triage import reproduction_oracle
from fbv3.triage.triage import (
    bundle_fingerprint,
    checked_sources,
    prepare_reproducer_bundle,
    run_reproducer,
    write_reproducer_sources,
)

INPUT = "crash_input.bin"
SECTIONS = ("summary", "root_cause", "stack_trace", "build", "reproduction", "impact", "suggested_fix")
RESERVED = frozenset(("issue.md", "repro.sh", INPUT, "harness", "dependencies", "src", "work"))


def signature() -> str:
    """How the user signs a report, word for word. It names a person, so it is a file on this machine only."""
    path = data_dir() / "report-signature.txt"
    return path.read_text(encoding="utf-8").strip() if path.is_file() else ""


def render_issue(title: str, sections: dict[str, str], *, project: str, commit: str, replay_output: str, signed: str) -> str:
    detector = re.search(r"\b(\w+Sanitizer)\b", replay_output)
    at = ", ".join(part for part in (detector.group(1) if detector else "", f"commit {commit[:10]}" if commit else "") if part)
    version = f"Version: {project}, commit `{commit}`." if commit else f"Version: {project}."
    text = {key: sections[key].strip() for key in SECTIONS}
    parts = [f"# {title.strip()}",
             "## Summary", text["summary"],
             "## Root cause", text["root_cause"],
             "## Stack trace" + (f" ({at})" if at else ""), "```\n" + text["stack_trace"] + "\n```",
             version + "\nBuild: " + text["build"],
             "## Reproduction", text["reproduction"],
             "## Impact", text["impact"],
             "## Suggested fix", text["suggested_fix"]]
    return "\n\n".join([*parts, *([signed] if signed else [])]) + "\n"


def render_script(commands: str, *, project: str, repository: str, commit: str) -> str:
    """The commands, after the lines that fetch the tested source; ``SRC`` may name a checkout instead."""
    if repository and commit:
        source = ('if [ -z "${SRC:-}" ]; then\n'
                  '  SRC="$HERE/src"\n'
                  f'  [ -d "$SRC" ] || git clone {repository} "$SRC"\n'
                  f'  git -C "$SRC" checkout -q {commit}\n'
                  '  git -C "$SRC" submodule update -q --init --recursive\n'
                  'fi\n')
    else:
        source = f': "${{SRC:?set SRC to the source of {project}}}"\n'
    return ("#!/usr/bin/env bash\nset -euo pipefail\n"
            'HERE="$(cd -- "$(dirname -- "$0")" && pwd)"\n' + source +
            'WORK="${WORK:-$HERE/work}"\nmkdir -p "$WORK"\n'
            f'INPUT="$HERE/{INPUT}"\n\n' + commands.replace("\r\n", "\n").strip() + "\n")


def write_package(destination: Path, *, title: str, sections: dict[str, str], commands: str,
                  files: dict[str, str] | None, context: dict) -> None:
    missing = [name for name, value in {"title": title, "commands": commands, **sections}.items() if not value.strip()]
    if missing:
        raise ValueError("these parts are empty: " + ", ".join(missing))
    sources = checked_sources(files, RESERVED)
    destination.mkdir(parents=True, exist_ok=False)
    known = {key: context[key] for key in ("project", "commit")}
    atomic_create_text(destination / "issue.md", render_issue(title, sections, **known,
                       replay_output=context["replay_output"], signed=context["signature"]))
    atomic_create_text(destination / "repro.sh", render_script(commands, **known, repository=context["repository"]))
    (destination / "repro.sh").chmod(0o755)
    for name, content in sources.items():
        atomic_create_text(destination / name, content)
    shutil.copy2(context["input"], destination / INPUT)
    shutil.copytree(context["harness"], destination / "harness")
    dependencies = Path(context["reproducer"]) / "dependencies"
    if dependencies.is_dir():
        shutil.copytree(dependencies, destination / "dependencies")


def check_package(package: Path, attempt: Path, *, context: dict, **run) -> dict:
    """Run ``repro.sh`` as the maintainer would, on the tested source, without FBv3's sanitizer settings."""
    bundle = attempt / "bundle"
    write_reproducer_sources(bundle, 'cp -a "$FBV3_SOURCE" "$FBV3_OUTPUT/checkout"\n',
        'env -u ASAN_OPTIONS -u UBSAN_OPTIONS -u MSAN_OPTIONS SRC="$FBV3_OUTPUT/checkout" WORK="$FBV3_OUTPUT" '
        'bash "$FBV3_BUNDLE/package/repro.sh"\n')
    shutil.copytree(package, bundle / "package")
    oracle = Path(context["reproducer"]) / reproduction_oracle.NAME
    if oracle.is_file():
        shutil.copy2(oracle, bundle / oracle.name)
    prepare_reproducer_bundle(bundle, Path(context["input"]))
    result = run_reproducer(artifact=Path(context["input"]), bundle=bundle, out=attempt, **run)
    return {**result, "package_sha256": bundle_fingerprint(package)}
