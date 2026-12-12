"""Portable diagnostics for successful, rejected, and interrupted JVM builds."""
from __future__ import annotations

import json
import re
from pathlib import Path

from fbv3.jvm.evidence import digest, save
from fbv3.jvm.exception_contracts import EVIDENCE_FILES as EXCEPTION_EVIDENCE
from fbv3.jvm.entry_setup import EVIDENCE_FILES as ENTRY_EVIDENCE
from fbv3.jvm.processing_chain import EVIDENCE_FILES as CHAIN_EVIDENCE

MAX_FILE = 16 * 1024 * 1024
MAX_ATTEMPT = 64 * 1024 * 1024
FILES = ("build.sh", "build.log", "runtime.json", "review.json", "class-symbols.json", *EXCEPTION_EVIDENCE,
         *ENTRY_EVIDENCE, *CHAIN_EVIDENCE, "property-contracts.json", "property-api-build.log")
MEASUREMENT_FILES = ("coverage-before.xml", "coverage-before.exec", "coverage-before.log")
PROBE_FILES = ("witness.json", "input", "execution.log", "coverage.xml", "coverage.exec")


def publish(root: Path):
    from fbv3.jvm.recovery import _copy, _inside, _read
    root = Path(root)
    destination = root / "results/jvm-build-attempts"
    for directory in (root / "builds", root / "recipes", destination):
        _inside(root, directory)
    accepted = _read(root / "lg/jvm/campaign.json", {}).get("build")
    rejected = {}
    events = root / "events.jsonl"
    if events.is_file() and not events.is_symlink():
        with events.open(errors="replace") as stream:
            for line in stream:
                try:
                    row = json.loads(line)
                    if row.get("event") == "jvm_build_rejected" and type(row.get("round")) is int:
                        rejected[row["round"]] = str(row.get("reason", ""))[-8000:]
                except (ValueError, AttributeError):
                    continue
    numbers = {int(p.name) for p in (root / "builds").glob("*")
               if not p.is_symlink() and p.is_dir() and re.fullmatch(r"[1-9][0-9]*", p.name)}
    numbers.update(int(p.stem) for p in (root / "recipes").glob("*.json")
                   if not p.is_symlink() and p.is_file() and re.fullmatch(r"[1-9][0-9]*", p.stem))
    results = []
    for number in sorted(numbers):
        build = root / "builds" / str(number)
        target = destination / str(number)
        _inside(root, target)
        paths = [(root / "recipes" / f"{number}.json", "recipe.json")]
        paths.extend((build / name, name) for name in FILES)
        # A completed build may fail independent review before it becomes a
        # saved runtime. Keep its actual measurements available in the failure
        # report, subject to the same bounded diagnostic export limits.
        if number != accepted:
            execution = root / "shared/fuzz/jvm" / str(number)
            _inside(root, execution)
            paths.extend((execution / name, "execution/" + name) for name in MEASUREMENT_FILES)
            probes = execution / "probes"
            _inside(root, probes)
            selected_probes = []
            for probe in sorted(probes.glob("*")):
                if probe.is_symlink() or not probe.is_dir():
                    continue
                selected_probes.append(probe)
                paths.extend((probe / name, "execution/probes/" + probe.name + "/" + name)
                             for name in PROBE_FILES)
            # Decoded inventories can be substantially larger than the XML
            # proof. Prioritize intact inputs/logs/XML across all probes.
            paths.extend((execution / name, "execution/" + name) for name in
                         ("coverage-before.json", "coverage-before-jacoco.log", "coverage-before-classfiles.tsv"))
            for probe in selected_probes:
                paths.extend((probe / name, "execution/probes/" + probe.name + "/" + name)
                             for name in ("coverage.json", "coverage.log", "coverage-classfiles.tsv"))
        inspections = root / "shared/jvm-build-diagnostics" / str(number) / "class-inspections"
        _inside(root, inspections)
        if inspections.is_dir():
            paths.extend((p, "class-inspections/" + p.relative_to(inspections).as_posix())
                         for p in sorted(inspections.rglob("*")) if p.is_file() and not p.is_symlink()
                         and p.name in ("witness.json", "stdout.tsv", "stderr.log", "compile.log", "run.sh", "Fbv3ClassInfo.java"))
        harness = build / "harness"
        _inside(root, harness)
        if harness.is_dir():
            paths.extend((p, "harness/" + p.relative_to(harness).as_posix())
                         for p in sorted(harness.rglob("*")) if p.is_file() and not p.is_symlink())
        saved, omitted, total = [], [], 0
        for path, name in paths:
            if not path.is_file() or path.is_symlink():
                continue
            _inside(root, path)
            _inside(root, target / name)
            size = path.stat().st_size
            if size > MAX_FILE or total + size > MAX_ATTEMPT:
                (target / name).unlink(missing_ok=True)
                omitted.append({"path": name, "size": size, "reason": "diagnostic export size limit"})
                continue
            _copy(path, target / name)
            total += size
            saved.append({"path": name, "size": size, "sha256": digest(target / name)})
        state = "accepted" if number == accepted else "rejected" if number in rejected else "interrupted"
        value = {"round": number, "status": state, "reason": rejected.get(number, ""),
                 "runtime_included": False, "files": saved, "omitted": omitted}
        save(target / "attempt.json", value)
        results.append(value)
    if results:
        save(destination / "index.json", {"format": "fbv3-jvm-build-attempts-v1", "attempts": results})
    return results


def restore_analysis(root: Path):
    """Fill the readable report omitted by older JVM scans."""
    from fbv3.jvm.recovery import _inside, _read
    from fbv3.program_analysis import publish as publish_analysis
    directory = Path(root) / "results/program"
    _inside(Path(root), directory)
    value = _read(directory / "analysis.json", {})
    if value and isinstance(value.get("analysis"), dict) and not (directory / "program.md").exists():
        publish_analysis(value, directory)
