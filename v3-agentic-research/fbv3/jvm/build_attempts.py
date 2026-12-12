"""Portable diagnostics for successful, rejected, and interrupted JVM builds."""
from __future__ import annotations

import json
import hashlib
import re
from pathlib import Path

from fbv3.jvm.evidence import digest, save
from fbv3.jvm.exception_contracts import EVIDENCE_FILES as EXCEPTION_EVIDENCE
from fbv3.jvm.entry_setup import EVIDENCE_FILES as ENTRY_EVIDENCE
from fbv3.jvm.processing_chain import EVIDENCE_FILES as CHAIN_EVIDENCE
from fbv3.jvm.review_reuse import ORIGIN_FILES as REVIEW_ORIGIN_FILES

MAX_FILE = 16 * 1024 * 1024
MAX_ATTEMPT = 64 * 1024 * 1024
FILES = ("build.sh", "build.log", "runtime.json", "review.json", "review-policy.json", "review-reuse.json",
         *("review-origin/" + name for name in REVIEW_ORIGIN_FILES),
         "class-symbols.json", *EXCEPTION_EVIDENCE,
         *ENTRY_EVIDENCE, *CHAIN_EVIDENCE, "property-contracts.json", "property-api-build.log",
         "review-property-api/PropertyChecks.java", "review-property-api/identity.json")
MEASUREMENT_FILES = ("coverage-before.xml", "coverage-before.exec", "coverage-before.log", "coverage-before-report-tool.json")
PROBE_FILES = ("witness.json", "input", "execution.log", "coverage.xml", "coverage.exec", "coverage-report-tool.json")


def _observations(root, execution, build):
    """Return whole, checked diagnostic groups; never export a partial witness."""
    from fbv3.jvm.observation import checked
    from fbv3.jvm.recovery import _inside, _read
    directory = execution / "api-observations"
    _inside(root, directory)
    if not directory.is_dir():
        return [], []
    runtime = _read(build / "runtime.json", {})
    source_sha = _read(root / "results/source.json", {}).get("source_content_sha256")
    if not re.fullmatch(r"[0-9a-f]{64}", str(source_sha)) or not runtime:
        return [], [{"path": "execution/api-observations", "reason": "missing recorded runtime or source identity"}]
    identity = hashlib.sha256(json.dumps({**runtime, "source_sha256": source_sha}, sort_keys=True).encode()).hexdigest()
    groups, errors = [], []
    for path in sorted(directory.glob("*")):
        if not re.fullmatch(r"[0-9a-f]{32}", path.name):
            continue
        prefix = "execution/api-observations/" + path.name
        if len(groups) >= 64:
            errors.append({"path": prefix, "reason": "diagnostic observation count limit"})
            continue
        try:
            value = checked(path, identity, runtime["image"])
            names = [*value["files"], *("classes/" + name for name in value["classes"]), "witness.json"]
            groups.append(([(path / name, prefix + "/" + name) for name in names],
                           {"path": prefix, "runtime_sha256": identity, "image": runtime["image"]}))
        except (OSError, ValueError, TypeError, KeyError) as exc:
            errors.append({"path": prefix, "reason": "invalid Java API observation: " + str(exc)[:1000]})
    return groups, errors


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
        deferred, observations, observation_errors = [], [], []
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
            observations, observation_errors = _observations(root, execution, build)
            deferred.extend((execution / name, "execution/" + name) for name in
                         ("coverage-before.json", "coverage-before-jacoco.log", "coverage-before-classfiles.tsv"))
            for probe in selected_probes:
                deferred.extend((probe / name, "execution/probes/" + probe.name + "/" + name)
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
        saved, omitted, total = [], list(observation_errors), 0
        groups = [([item], None) for item in paths] + observations + [([item], None) for item in deferred]
        for group, observation in groups:
            selected = []
            for path, name in group:
                if not path.is_file() or path.is_symlink():
                    continue
                _inside(root, path)
                _inside(root, target / name)
                selected.append((path, name, path.stat().st_size))
            if observation and len(selected) != len(group):
                for _, name in group:
                    _inside(root, target / name)
                    (target / name).unlink(missing_ok=True)
                omitted.append({"path": observation["path"], "reason": "Java API observation changed before export"})
                continue
            if any(size > MAX_FILE for _, _, size in selected) or total + sum(size for _, _, size in selected) > MAX_ATTEMPT:
                for _, name, size in selected:
                    (target / name).unlink(missing_ok=True)
                    omitted.append({"path": name, "size": size, "reason": "diagnostic export size limit"})
                continue
            start, previous_total = len(saved), total
            for path, name, size in selected:
                _copy(path, target / name)
                total += size
                saved.append({"path": name, "size": size, "sha256": digest(target / name)})
            if observation:
                from fbv3.jvm.observation import checked
                try:
                    checked(target / observation["path"], observation["runtime_sha256"], observation["image"])
                except (OSError, ValueError, TypeError, KeyError) as exc:
                    for _, name, _ in selected:
                        (target / name).unlink(missing_ok=True)
                    del saved[start:]
                    total = previous_total
                    omitted.append({"path": observation["path"], "reason": "Java API observation changed during export: " + str(exc)[:1000]})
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
