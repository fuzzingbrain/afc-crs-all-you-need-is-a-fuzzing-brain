"""Retain measured JVM work when a campaign or its orchestrator is interrupted."""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import tempfile
import uuid
import xml.etree.ElementTree as ET
from copy import deepcopy
from pathlib import Path

from fbv3.config import ConfigError
from fbv3.jvm.evidence import bundle_manifest, coverage_xml, digest, recipe_artifacts_match, recipe_sources, save
from fbv3.jvm.exception_contracts import EVIDENCE_FILES as EXCEPTION_EVIDENCE
from fbv3.jvm.entry_setup import EVIDENCE_FILES as ENTRY_EVIDENCE
from fbv3.jvm.processing_chain import EVIDENCE_FILES as CHAIN_EVIDENCE
from fbv3.provenance import source_fingerprint


def _read(path, default):
    try:
        value = json.loads(path.read_text())
        return value if isinstance(value, type(default)) else default
    except (OSError, ValueError):
        return default


def _copy(source: Path, destination: Path):
    """A failed evidence copy must leave the previous complete file intact."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".jvm-evidence-", dir=destination.parent) as temporary:
        staged = Path(temporary) / "file"
        shutil.copy2(source, staged)
        staged.replace(destination)


def _inside(root: Path, path: Path):
    current = root
    for part in path.relative_to(root).parts:
        current = current / part
        if current.is_symlink():
            raise ConfigError("saved JVM path contains a symlink: " + str(path))


def retain_inputs(root: Path, campaign: Path):
    from fbv3.jvm.evidence import fault_format
    from fbv3.jvm.replay import complete, records as replay_records
    findings = {row.get("input_sha256"): row for row in replay_records(campaign) if isinstance(row, dict)}
    runtime = _read(root / "lg/jvm/jvm-runtime.json", {})
    task = _read(root / "task.json", {})
    attempts = (task.get("triage") or {}).get("replay_attempts", 3)
    target_class = (runtime.get("recipe") or {}).get("target_class", "")
    records = []
    directory = root / "results/jvm/raw-inputs"
    for path in sorted((campaign / "crashes").glob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        kind = path.name.split("-", 1)[0]
        if kind not in ("crash", "timeout", "oom", "leak", "slow"):
            continue
        sha = digest(path)
        destination = directory / sha
        if not destination.is_file() or digest(destination) != sha:
            _copy(path, destination)
        records.append({"name": path.name, "kind": kind, "sha256": sha,
                        "size": destination.stat().st_size, "path": "raw-inputs/" + sha,
                        "state": "replayed" if complete(findings.get(sha, {}), campaign, attempts, target_class,
                                                         fault_format(runtime.get("recipe") or {})) else "pending"})
    save(root / "results/jvm/inputs.json", records)
    return records


def publish_campaign(root: Path, campaign: Path):
    """Exportable logs and raw inputs do not depend on successful triage."""
    filtered = campaign / "fuzzer-inputs"
    _inside(root, filtered)
    if filtered.is_dir():
        from fbv3.fuzz.corpus import import_directories
        _inside(root, campaign / "corpus")
        import_directories([filtered], campaign / "corpus")
    for pattern in ("coverage-*", "fuzzer*.log", "fuzzer-segments.json", "findings.json", "replay-*.log"):
        for path in campaign.glob(pattern):
            if path.is_file() and not path.is_symlink():
                _copy(path, root / "results/jvm" / path.name)
    runtime = _read(root / "lg/jvm/jvm-runtime.json", {})
    if runtime:
        from fbv3.jvm.observation import publish
        publish(campaign, root / "results/jvm/api-observations", runtime)
    return retain_inputs(root, campaign)


def _runtime_evidence(root, runtime):
    """Restore an interrupted copy, retaining any displaced bytes outside exports."""
    from fbv3.sandbox.workspace import copy_runtime_bundle
    group, evidence = root / "lg/jvm", root / "results/jvm"
    evidence.mkdir(parents=True, exist_ok=True)
    for name, expected in (("runtime", runtime["files"]),
                           ("harness", bundle_manifest(group / "harness"))):
        destination = evidence / name
        if not destination.is_symlink() and bundle_manifest(destination) == expected:
            continue
        with tempfile.TemporaryDirectory(prefix=".jvm-recovery-", dir=evidence) as temporary:
            staging = Path(temporary) / name
            if name == "runtime":
                copy_runtime_bundle(group / "out/address", staging, "fbv3-jvm")
            else:
                shutil.copytree(group / name, staging)
            if bundle_manifest(staging) != expected:
                raise ConfigError("recovered JVM " + name + " does not match its manifest")
            if destination.exists() or destination.is_symlink():
                orphan = root / "recovery-orphans" / (name + "-" + uuid.uuid4().hex)
                orphan.parent.mkdir(exist_ok=True)
                destination.replace(orphan)
            staging.replace(destination)
    for name in ("build.sh", "jvm-build.json", "jvm-runtime.json", *EXCEPTION_EVIDENCE, *ENTRY_EVIDENCE, *CHAIN_EVIDENCE, "property-contracts.json"):
        if (group / name).is_file():
            _copy(group / name, evidence / name)


def accepted_campaign(root: Path):
    """Resolve an accepted campaign without confusing rejected harness rounds."""
    group = root / "lg/jvm"
    for path in (root / "source", group / "out/address", group / "harness", root / "builds",
                 root / "shared/fuzz/jvm", root / "results/jvm"):
        _inside(root, path)
    runtime = _read(group / "jvm-runtime.json", {})
    if not runtime:
        return None
    recipe = runtime.get("recipe")
    if (not isinstance(recipe, dict) or not runtime.get("files")
            or runtime.get("source_sha256") != source_fingerprint(root / "source")
            or runtime["files"] != bundle_manifest(group / "out/address")
            or not recipe_artifacts_match(group, recipe)):
        raise ConfigError("saved JVM recovery runtime or source changed")
    if recipe.get("semantic_properties"):
        from fbv3.jvm.properties import verify_saved_api
        project = _read(root / "task.json", {}).get("project")
        if not isinstance(project, str) or not project:
            raise ConfigError("saved JVM property recovery has no project identity")
        verify_saved_api(recipe, group / "out/address", group / "property-contracts.json", root / "source", project)
    identity = hashlib.sha256(json.dumps(runtime, sort_keys=True).encode()).hexdigest()
    marker = _read(group / "campaign.json", {})
    if marker:
        if (marker.get("format") != "fbv3-jvm-campaign-v1" or marker.get("runtime_sha256") != identity
                or type(marker.get("build")) is not int or marker["build"] < 1):
            raise ConfigError("saved JVM campaign identity changed")
        campaign = root / "shared/fuzz/jvm" / str(marker["build"])
        for path in (campaign / "crashes", campaign / "corpus"):
            _inside(root, path)
        if campaign.is_dir():
            # The accepted runtime is independently verified above. Its build
            # scratch directory may already have been archived or cleaned up.
            return campaign, runtime, identity
        raise ConfigError("the accepted JVM campaign directory is missing")
    else:
        # Runs predating campaign.json retained the accepted build's exact hashes.
        numbers = sorted((p.name for p in (root / "builds").glob("*")
                          if p.is_dir() and re.fullmatch(r"[1-9][0-9]*", p.name)), key=int, reverse=True)
    for number in numbers:
        build = root / "builds" / number
        campaign = root / "shared/fuzz/jvm" / number
        for path in (build / "out", build / "harness", campaign / "crashes", campaign / "corpus"):
            _inside(root, path)
        saved = _read(build / "runtime.json", {})
        if (not build.is_symlink() and not campaign.is_symlink() and campaign.is_dir()
                and saved.get("image") == runtime["image"] and saved.get("recipe") == recipe
                and recipe_artifacts_match(build, recipe)
                and saved.get("files") == bundle_manifest(build / "out")):
            # Old builds may retain intermediate classes beside their JARs.
            # Compare the actual exported runtime, after verifying the complete
            # original build, instead of requiring identical directory layouts.
            from fbv3.sandbox.workspace import copy_runtime_bundle
            with tempfile.TemporaryDirectory(prefix="fbv3-jvm-legacy-") as temporary:
                exported = Path(temporary) / "runtime"
                copy_runtime_bundle(build / "out", exported, "fbv3-jvm")
                if bundle_manifest(exported) == runtime["files"]:
                    return campaign, runtime, identity
    raise ConfigError("the accepted JVM campaign cannot be identified from its saved build")


def recover_assessments(root: Path, store, runtime: dict, identity: str, analysis: dict) -> dict:
    """Recover accepted finder outputs written before the orchestrator checkpoint."""
    from fbv3.jvm.source_encoding import source as source_encoding
    from fbv3.program_analysis import _citation
    root = root.resolve()
    project = _read(root / "task.json", {}).get("project", "")
    if not isinstance(project, str) or not project:
        raise ConfigError("saved JVM assessment recovery has no project identity")
    value = {"status": "incomplete", "assessments": [], "hypotheses": [], **deepcopy(analysis),
             "runtime_sha256": identity}
    complete = {row["function"]["name"] for row in value["assessments"] if row.get("status") == "complete"}
    restored = {row["session_id"] for row in value.get("recovered_assessments", [])}
    errors = {row["session_id"]: row for row in value.get("assessment_recovery_errors", [])}
    for session in store.sessions("jvm"):
        if session["role"] != "finder" or session["id"] in restored or session["subject"] in complete:
            continue
        try:
            directory = store.resolve_saved_path(session["session_dir"]).absolute()
            directory.relative_to(root / "shared/sessions")
            for path in (directory / "ctx.json", directory / "out/finder_assessment.json"):
                _inside(root, path)
            path = directory / "out/finder_assessment.json"
            if not path.is_file():
                continue
            context = _read(directory / "ctx.json", {})
            function = context.get("function") or {}
            if (context.get("run_id") != store.run_id or context.get("session_id") != session["id"]
                    or context.get("role") != "finder" or context.get("language") not in ("java", "jvm")
                    or context.get("jvm", {}).get("runtime_sha256") != identity
                    or function.get("name") != session["subject"]):
                raise ValueError("finder context does not match this run, runtime, and method")
            saved = _read(path, {})
            status, evidence, citations, remaining = (saved.get(k) for k in ("status", "evidence", "citations", "remaining"))
            if (status not in ("complete", "incomplete") or not isinstance(evidence, str) or not evidence.strip()
                    or not isinstance(citations, list) or not citations or not isinstance(remaining, str)
                    or status == "complete" and remaining.strip()):
                raise ValueError("invalid retained JVM assessment")
            checked = []
            for citation in citations:
                if not isinstance(citation, str) or not citation.removeprefix("/src/").startswith(project + "/"):
                    raise ValueError("assessment citation leaves the selected project")
                local = citation.removeprefix("/src/").removeprefix(project + "/")
                checked.append(project + "/" + _citation(root / "source", local,
                    encoding=source_encoding(runtime["recipe"]))[0])
            assigned = function.get("file", "").removeprefix("/src/")
            if not assigned or not any(c.rsplit(":", 1)[0] == assigned for c in checked):
                raise ValueError("retained assessment does not cite its assigned method's source file")
            receipt = {"session_id": session["id"], "function": function["name"],
                "context_sha256": digest(directory / "ctx.json"), "assessment_sha256": digest(path)}
            assessment = {"function": function, "status": status,
                "evidence": evidence, "citations": checked, "remaining": remaining}
            if assessment not in value["assessments"]:
                value["assessments"].append(assessment)
            value.setdefault("recovered_assessments", []).append(receipt)
            restored.add(session["id"])
            errors.pop(session["id"], None)
            if status == "complete":
                complete.add(function["name"])
        except (OSError, ValueError, TypeError, AttributeError) as exc:
            errors[session["id"]] = {"session_id": session["id"], "reason": str(exc)}
    if errors:
        value["assessment_recovery_errors"] = list(errors.values())
    else:
        value.pop("assessment_recovery_errors", None)
    if value["status"] == "running":
        value.update(status="incomplete", reason="recovered after interrupted orchestrator")
    if value != analysis:
        save(root / "results/jvm-analysis.json", value)
    return value


def recover_hypotheses(root: Path, store, runtime: dict, identity: str, analysis: dict) -> dict:
    """Recover tool-accepted leads that had not reached the orchestrator database."""
    from fbv3.jvm.source_encoding import source as source_encoding
    from fbv3.jvm.submissions import read, fields
    from fbv3.program_analysis import _citation
    root = root.resolve()
    project = _read(root / "task.json", {}).get("project", "")
    if not isinstance(project, str) or not project:
        raise ConfigError("saved JVM hypothesis recovery has no project identity")
    value = {"status": "incomplete", "assessments": [], "hypotheses": [], **deepcopy(analysis),
             "runtime_sha256": identity}
    recovered = {(row["session_id"], row["local_id"]) for row in value.get("recovered_hypotheses", [])}
    errors = {row["session_id"]: row for row in value.get("hypothesis_recovery_errors", [])}
    for session in store.sessions("jvm"):
        if session["role"] != "finder":
            continue
        try:
            directory = store.resolve_saved_path(session["session_dir"]).absolute()
            directory.relative_to(root / "shared/sessions")
            path = directory / "out/vhs.jsonl"
            for item in (directory / "ctx.json", path):
                _inside(root, item)
            if not path.is_file():
                continue
            context = _read(directory / "ctx.json", {})
            function = context.get("function") or {}
            if (context.get("run_id") != store.run_id or context.get("session_id") != session["id"]
                    or context.get("role") != "finder" or context.get("language") not in ("java", "jvm")
                    or context.get("jvm", {}).get("runtime_sha256") != identity
                    or function.get("name") != session["subject"]):
                raise ValueError("finder context does not match this run, runtime, and method")
            assigned = function.get("file", "").removeprefix("/src/")
            if not assigned.startswith(project + "/"):
                raise ValueError("finder source file leaves the selected project")
            _citation(root / "source", assigned.removeprefix(project + "/") + ":1",
                      encoding=source_encoding(runtime["recipe"]))
            function = {**function, "file": assigned}
            rows, receipt = read(path)
            for row in rows:
                body = fields(row, function)
                vid, created = store.record_vh_submission("jvm", session["id"], row["local_id"],
                                                          reuse_matching=True, **body)
                if vid not in value["hypotheses"]:
                    value["hypotheses"].append(vid)
                key = (session["id"], row["local_id"])
                if key not in recovered:
                    value.setdefault("recovered_hypotheses", []).append({"session_id": session["id"],
                        "local_id": row["local_id"], "vh_id": vid, "created": created,
                        "context_sha256": digest(directory / "ctx.json"), "submissions_sha256": receipt["sha256"]})
                    recovered.add(key)
            if receipt.get("incomplete_tail"):
                raise ValueError("retained complete hypotheses; final JSONL submission was interrupted")
            errors.pop(session["id"], None)
        except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
            errors[session["id"]] = {"session_id": session["id"], "reason": str(exc)}
    if errors:
        value["hypothesis_recovery_errors"] = list(errors.values())
    else:
        value.pop("hypothesis_recovery_errors", None)
    if value["status"] == "running":
        value.update(status="incomplete", reason="recovered after interrupted orchestrator")
    if value != analysis:
        save(root / "results/jvm-analysis.json", value)
    return value


def recover_progress(root: Path, store, *, previous=None):
    from fbv3.jvm.build_attempts import publish, restore_analysis
    publish(root)
    restore_analysis(root)
    resolved = accepted_campaign(root)
    if resolved is None:
        return None
    campaign, runtime, identity = resolved
    _runtime_evidence(root, runtime)
    inputs = publish_campaign(root, campaign)
    measurements, errors = {}, []
    for label in ("before", "after"):
        xml = campaign / ("coverage-" + label + ".xml")
        if not xml.is_file() or xml.is_symlink():
            continue
        try:
            measurements[label] = coverage_xml(xml, root / "source",
                sources=recipe_sources(root / "source", runtime["recipe"]))
        except (OSError, ValueError, ET.ParseError) as exc:
            errors.append(label + ": " + str(exc))
    def counts(value):
        c = value.get("counters", {})
        return ({"functions_covered": c["METHOD"]["covered"], "functions_total": c["METHOD"]["total"],
                 "branches_covered": c["BRANCH"]["covered"], "branches_total": c["BRANCH"]["total"]}
                if c else {})
    analysis = _read(root / "results/jvm-analysis.json", {})
    if analysis.get("runtime_sha256") != identity:
        analysis = {}
    analysis = recover_assessments(root, store, runtime, identity, analysis)
    analysis = recover_hypotheses(root, store, runtime, identity, analysis)
    ledger_root = root / "shared/state/jvm-context" / identity
    guidance = analysis.get("context_guidance") or {}
    if (ledger_root / "evidence.sqlite3").is_file():
        if ledger_root.is_symlink() or any(p.is_symlink() for p in ledger_root.rglob("*")):
            raise ConfigError("saved JVM context ledger contains a symlink")
        from fbv3.jvm.guidance import Ledger
        ledger = Ledger({"ws_root": str(root / "shared"),
                         "jvm": {"runtime_sha256": identity, "source": str(root / "source"),
                                 "recipe": runtime["recipe"]}})
        ledger.require()
        guidance = ledger.publish(root / "results/context/jvm", guidance)
    crashes, vhs = store.crashes("jvm"), store.vhs("jvm")
    value = {**(previous or {}), "lg": "jvm", "binary": "fbv3-jvm", "stage_status": "interrupted",
        "status": "incomplete", "jvm_target_class": runtime["recipe"]["target_class"],
        "coverage_initial": counts(measurements.get("before", {})),
        "coverage_final": counts(measurements.get("after", measurements.get("before", {}))),
        "functions_queued": analysis.get("queued", 0),
        "functions_analysed": sum(x.get("status") == "complete" for x in analysis.get("assessments", [])),
        "exploration": analysis, "context_guidance": guidance,
        "corpus_inputs": sum(p.is_file() and not p.is_symlink() for p in (campaign / "corpus").glob("*")),
        "crashes": len(crashes), "vhs": len(vhs),
        "vhs_by_status": {state: sum(row["status"] == state for row in vhs) for state in {row["status"] for row in vhs}},
        "pocs": sum(row["poc_status"] == "crashed" for row in vhs),
        "raw_inputs": len(inputs), "coverage_recovery_errors": errors}
    # This is explicitly partial; saved raw inputs do not become verified findings.
    if not (root / "results/jvm.json").is_file():
        save(root / "results/jvm.json", {"status": "incomplete", "recovered": True,
            "image": runtime["image"], "source_sha256": runtime["source_sha256"],
            "runtime": {key: runtime[key] for key in ("image", "recipe", "files")},
            **measurements, "findings": _read(campaign / "findings.json", []),
            "coverage_recovery_errors": errors})
    return value
