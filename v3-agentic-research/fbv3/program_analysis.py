"""Source-grounded architecture analysis before choosing fuzzing entry points."""

from __future__ import annotations

import json
import heapq
import logging
import os
import re
import time
from collections import Counter
from pathlib import Path

from fbv3.budget import remaining_timeout
from fbv3.config import Target
from fbv3.files import atomic_text

logger = logging.getLogger(__name__)
_SOURCE = {".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx"}


def inventory(source: Path, limit: int, *, deadline=None) -> dict:
    """Count the full snapshot while bounding the list sent to the model."""
    root = source.resolve()
    counts, representatives, total, relevant_total = Counter(), {}, 0, 0
    def candidates():
        nonlocal total, relevant_total
        for parent, directories, names in os.walk(root, followlinks=False):
            remaining_timeout(1, deadline)
            directories[:] = sorted(d for d in directories if d != ".git")
            for name in sorted(names):
                path = Path(parent) / name
                if not path.resolve().is_relative_to(root) or not path.is_file():
                    continue
                relative = path.relative_to(root).as_posix()
                group = relative.split("/", 1)[0] if "/" in relative else "."
                counts[group] += 1
                total += 1
                key = name.lower()
                docs = key.startswith(("readme", "security", "makefile")) or key in (
                    "cmakelists.txt", "meson.build", "configure.ac", "configure", "build.sh")
                fuzz = "fuzz" in relative.lower()
                if path.suffix.lower() not in _SOURCE and not docs and not fuzz:
                    continue
                relevant_total += 1
                rank = (0 if docs else 1 if fuzz else 2 if path.suffix.lower() in {".h", ".hh", ".hpp", ".hxx"} else 3,
                        relative.count("/"), relative)
                if group not in representatives or rank < representatives[group]:
                    representatives[group] = rank
                yield rank
    # Keep memory proportional to the configured inventory size while scanning
    # every module. A large early directory cannot hide later public surfaces.
    ranked = heapq.nsmallest(limit, candidates())
    files = list(dict.fromkeys(row[2] for row in sorted(representatives.values())[:limit]))
    seen = set(files)
    for row in ranked:
        if len(files) >= limit:
            break
        if row[2] not in seen:
            files.append(row[2])
            seen.add(row[2])
    return {"total_files": total, "directory_counts": dict(sorted(counts.items())),
            "relevant_files": relevant_total, "listed_files": files, "list_limit": limit,
            "list_truncated": relevant_total > len(files)}


def _citation(source: Path, value: str, *, encoding: str = "utf-8") -> tuple[str, str]:
    match = re.fullmatch(r"(?:/src/)?(.+?):([1-9][0-9]*)(?:-([1-9][0-9]*))?", str(value))
    if not match:
        raise ValueError(f"expected a source path and line number: {value}")
    name, start, end = match.group(1), int(match.group(2)), int(match.group(3) or match.group(2))
    root = source.resolve()
    path = (root / name).resolve()
    if end < start or end - start > 100:
        raise ValueError(f"citation has an invalid range: {value}; split it into ranges of at most 101 lines")
    if not path.is_relative_to(root) or not path.is_file():
        raise ValueError(f"citation leaves the source snapshot or names a missing file: {value}")
    # Read a bounded neighborhood for checking multiline declarations.
    lines, number = [], 0
    with path.open(encoding=encoding, errors="replace") as stream:
        for number, line in enumerate(stream, 1):
            if number >= max(1, start - 4):
                lines.append(line)
            if number >= end + 4:
                break
    if number < end:
        raise ValueError(f"citation line does not exist: {value}")
    relative = path.relative_to(root).as_posix()
    return f"{relative}:{start}" + (f"-{end}" if end != start else ""), ''.join(lines)


def validate(value: dict, source: Path, max_candidates: int, *, require_public_contract: bool = False,
             language: str = "c", require_jvm_entry_setup: bool = False,
             require_jvm_processing_chain: bool = False) -> dict:
    """Reject invented locations and require evidence for each selected API."""
    if not isinstance(value, dict):
        raise ValueError("analysis must be an object")
    def description(item, key):
        result = item.get(key)
        if not isinstance(result, str) or not result.strip():
            raise ValueError(f"{key} is required")
        return result.strip()
    def cited(items, label):
        if not isinstance(items, list):
            raise ValueError(f"{label} must be a list")
        out = []
        for item in items:
            if not isinstance(item, dict) or not item.get("citations"):
                raise ValueError(f"each {label} item needs source citations")
            citations = [_citation(source, citation)[0] for citation in item["citations"]]
            out.append({**item, "citations": citations})
        return out
    overview = description(value, "overview")
    components = cited(value.get("components"), "components")
    surfaces = cited(value.get("input_surfaces"), "input_surfaces")
    if not components or not surfaces:
        raise ValueError("describe the major components and external input surfaces before selecting entry points")
    for item in components:
        description(item, "name")
        description(item, "responsibility")
    for item in surfaces:
        description(item, "name")
        description(item, "input")
        description(item, "trust_boundary")
    candidates = cited(value.get("candidates"), "candidates")
    excluded = cited(value.get("excluded_candidates", []), "excluded candidates")
    for candidate in excluded:
        description(candidate, "function")
        description(candidate, "reason")
    supported = []
    for candidate in candidates:
        contract = candidate.get("public_contract") or {}
        contract_text = str(contract.get("description") or "") if isinstance(contract, dict) else ""
        reason = str(candidate.get("selection_reason") or "")
        explicitly_private = (isinstance(contract, dict) and contract.get("supported") is False) or bool(
            re.search(r"^\s*(?:this (?:function|helper|symbol) is )?not (?:a |an )?(?:supported )?public (?:api|contract|entry(?: point)?)\b", contract_text, re.I)
            or re.search(r"\bmust not be (?:a |an )?(?:fuzz(?:ing)? )?entry\b", reason, re.I))
        if explicitly_private:
            excluded.append({"function": candidate.get("function", ""), "reason": contract_text or reason,
                             "citations": candidate["citations"]})
        else:
            supported.append(candidate)
    candidates = supported
    if not candidates or len(candidates) > max_candidates:
        raise ValueError(f"submit between 1 and {max_candidates} ranked candidates")
    seen = set()
    for rank, item in enumerate(candidates, 1):
        function = description(item, "function")
        constructor = language in ("java", "jvm") and ".<init>(" in function
        symbol_pattern = (r"[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+(?:\((?:[\w.$\[\], ?<>]|\.\.\.)*\))?" if language in ("java", "jvm") else
                          r"(?:[A-Za-z_]\w*::)*(?:~?[A-Za-z_]\w*|operator(?:\[\]|\(\)|[+*/%<>=!&|^~\-]+))")
        valid_symbol = bool(re.fullmatch(symbol_pattern, function))
        if not valid_symbol and language in ("java", "jvm") and "(" in function:
            from fbv3.jvm.call_trace import _descriptor
            head, descriptor = function.split("(", 1)
            if re.fullmatch(r"[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*(?:\.<init>)?", head) and "." in head:
                try:
                    _descriptor("(" + descriptor)
                    valid_symbol = not constructor or descriptor.endswith(")V")
                except ValueError:
                    pass
        if not valid_symbol:
            raise ValueError(f"{function}: function must be the exact source symbol; put filenames and explanations in citations or description")
        if function in seen:
            raise ValueError(f"duplicate candidate: {function}")
        seen.add(function)
        call_path = item.get("call_path")
        if (isinstance(call_path, list) and 1 <= len(call_path) <= 32
                and all(isinstance(step, str) and step.strip() for step in call_path)):
            item["call_path"] = " -> ".join(step.strip() for step in call_path)
        for key in ("description", "input", "call_path", "prerequisites", "selection_reason"):
            description(item, key)
        symbol = (function.split("(", 1)[0].rsplit(".", 1)[-1] if language in ("java", "jvm") else function.rsplit("::", 1)[-1])
        if constructor:
            symbol = function.split(".<init>(", 1)[0].rsplit(".", 1)[-1].rsplit("$", 1)[-1]
        spelling = (r"operator\s*" + re.escape(symbol[len("operator"):])
                    if symbol.startswith("operator") else re.escape(symbol))
        pattern = re.compile(r"(?<!\w)" + spelling + r"\s*\(")
        if not symbol or not any(pattern.search(_citation(source, citation)[1]) for citation in item["citations"]):
            raise ValueError(f"{function}: cite a declaration, definition, or real call containing the function name")
        contract = item.get("public_contract")
        if contract is not None or require_public_contract:
            if not isinstance(contract, dict):
                raise ValueError(f"{function}: public_contract needs a description and source citations")
            contract = cited([contract], "public contract")[0]
            description(contract, "description")
            if not any(pattern.search(_citation(source, citation)[1]) for citation in contract["citations"]):
                raise ValueError(f"{function}: public_contract must cite this supported entry's declaration or use")
            item["public_contract"] = contract
        for field in ("entries", "logic_core"):
            symbols = item.get(field, [])
            if not isinstance(symbols, list) or not all(isinstance(s, str) and s.strip() for s in symbols):
                raise ValueError(f"{function}: {field} must be function names")
        allowed_languages = ("java", "jvm") if language in ("java", "jvm") else ("c", "c++")
        if "language" in item and item["language"] not in allowed_languages:
            raise ValueError(f"{function}: language must be one of {allowed_languages}")
        constraints = cited(item.get("api_constraints", []), "API constraints")
        if len(constraints) > 12:
            raise ValueError(f"{function}: keep at most 12 decisive API constraints")
        for constraint in constraints:
            description(constraint, "constraint")
        item["api_constraints"] = constraints
        if language in ("java", "jvm") and (item.get("jvm_entry_setup") is not None or require_jvm_entry_setup):
            from fbv3.jvm.entry_setup import validate as validate_setup
            item["jvm_entry_setup"] = validate_setup(item.get("jvm_entry_setup"), source)
            if constructor and (item["jvm_entry_setup"]["kind"] != "constructor"
                                or item["jvm_entry_setup"]["receiver_call"] != function):
                raise ValueError(f"{function}: constructor entry setup must select this exact constructor")
            if not constructor and item["jvm_entry_setup"]["kind"] == "constructor":
                raise ValueError(f"{function}: constructor setup requires a constructor entry")
        if language in ("java", "jvm") and (item.get("jvm_processing_chain") is not None or require_jvm_processing_chain):
            from fbv3.jvm.processing_chain import validate as validate_chain
            item["jvm_processing_chain"] = validate_chain(item.get("jvm_processing_chain"), source)
        item["rank"] = rank
    allowed_languages = ("java", "jvm") if language in ("java", "jvm") else ("c", "c++")
    if "language" in value and value["language"] not in allowed_languages:
        raise ValueError(f"language must be one of {allowed_languages}")
    return {"overview": overview, "components": components, "input_surfaces": surfaces,
            "build_notes": description(value, "build_notes"),
            "existing_fuzzers": cited(value.get("existing_fuzzers", []), "existing_fuzzers"),
            "candidates": candidates, **({"excluded_candidates": excluded} if excluded else {}),
            **({"language": value["language"]} if "language" in value else {})}


def resolve_language(source: Path, *, result=None, selected=(), deadline=None) -> dict:
    """Choose a concrete harness language from analysis or the saved source tree."""
    analysis = (result or {}).get("analysis") or {}
    candidates = {item.get("function"): item for item in analysis.get("candidates") or []}
    chosen = [candidates[target.function] for target in selected if
              (candidates.get(target.function) or {}).get("language") in ("c", "c++")]
    if chosen:
        language = "c++" if any(candidate["language"] == "c++" for candidate in chosen) else "c"
        return {"language": language, "reason": "selected_entry_analysis",
                "evidence": list(dict.fromkeys(citation for candidate in chosen
                                               for citation in candidate.get("citations") or []))}
    if analysis.get("language") in ("c", "c++"):
        return {"language": analysis["language"], "reason": "whole_program_analysis", "evidence": []}
    primary, all_sources = {"c": [], "c++": []}, {"c": [], "c++": []}
    optional = {"test", "tests", "testing", "example", "examples", "fuzz", "fuzzing", "vendor", "third_party",
                "third-party", "deps", "dependencies", "external", "benchmark", "benchmarks"}
    for parent, directories, files in os.walk(source, followlinks=False):
        remaining_timeout(1, deadline)
        directories[:] = sorted(name for name in directories if name != ".git")
        for name in sorted(files):
            suffix = Path(name).suffix
            language = "c++" if suffix == ".C" or suffix.lower() in (".cc", ".cpp", ".cxx", ".hpp", ".hxx", ".hh") else "c" if suffix == ".c" else ""
            if not language:
                continue
            relative = (Path(parent) / name).relative_to(source)
            if len(all_sources[language]) < 8:
                all_sources[language].append(relative.as_posix())
            if not any(part.lower() in optional for part in relative.parts[:-1]) and len(primary[language]) < 8:
                primary[language].append(relative.as_posix())
    considered = primary if any(primary.values()) else all_sources
    language = "c++" if considered["c++"] else "c"
    return {"language": language, "reason": "source_files", "evidence": considered[language]}


def context(run_dir: Path) -> str:
    path = Path(run_dir) / "results/program/analysis.json"
    try:
        result = json.loads(path.read_text())
    except (OSError, ValueError):
        return ""
    analysis = result.get("analysis") or {}
    if not analysis:
        return ""
    return "\n\n## Prior whole-program analysis\n" + json.dumps(analysis, ensure_ascii=False, indent=2) + "\n"


def research_for_target(run_dir: Path, source: Path, function: str, *, deadline=None) -> str:
    """Reuse a complete API contract only against its exact frozen source tree."""
    from fbv3.provenance import source_fingerprint
    try:
        result = json.loads((Path(run_dir) / "results/program/analysis.json").read_text())
        digest = (result.get("source_version") or {}).get("source_content_sha256")
        value = result.get("analysis") or {}
        candidates = value.get("candidates") or []
        candidate = next((item for item in candidates if item.get("function") == function), None)
        if (result.get("status") != "completed" or not candidate or not candidate.get("api_constraints")
                or not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest)
                or not 1 <= len(candidates) <= 32
                or source_fingerprint(source, deadline=deadline) != digest):
            return ""
        valid = validate(value, source, len(candidates))
        candidate = next(item for item in valid["candidates"] if item["function"] == function)
    except (OSError, ValueError, TypeError, AttributeError):
        return ""
    return ("## Source-verified API research\nSource content SHA-256: `" + digest + "`.\n\n"
            "Build notes: " + valid["build_notes"] + "\n\n"
            + json.dumps(candidate, ensure_ascii=False, indent=2) + "\n")


def _initial_analysis(task, source: Path, digest: str, *, deadline=None) -> dict:
    """Accept saved architecture facts only for their exact source and entries."""
    cfg = task.analysis
    if not cfg.reuse_completed_analysis or not cfg.initial_analysis:
        return {}
    from fbv3.provenance import source_fingerprint
    try:
        prior = json.loads(Path(cfg.initial_analysis).read_text(encoding="utf-8"))
        if (prior.get("status") != "completed" or not re.fullmatch(r"[0-9a-f]{64}", digest)
                or (prior.get("source_version") or {}).get("source_content_sha256") != digest
                or source_fingerprint(source, deadline=deadline) != digest):
            return {}
        value = prior["analysis"]
        available = {item["function"] for item in value.get("candidates") or []}
        if any(target.function not in available for target in task.targets):
            return {}
        value = {**value, "candidates": value["candidates"][:cfg.max_candidates]}
        if any(target.function not in {item["function"] for item in value["candidates"]} for target in task.targets):
            return {}
        return validate(value, source, cfg.max_candidates, require_public_contract=True)
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        return {}


def targets(result: dict, limit: int) -> list[Target]:
    out = []
    for item in (result.get("analysis") or {}).get("candidates", [])[:limit]:
        detail = '\n'.join([item["description"], "Input: " + item["input"], "Call path: " + item["call_path"],
                            "API prerequisites: " + item["prerequisites"], "Selected because: " + item["selection_reason"],
                            "Source: " + ", ".join(item["citations"])])
        if item.get("public_contract"):
            contract = item["public_contract"]
            detail += "\nPublic API contract: " + contract["description"] + " (" + ", ".join(contract["citations"]) + ")"
        for constraint in item.get("api_constraints") or []:
            detail += "\nAPI constraint: " + constraint["constraint"] + " (" + ", ".join(constraint["citations"]) + ")"
        out.append(Target(function=item["function"], description=detail, entries=tuple(item.get("entries") or ()),
                          overlay=item.get("overlay") or ""))
    return out


def select(task, result: dict, run_dir: Path) -> list[Target]:
    from fbv3 import lg_selection
    facts = (result.get("analysis") or {}).get("candidates", [])
    requested = bool(task.targets)
    return lg_selection.select(task, list(task.targets) if requested else targets(result, len(facts)), run_dir,
                               source="user_requested" if requested else "ranked_analysis", facts=facts,
                               limit=None if requested else task.discovery.max_targets)


def publish(result: dict, destination: Path):
    """Publish the same readable and machine-readable analysis for every language."""
    destination = Path(destination)
    destination.mkdir(parents=True, exist_ok=True)
    atomic_text(destination / "analysis.json", json.dumps(result, indent=2, ensure_ascii=False) + "\n")
    lines = ["# Whole-program analysis", "", "Status: " + result["status"], "", (result["analysis"] or {}).get("overview", result.get("error", "No analysis submitted."))]
    data = result["analysis"]
    if data:
        lines += ["", "## Components"]
        for item in data["components"]:
            lines += ["", "### " + item["name"], "", item["responsibility"], "", "Sources: " + ", ".join(item["citations"])]
        lines += ["", "## External input surfaces"]
        for item in data["input_surfaces"]:
            lines += ["", "### " + item["name"], "", "Input: " + item["input"],
                      "", "Trust boundary: " + item["trust_boundary"], "", "Sources: " + ", ".join(item["citations"])]
        lines += ["", "## Build notes", "", data["build_notes"], "", "## Existing fuzz targets"]
        for item in data["existing_fuzzers"]:
            lines += ["", "- " + str(item.get("path", "")) + ": " + str(item.get("coverage_notes", "")),
                      "  Sources: " + ", ".join(item["citations"])]
        if not data["existing_fuzzers"]:
            lines += ["", "No existing fuzz targets were identified."]
        lines += ["", "## Ranked entry points"]
    for item in (result["analysis"] or {}).get("candidates", []):
        lines += ["", f"### {item['rank']}. {item['function']}", "", item["description"], "", "Input: " + item["input"],
                  "", "Call path: " + item["call_path"], "", "Prerequisites: " + item["prerequisites"],
                  "", "Selection: " + item["selection_reason"], "", "Sources: " + ", ".join(item["citations"])]
        if item.get("public_contract"):
            contract = item["public_contract"]
            lines += ["", "Public API contract: " + contract["description"], "", "Contract sources: " + ", ".join(contract["citations"])]
        if item.get("jvm_entry_setup"):
            setup = item["jvm_entry_setup"]
            lines += ["", "JVM entry setup: " + setup["description"], "", "Receiver: " + (setup.get("receiver_call") or "static"),
                      "", "Setup sources: " + ", ".join(setup["citations"])]
        for constraint in item.get("api_constraints") or []:
            lines += ["", "- API constraint: " + constraint["constraint"] + " (" + ", ".join(constraint["citations"]) + ")"]
    if data.get("excluded_candidates"):
        lines += ["", "## Excluded entry points"]
        for item in data["excluded_candidates"]:
            lines += ["", "- " + item["function"] + ": " + item["reason"],
                      "  Sources: " + ", ".join(item["citations"])]
    atomic_text(destination / "program.md", "\n".join(lines) + "\n")


def _pick_more(task, store, pool, workspace, result: dict, destination: Path, *, run_id: str,
               inventory_path: str) -> None:
    """Choose the remaining entry points one at a time, each in a fresh session.

    The first session analyses the whole program and returns whatever it considers worth
    fuzzing. When that is fewer than ``discovery.max_targets`` the rest are picked here:
    every round sees the overview and the entries already chosen, proposes exactly one
    more, and is saved before the next round starts, so a stop keeps what was found.
    """
    from fbv3 import prompts
    cfg = task.analysis
    analysis = result["analysis"]
    want = min(task.discovery.max_targets, cfg.max_candidates)
    # Picking is a bounded part of the run, not a way to spend its budget on analysis.
    ceiling = None if pool.deadline is None else time.monotonic() + max(0.0, pool.deadline - time.monotonic()) * 0.1
    failures = 0
    while len(analysis["candidates"]) < want and failures < 2:
        if pool.stopped.is_set():
            return
        window = time.monotonic() + cfg.timeout_s
        if pool.deadline is not None:
            window = min(window, pool.deadline)
        if ceiling is not None:
            window = min(window, ceiling)
        if window - time.monotonic() < 5:
            return
        taken = {item["function"]: list(item.get("entries") or []) for item in analysis["candidates"]}
        base = {key: analysis[key] for key in ("overview", "components", "input_surfaces", "build_notes",
                                               "existing_fuzzers", "language") if key in analysis}
        atomic_text(workspace.path("state/program-analysis-base.json"), json.dumps(
            {**base, "taken": {name: [name, *used] for name, used in taken.items()}}, ensure_ascii=False) + "\n")
        system, prompt = prompts.program_picker(project=task.project, inventory_path=inventory_path,
                                                taken=taken, limit=want)
        number = len(taken) + 1
        session = pool.run("program_analyst", scope="analysis", system=system, task=prompt,
            tools=("exec", "submit_program_candidate"), deadline=window, min_runtime=5,
            session_root=workspace.path("sessions"), subject=f"{task.project}/entry-{number}",
            ctx={"container": workspace.container, "ws_root": str(workspace.root), "run_id": run_id})
        result["sessions"].append({"id": session.session_id, "status": session.status})
        try:
            picked = json.loads((session.out_dir / "program_candidate.json").read_text()) if session.session_id else {}
        except (OSError, ValueError):
            picked = {}
        if picked.get("exhausted"):
            store.emit("program_candidates_exhausted", chosen=len(taken), reason=picked.get("reason", "")[:500])
            logger.info("program analysis: no further entry point after %d (%s)", len(taken),
                        picked.get("reason", "")[:200])
            return
        item = picked.get("candidate")
        if not item or item.get("function") in taken:
            failures += 1
            logger.warning("program analysis: round %d produced no new entry point", number)
            continue
        failures = 0
        item["rank"] = number
        analysis["candidates"].append(item)
        store.emit("program_candidate", function=item["function"], chosen=number, wanted=want)
        logger.info("program analysis: entry point %d/%d: %s", number, want, item["function"])
        publish(result, destination)


def run(task, store, pool, workspace, *, run_id: str, run_dir: Path) -> dict:
    from fbv3 import prompts
    from fbv3.source import git_metadata
    cfg = task.analysis
    deadline = time.monotonic() + cfg.timeout_s
    if pool.deadline is not None:
        deadline = min(deadline, pool.deadline)
    destination = Path(run_dir) / "results/program"
    destination.mkdir(parents=True, exist_ok=True)
    source = workspace.path("src")
    with store.working("source", "Inventory the program's source and input surfaces"):
        listing = inventory(source, cfg.max_inventory_files, deadline=deadline)
    try:
        source_info = json.loads((Path(run_dir) / "results/source.json").read_text())
    except (OSError, ValueError):
        source_info = {}
    if source_info.get("missing_submodules"):
        listing["missing_submodules"] = source_info["missing_submodules"]
    atomic_text(destination / "inventory.json", json.dumps(listing, indent=2) + "\n")
    inventory_path = workspace.path("state/program-inventory.json")
    inventory_path.parent.mkdir(parents=True, exist_ok=True)
    atomic_text(inventory_path, json.dumps(listing, indent=2) + "\n")
    system, prompt = prompts.program_analyst(project=task.project, max_candidates=cfg.max_candidates,
        requested=[t.function for t in task.targets], inventory_path="/ws/state/program-inventory.json")
    from fbv3.provenance import source_fingerprint
    with store.working("source", "Check the frozen source identity"):
        digest = source_info.get("source_content_sha256") or source_fingerprint(source, deadline=deadline)
    from fbv3 import lg_selection
    prompt += lg_selection.guidance(task)
    result = {"status": "incomplete", "analysis": {}, "sessions": [],
              "source_version": {**git_metadata(source), "source_content_sha256": digest}}
    with store.working("source", "Check reusable program analysis"):
        reused = _initial_analysis(task, source, digest, deadline=deadline)
    if reused:
        result.update(status="completed", analysis=reused, reused_from=cfg.initial_analysis)
        store.emit("program_analysis_reused", source=cfg.initial_analysis,
                   source_content_sha256=digest)
        logger.info("program analysis: reusing the completed analysis for this exact source snapshot")
    for _ in range(cfg.max_rounds):
        if reused:
            break
        if pool.stopped.is_set() or deadline - time.monotonic() < 5:
            break
        session = pool.run("program_analyst", scope="analysis", system=system, task=prompt,
            tools=prompts.ROLE_TOOLS["program_analyst"], deadline=deadline, min_runtime=5,
            session_root=workspace.path("sessions"), subject=task.project,
            ctx={"container": workspace.container, "ws_root": str(workspace.root), "run_id": run_id,
                 "analysis_max_candidates": cfg.max_candidates})
        result["sessions"].append({"id": session.session_id, "status": session.status})
        try:
            submitted = json.loads((session.out_dir / "program_analysis.json").read_text()) if session.session_id else {}
            result["analysis"] = validate(submitted, source, cfg.max_candidates, require_public_contract=True)
            result["status"] = "completed"
            break
        except (OSError, ValueError, TypeError) as exc:
            result["error"] = str(exc)
            prompt += "\nThe previous submission was incomplete: " + str(exc) + ". Read the cited source and submit a corrected complete analysis."
    if result["status"] == "completed" and not reused and not task.targets:
        publish(result, destination)
        _pick_more(task, store, pool, workspace, result, destination, run_id=run_id,
                   inventory_path="/ws/state/program-inventory.json")
    publish(result, destination)
    store.emit("program_analysis", status=result["status"], candidates=[t.function for t in targets(result, cfg.max_candidates)])
    logger.info("program analysis: %s; %d ranked entry point(s)", result["status"], len(targets(result, cfg.max_candidates)))
    return result
