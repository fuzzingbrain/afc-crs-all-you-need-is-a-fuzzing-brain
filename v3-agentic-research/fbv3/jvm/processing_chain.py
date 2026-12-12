"""Source-cited JVM processing steps backed by actual method coverage."""
from __future__ import annotations

import hashlib
import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path

from fbv3.jvm.evidence import digest, read_input

FORMAT = "fbv3-jvm-processing-chain-v1"
EVIDENCE_FILES = ("processing-chain-initial.json", "processing-chain-resolution.json", "processing-chain.json")


def validate(value, source: Path) -> list[dict]:
    from fbv3.jvm.call_trace import _descriptor
    from fbv3.jvm.contracts import _test_only
    from fbv3.program_analysis import _citation
    if not isinstance(value, list) or len(value) > 16:
        raise ValueError("jvm_processing_chain must list at most sixteen source-cited methods")
    result, seen = [], set()
    for item in value:
        if not isinstance(item, dict) or set(item) != {"method", "description", "citations"}:
            raise ValueError("JVM processing step needs method, description and citations")
        method = item["method"]
        if not isinstance(method, str) or "(" not in method:
            raise ValueError("JVM processing step needs an exact method descriptor")
        head, descriptor = method.split("(", 1)
        if not re.fullmatch(r"[\w$]+(?:\.[\w$]+)*\.(?:[\w$]+|<init>)", head) or method in seen:
            raise ValueError("invalid or duplicate JVM processing method")
        _descriptor("(" + descriptor)
        if head.endswith(".<init>") and not descriptor.endswith(")V"):
            raise ValueError("JVM processing constructor must return void")
        description, citations = item["description"], item["citations"]
        if (not isinstance(description, str) or not 1 <= len(description.strip()) <= 2048
                or not isinstance(citations, list) or not 1 <= len(citations) <= 16):
            raise ValueError("JVM processing step needs a description and source citations")
        symbol = (head[:-len(".<init>")].rsplit(".", 1)[-1].rsplit("$", 1)[-1]
                  if head.endswith(".<init>") else head.rsplit(".", 1)[-1])
        pattern = re.compile(r"(?<!\w)" + re.escape(symbol) + r"\s*\(")
        checked = [_citation(source, citation) for citation in citations]
        if not any(not _test_only(name.rsplit(":", 1)[0]) and pattern.search(text) for name, text in checked):
            raise ValueError(method + ": cite a non-test declaration or actual call")
        seen.add(method)
        result.append({"method": method, "description": description.strip(),
                       "citations": [name for name, _ in checked]})
    return result


def requirements(analysis: dict, targets) -> list[dict]:
    selected = [target.function for target in targets]
    result, seen = [], set()
    for candidate in analysis.get("candidates", []):
        name = candidate["function"]
        if selected and name not in selected and not any(name == entry.split("(", 1)[0] for entry in selected):
            continue
        for item in candidate.get("jvm_processing_chain") or []:
            if item["method"] not in seen:
                seen.add(item["method"])
                result.append(item)
    return result


def resolve(required: list[dict], measured: dict, targets, project: str) -> tuple[list[dict], list[dict]]:
    """Correct only an unambiguous source-cited compiled descriptor."""
    inventory = {row["name"]: row for row in measured.get("methods", [])}
    protected = {target.function.split("(", 1)[0] for target in targets if "(" in target.function}
    from collections import Counter
    requested_heads = Counter(item["method"].split("(", 1)[0] for item in required)
    canonical, resolutions = [], []
    for item in required:
        original = item["method"]
        head = original.split("(", 1)[0]
        if original in inventory:
            canonical.append(item)
            continue
        candidates = [row for name, row in inventory.items() if name.split("(", 1)[0] == head]
        cited_files = {citation.rsplit(":", 1)[0].removeprefix("/src/").removeprefix(project + "/")
                       for citation in item["citations"]}
        row = candidates[0] if len(candidates) == 1 else None
        matched = bool(head not in protected and requested_heads[head] == 1 and row and row.get("file") in cited_files)
        canonical.append({**item, "method": row["name"], "analysis_method": original} if matched else item)
        resolutions.append({"analysis_method": original, "status": "unique_compiled_declaration" if matched else "unresolved",
            "resolved_method": row["name"] if matched else "",
            "compiled_candidates": [{"method": c["name"], "file": c.get("file", ""), "line": c.get("line", 0)}
                                    for c in candidates[:32]],
            "candidates_truncated": len(candidates) > 32, "citations": item["citations"]})
    return canonical, resolutions


def _covered(path: Path, expected: str, wanted: set[str]) -> set[str]:
    if (path.is_symlink() or not path.is_file() or path.stat().st_size > 256 * 1024 * 1024
            or not re.fullmatch(r"[0-9a-f]{64}", expected or "") or digest(path) != expected):
        return set()
    result = set()
    for _, cls in ET.iterparse(path, events=("end",)):
        if cls.tag == "class":
            owner = cls.get("name", "").replace("/", ".")
            for method in cls.findall("method"):
                name = owner + "." + method.get("name", "") + method.get("desc", "")
                if name in wanted and any(c.get("type") == "METHOD" and int(c.get("covered", "0")) > 0
                                          for c in method.findall("counter")):
                    result.add(name)
            cls.clear()
        elif cls.tag in ("sourcefile", "package"):
            cls.clear()
    return result


def prove(cfg: dict) -> dict:
    """Bind each required method to an intact initial or per-input execution."""
    required = cfg.get("required_processing_chain") or []
    wanted = {item["method"] for item in required}
    evidence = {}
    if wanted:
        initial = cfg.get("processing_chain_initial") or {}
        path = Path(initial.get("path") or "/nonexistent-fbv3-chain-coverage")
        try:
            covered = (_covered(path, initial.get("xml_sha256", ""), wanted)
                       if initial.get("runtime_sha256") == cfg["runtime_sha256"] else set())
            for method in covered:
                evidence[method] = {"kind": "initial_coverage", "xml_sha256": initial["xml_sha256"]}
        except (OSError, ValueError, ET.ParseError):
            pass
        probes = Path(cfg["campaign"]) / "probes"
        for witness in sorted(probes.glob("*/witness.json")) if not probes.is_symlink() else []:
            if wanted <= evidence.keys():
                break
            try:
                root = witness.parent
                if any(p.is_symlink() for p in (root, witness, root / "input", root / "execution.log")):
                    continue
                if witness.stat().st_size > 4 * 1024 * 1024 or (root / "execution.log").stat().st_size > 32 * 1024 * 1024:
                    continue
                value = json.loads(witness.read_text())
                if (value.get("runtime_sha256") != cfg["runtime_sha256"] or value.get("image") != cfg["image"]
                        or value.get("execution_complete") is not True
                        or hashlib.sha256(read_input(root / "input")).hexdigest() != value.get("input_sha256")
                        or digest(root / "execution.log") != value.get("log_sha256")):
                    continue
                xml_sha = (value.get("coverage") or {}).get("xml_sha256", "")
                for method in _covered(root / "coverage.xml", xml_sha, wanted - evidence.keys()):
                    evidence[method] = {"kind": "input_probe", "witness": str(witness.relative_to(Path(cfg["campaign"]))),
                        "input_sha256": value["input_sha256"], "log_sha256": value["log_sha256"], "xml_sha256": xml_sha}
            except (OSError, ValueError, TypeError, KeyError, ET.ParseError):
                continue
    return {"format": FORMAT, "runtime_sha256": cfg["runtime_sha256"], "complete": wanted <= evidence.keys(),
            "checks": [{"requirement": item, "status": "covered" if item["method"] in evidence else "not_observed",
                        "evidence": evidence.get(item["method"], {})} for item in required]}
