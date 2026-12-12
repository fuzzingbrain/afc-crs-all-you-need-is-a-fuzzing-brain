"""Keep the independently measured review inputs available without flooding context."""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from fbv3.files import atomic_bytes


def coverage(workspace: Path, measured: dict, runtime_sha256: str, requested: list[str]) -> dict:
    if not re.fullmatch(r"[0-9a-f]{64}", runtime_sha256):
        raise ValueError("JVM review coverage requires a pinned runtime identity")
    raw = (json.dumps(measured, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
    raw_sha = hashlib.sha256(raw).hexdigest()
    relative = "state/jvm-review/" + runtime_sha256 + "/coverage-" + raw_sha + ".json"
    atomic_bytes(workspace / relative, raw)
    result = {key: measured[key] for key in ("format", "xml_sha256", "counters", "source_mapping",
              "classfile_selection", "processing_chain_runtime_sha256") if key in measured}
    methods = measured.get("methods", [])
    by_name = {row["name"]: row for row in methods}
    selected = list(dict.fromkeys(requested))
    result.update({"runtime_sha256": runtime_sha256,
        "coverage_json": "/ws/" + relative, "coverage_json_sha256": raw_sha,
        "coverage_json_bytes": len(raw), "class_count": len(measured.get("classes", [])),
        "method_count": len(methods), "source_file_count": len(measured.get("lines", {})),
        "requested_methods": [by_name.get(name, {"name": name, "status": "not_in_inventory"})
                              for name in selected[:64]],
        "requested_method_count": len(selected), "requested_methods_truncated": len(selected) > 64,
        "excluded_fatal_input_count": len(measured.get("excluded_fatal_inputs", []))})
    if isinstance(measured.get("detectors"), dict):
        receipt = measured["detectors"]
        result["detectors"] = {**{key: value for key, value in receipt.items() if key != "loaded_hooks"},
            "loaded_hook_class_count": len(receipt.get("loaded_hooks", []))}
    return result


def index(context: dict, runtime_sha256: str, *, details_path: str = "/ws/jvm-review.json",
          detail_files: dict | None = None) -> dict:
    """Give the reviewer a small starting document with explicit detail locations."""
    recipe = context["recipe"]
    chain = context["processing_chain"]
    previous = {}
    for key in ("prior_rejected_reviews", "prior_accepted_reviews"):
        previous[key] = [{name: item[name] for name in ("origin_run_id", "review_path", "recipe_path",
            "prior_harness_root", "review_sha256", "previous_property_checks", "new_property_checks") if name in item}
            for item in context.get(key, {}).get("reviews", [])]
    return {"format": "fbv3-jvm-review-index-v1", "details_path": details_path,
        "source": context["source"], "requested_entries": context["requested_entries"],
        "runtime_sha256": runtime_sha256, "image": context["runtime"]["image"],
        "harness_root": "/ws/harness", "harness_files": sorted(filter(None,
            [recipe.get("harness_path", ""), *recipe.get("harness_sources", {})])),
        "target_class": recipe.get("target_class", ""),
        "processing_chain": {"complete": chain.get("complete"),
            "not_observed": [item["requirement"]["method"] for item in chain.get("checks", [])
                             if item.get("status") != "covered"],
            "required_method_count": len(context["required_processing_chain"])},
        "semantic_properties": [{"id": row["id"], "check": row["check"]}
                                for row in recipe.get("semantic_properties", [])],
        "property_api_source": context["property_api_source"],
        "available_property_checks": context["available_property_checks"],
        "coverage": {key: context["coverage"][key] for key in ("counters", "xml_sha256", "coverage_json",
            "coverage_json_sha256", "method_count", "requested_method_count") if key in context["coverage"]},
        "prior_harness_issue_count": len(context.get("prior_harness_issues", {}).get("issues", [])),
        **previous,
        "detail_files": detail_files or {},
        "detail_fields": ["recipe", "runtime", "source_analysis", "prior_harness_issues",
            "prior_rejected_reviews", "prior_accepted_reviews", "required_processing_chain",
            "processing_chain_resolution", "processing_chain", "entry_setup", "exception_contracts",
            "semantic_properties", "coverage", "build_log"],
        "instruction": "Read the relevant field files listed in detail_files. Read every prior review "
            "and recheck its limitations or failed probes. Full harness files and the generated checker are under "
            "harness_root; coverage_json contains the complete measured method and line inventory."}


def publish(workspace: Path, context: dict, runtime_sha256: str) -> dict:
    """Publish the small entry document and independently readable complete fields."""
    from fbv3.jvm.evidence import save, digest
    if not re.fullmatch(r"[0-9a-f]{64}", runtime_sha256):
        raise ValueError("JVM review context requires a pinned runtime identity")
    identity = hashlib.sha256(json.dumps(context, sort_keys=True, ensure_ascii=False,
                                         separators=(",", ":")).encode("utf-8")).hexdigest()
    relative = "state/jvm-review/" + runtime_sha256 + "/contexts/" + identity
    fields = {}
    for key, value in context.items():
        if not re.fullmatch(r"[a-z][a-z0-9_]*", key):
            raise ValueError("invalid JVM review field name")
        name = relative + "/details/" + key + ".json"
        path = workspace / name
        save(path, value)
        fields[key] = {"path": "/ws/" + name, "sha256": digest(path), "bytes": path.stat().st_size}
    manifest = relative + "/details.json"
    save(workspace / manifest, {"format": "fbv3-jvm-review-details-v1",
        "runtime_sha256": runtime_sha256, "fields": fields})
    value = index(context, runtime_sha256, details_path="/ws/" + manifest, detail_files=fields)
    save(workspace / "jvm-review.json", value)
    save(workspace / "jvm-review-index.json", value)
    return value
