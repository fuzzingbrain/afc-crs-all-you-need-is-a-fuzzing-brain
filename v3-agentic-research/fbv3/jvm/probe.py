"""Independently execute and measure a model-generated JVM input."""
from __future__ import annotations

import hashlib
import gzip
import json
import time
import shutil
import uuid
from pathlib import Path

from fbv3.files import atomic_bytes
from fbv3.jvm.evidence import bundle_manifest, coverage_xml, digest, fault, input_coverage, read_input, recipe_sources, save, unclassified_exception
from fbv3.sandbox import docker


def response(value: dict, method: str = "") -> dict:
    """Bound model context without changing the independently retained witness."""
    if isinstance(value.get("detectors"), dict):
        receipt = value["detectors"]
        value = {**value, "detectors": {**{key: item for key, item in receipt.items() if key != "loaded_hooks"},
                  "loaded_hook_class_count": len(receipt.get("loaded_hooks", []))}}
    if not value.get("coverage"):
        return value
    coverage = value["coverage"]
    methods = coverage.get("covered_methods", [])
    matching = [name for name in methods if method and (name == method or name.split("(", 1)[0] == method)]
    selected = list(dict.fromkeys([*matching, *methods]))[:40]
    summary = {"counters": coverage["counters"], "xml_sha256": coverage["xml_sha256"],
        "covered_methods": selected, "covered_method_count": len(methods),
        "covered_methods_truncated": len(selected) < len(methods),
        "coverage_json": value["witness"].rsplit("/", 1)[0] + "/coverage.json"}
    if "format" in coverage:
        summary["format"] = coverage["format"]
    if "classfile_selection" in coverage:
        summary["classfile_selection"] = coverage["classfile_selection"]
    if "source_mapping" in coverage:
        summary["source_mapping"] = coverage["source_mapping"]
    if "bytecode_branches" in coverage:
        summary["bytecode_branches"] = {k: v for k, v in coverage["bytecode_branches"].items()
                                        if k not in ("covered_ids", "tool")}
        if value.get("runtime_sha256"):
            summary["bytecode_branches"]["inventory_path"] = "/ws/state/jvm-context/" + value["runtime_sha256"] + "/branches/" + coverage["bytecode_branches"]["inventory_sha256"] + ".json"
    if method:
        summary["requested_method"] = {"name": method, "observed_covered": bool(matching),
            "matching_covered_methods": matching[:20], "matching_method_count": len(matching)}
    return {**value, "coverage": summary}


def publish_input(cfg: dict, data: bytes, identity: str, finding, exit_code: int) -> None:
    """Deliver exact observed bytes to the active campaign without partial files."""
    campaign = Path(cfg["campaign"])
    destination = (campaign / "crashes" / ("crash-" + identity) if finding else
                   campaign / "corpus" / identity if exit_code == 0 else None)
    if destination is not None:
        atomic_bytes(destination, data, staging_dir=campaign)


def execute(ctx: dict, input_path: Path, timeout: int, *, measure_coverage: bool = True) -> dict:
    started = time.monotonic()
    deadline = started + timeout
    cfg = ctx["jvm"]
    recipe = cfg["recipe"]
    data = read_input(input_path)
    identity = hashlib.sha256(data).hexdigest()
    root = Path(cfg["campaign"]) / "probes" / (identity[:16] + "-" + uuid.uuid4().hex[:8])
    root.mkdir(parents=True)
    atomic_bytes(root / "input", data)
    build = Path(cfg["build_out"])
    if cfg.get("runtime_files") and bundle_manifest(build) != cfg["runtime_files"]:
        raise ValueError("JVM runtime changed before input execution")
    args = ["/out/fbv3-jvm", *(["--coverage_dump=/probe/coverage.exec"] if measure_coverage else []),
        "--reproducer_path=/probe", "--keep_going=1",
        "-artifact_prefix=/probe/", "-runs=1", "/input"]
    def run(argv, mounts=()):
        return docker.run_container(["docker", "run", "--rm", *docker.label_args(ctx.get("run_id", ""), "jvm-probe"),
            "--user", docker.uid_gid(), "-e", "HOME=/tmp", "--network", "none", "--entrypoint", argv[0],
            *docker.resource_args(cfg["memory_mb"], cfg["cpus"]),
            *docker.bind_mount(build, "/out", "ro"), *docker.bind_mount(root, "/probe"),
            *docker.bind_mount(root / "input", "/input", "ro"),
            *(arg for host, guest, mode in mounts for arg in docker.bind_mount(host, guest, mode)),
            cfg["image"], *argv[1:]], timeout=max(1, deadline - time.monotonic()))
    execution_started = time.monotonic()
    result = run(args)
    execution_seconds = time.monotonic() - execution_started
    output = result.stdout + result.stderr
    atomic_bytes(root / "execution.log", output)
    from fbv3.jvm.evidence import fault_format
    finding = fault(output.decode(errors="replace"), recipe["target_class"], format=fault_format(recipe))
    unclassified = unclassified_exception(output.decode(errors="replace"), result.returncode) if not finding else None
    from fbv3.jvm.poc_evidence import PROBE_FORMAT
    value = {"format": PROBE_FORMAT, "session_id": ctx.get("session_id", ""), "role": ctx.get("role", ""),
             "expected_signature": ctx.get("jvm_poc_signature", ""),
             "input_sha256": identity, "exit_code": result.returncode, "fault": finding, "vh_id": ctx.get("vh_id", ""),
             "image": cfg["image"], "runtime_sha256": cfg["runtime_sha256"],
             "log_sha256": digest(root / "execution.log"), "execution_complete": result.returncode != 124}
    if unclassified:
        value["unclassified_exception"] = unclassified
    if not measure_coverage:
        value["coverage_status"] = "not_requested"
    from fbv3.jvm.detectors import observe
    value["detectors"] = observe(output, image=cfg["image"], runtime_sha256=cfg["runtime_sha256"])
    if finding and finding.get("property_id"):
        from fbv3.jvm.properties import binding
        value["semantic_property"] = binding(recipe, finding, cfg.get("runtime_files") or bundle_manifest(build))
    publish_input(cfg, data, identity, finding or unclassified, result.returncode)
    coverage_started = time.monotonic()
    if measure_coverage and (root / "coverage.exec").is_file():
        from fbv3.jvm.coverage_report import error as report_error, selection
        cov, tools_path, manifest = None, None, None
        if cfg.get("context_guidance"):
            from fbv3.jvm import branch_details, branch_tool
            tools_path, manifest = branch_tool.ensure(cfg, run, deadline)
            if tools_path is None:
                value["branch_analysis_error"] = manifest
            else:
                combined = run(branch_details.command(recipe, "/branch-tools", "/probe/coverage.exec", "/probe/branches.tsv",
                               report_prefix="/probe/coverage"), [(tools_path, "/branch-tools", "ro")])
                (root / "branches.log").write_bytes(combined.stdout + combined.stderr)
                detail = report_error(combined)
                if not detail and all((root / name).is_file() for name in ("coverage.xml", "coverage-classfiles.tsv", "branches.tsv")):
                    cov = combined
                else:
                    value["branch_analysis_error"] = {"status": "unavailable", "exit_code": combined.returncode,
                        "reason": detail or "combined analysis did not produce complete coverage files"}
                    # Preserve partial analysis before falling back to the
                    # ordinary report; never let a partial receipt look valid.
                    failed = root / "branch-analysis-failed"
                    failed.mkdir()
                    for name in ("coverage.xml", "coverage-classfiles.tsv", "branches.tsv"):
                        if (root / name).exists():
                            (root / name).replace(failed / name)
                    tools_path = None
        if cov is None:
            from fbv3.jvm.coverage_tool import execute as report
            cov = report(cfg, run, build, root, "/probe", "coverage", deadline)
        (root / "coverage.log").write_bytes(cov.stdout + cov.stderr)
        reason = report_error(cov)
        if not reason and (root / "coverage.xml").is_file():
            measured = coverage_xml(root / "coverage.xml", Path(cfg["source"]),
                sources=recipe_sources(Path(cfg["source"]), recipe))
            selected = selection(root / "coverage-classfiles.tsv")
            if selected:
                measured["classfile_selection"] = selected
            if tools_path is not None:
                decoded = branch_details.parse(root / "branches.tsv", root / "coverage.exec", measured["methods"],
                                               source_root=Path(cfg["source"]), source_encoding=recipe.get("source_encoding", "utf-8"))
                tool = {k: manifest[k] for k in ("source_sha256", "engine_files")}
                tool["classes_sha256"] = hashlib.sha256(json.dumps(manifest["classes"], sort_keys=True).encode()).hexdigest()
                shutil.copyfile(tools_path / "Fbv3BranchDetails.java", root / "branch-tool.java")
                save(root / "branch-analysis.json", tool)
                with (root / "branches.tsv").open("rb") as source, (root / "branches.tsv.gz").open("wb") as out:
                    with gzip.GzipFile(filename="", mode="wb", fileobj=out, mtime=0) as compressed:
                        shutil.copyfileobj(source, compressed)
                (root / "branches.tsv").unlink()
                measured["bytecode_branches"] = branch_details.compact(decoded, tool)
            save(root / "coverage.json", measured)
            value["coverage"] = input_coverage(measured)
        else:
            value["coverage_error"] = {"exit_code": cov.returncode,
                "detail": reason or "JaCoCo did not produce coverage.xml"}
    coverage_seconds = time.monotonic() - coverage_started
    if cfg.get("runtime_files") and bundle_manifest(build) != cfg["runtime_files"]:
        raise ValueError("JVM runtime changed during input execution")
    value["timings_seconds"] = {"execution": round(execution_seconds, 6),
        "coverage": round(coverage_seconds, 6), "total": round(time.monotonic() - started, 6)}
    save(root / "witness.json", value)
    value["witness"] = "/ws/" + str((root / "witness.json").relative_to(Path(ctx["ws_root"])))
    return value
