"""Independently execute and measure a model-generated JVM input."""
from __future__ import annotations

import hashlib
import time
import shutil
import uuid
from pathlib import Path

from fbv3.jvm.evidence import bundle_manifest, coverage_xml, digest, fault, read_input, save, source_index
from fbv3.sandbox import docker


def response(value: dict, method: str = "") -> dict:
    """Bound model context without changing the independently retained witness."""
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
    if "classfile_selection" in coverage:
        summary["classfile_selection"] = coverage["classfile_selection"]
    if method:
        summary["requested_method"] = {"name": method, "observed_covered": bool(matching),
            "matching_covered_methods": matching[:20], "matching_method_count": len(matching)}
    return {**value, "coverage": summary}


def execute(ctx: dict, input_path: Path, timeout: int) -> dict:
    deadline = time.monotonic() + timeout
    cfg = ctx["jvm"]
    recipe = cfg["recipe"]
    data = read_input(input_path)
    identity = hashlib.sha256(data).hexdigest()
    root = Path(cfg["campaign"]) / "probes" / (identity[:16] + "-" + uuid.uuid4().hex[:8])
    root.mkdir(parents=True)
    (root / "input").write_bytes(data)
    build = Path(cfg["build_out"])
    if cfg.get("runtime_files") and bundle_manifest(build) != cfg["runtime_files"]:
        raise ValueError("JVM runtime changed before input execution")
    args = ["/out/fbv3-jvm",
        "--coverage_dump=/probe/coverage.exec", "--reproducer_path=/probe", "--keep_going=1",
        "-artifact_prefix=/probe/", "-runs=1", "/input"]
    def run(argv):
        return docker.run_container(["docker", "run", "--rm", *docker.label_args(ctx.get("run_id", ""), "jvm-probe"),
            "--user", docker.uid_gid(), "-e", "HOME=/tmp", "--network", "none", "--entrypoint", argv[0],
            *docker.resource_args(cfg["memory_mb"], cfg["cpus"]),
            *docker.bind_mount(build, "/out", "ro"), *docker.bind_mount(root, "/probe"),
            *docker.bind_mount(root / "input", "/input", "ro"), cfg["image"], *argv[1:]], timeout=max(1, deadline - time.monotonic()))
    result = run(args)
    output = result.stdout + result.stderr
    (root / "execution.log").write_bytes(output)
    finding = fault(output.decode(errors="replace"), recipe["target_class"])
    value = {"input_sha256": identity, "exit_code": result.returncode, "fault": finding, "vh_id": ctx.get("vh_id", ""),
             "image": cfg["image"], "runtime_sha256": cfg["runtime_sha256"],
             "log_sha256": digest(root / "execution.log"), "execution_complete": result.returncode != 124}
    if finding:
        shutil.copyfile(root / "input", Path(cfg["campaign"]) / "crashes" / ("crash-" + identity))
    elif result.returncode == 0:
        shutil.copyfile(root / "input", Path(cfg["campaign"]) / "corpus" / identity)
    if (root / "coverage.exec").is_file():
        from fbv3.jvm.coverage_report import command as report_command, error as report_error, selection
        cov = run(report_command(recipe, build, root, "/probe", "coverage"))
        (root / "coverage.log").write_bytes(cov.stdout + cov.stderr)
        reason = report_error(cov)
        if not reason and (root / "coverage.xml").is_file():
            measured = coverage_xml(root / "coverage.xml", Path(cfg["source"]),
                sources=source_index(Path(cfg["source"]), selected=recipe.get("source_roots", [])))
            selected = selection(root / "coverage-classfiles.tsv")
            if selected:
                measured["classfile_selection"] = selected
            save(root / "coverage.json", measured)
            value["coverage"] = {"counters": measured["counters"],
                "covered_methods": [m["name"] for m in measured["methods"] if m["covered"]],
                "lines": measured["lines"], "xml_sha256": measured["xml_sha256"]}
            if selected:
                value["coverage"]["classfile_selection"] = selected
        else:
            value["coverage_error"] = {"exit_code": cov.returncode,
                "detail": reason or "JaCoCo did not produce coverage.xml"}
    if cfg.get("runtime_files") and bundle_manifest(build) != cfg["runtime_files"]:
        raise ValueError("JVM runtime changed during input execution")
    save(root / "witness.json", value)
    value["witness"] = "/ws/" + str((root / "witness.json").relative_to(Path(ctx["ws_root"])))
    return value
