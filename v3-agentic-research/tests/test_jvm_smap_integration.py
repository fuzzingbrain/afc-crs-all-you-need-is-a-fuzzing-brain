"""Inspect real Kotlin 2 JVM output without loading project classes."""
import hashlib
import json
import os
import shutil
from pathlib import Path

import pytest

from fbv3.jvm.call_graph import INVENTORY_SOURCE, build_graph, query
from fbv3.jvm.evidence import bundle_manifest, save
from fbv3.jvm.java_tools import command, jar_view_args
from fbv3.sandbox import docker

pytestmark = pytest.mark.docker


def test_real_okio_branch_source_mapping_preserves_executed_edges_and_old_receipts(tmp_path):
    from fbv3.jvm import branch_details
    from fbv3.jvm.evidence import coverage_xml, recipe_sources
    location = os.environ.get("FBV3_TEST_OKIO_CONTEXT_RUN")
    if not location:
        pytest.skip("set a completed unchanged Okio context-guidance run")
    root = Path(location).resolve()
    runtime = json.loads((root / "lg/jvm/jvm-runtime.json").read_text())
    recipe, build = runtime["recipe"], root / "lg/jvm/out/address"
    assert bundle_manifest(build) == runtime["files"]
    evidence = next((root / "results/context/jvm/evidence").glob("*/branches.tsv.gz")).parent
    measured = coverage_xml(evidence / "coverage.xml", root / "source", sources=recipe_sources(root / "source", recipe))
    old = branch_details.parse(evidence / "branches.tsv.gz", evidence / "coverage.exec", measured["methods"])
    analysis = tmp_path / "analysis"
    analysis.mkdir()
    def invoke(argv):
        result = docker.run_container(["docker", "run", "--rm", "--network", "none",
            *docker.resource_args(1024, 1, 128), "--user", docker.uid_gid(),
            *docker.bind_mount(tmp_path, "/analysis"), *docker.bind_mount(evidence, "/old", "ro"),
            *docker.bind_mount(build, "/out", "ro"), "--entrypoint", argv[0], runtime["image"], *argv[1:]], timeout=120)
        assert result.returncode == 0, (result.stdout + result.stderr).decode(errors="replace")[-3000:]
        return result
    invoke(branch_details.compile_command(analysis, "/analysis/analysis"))
    invoke(branch_details.command(recipe, "/analysis/analysis", "/old/coverage.exec", "/analysis/branches.tsv",
                                  report_prefix="/analysis/coverage"))
    combined = coverage_xml(tmp_path / "coverage.xml", root / "source", sources=recipe_sources(root / "source", recipe))
    assert {key: combined[key] for key in ("counters", "methods", "lines")} == {
        key: measured[key] for key in ("counters", "methods", "lines")}
    current = branch_details.parse(tmp_path / "branches.tsv", evidence / "coverage.exec", measured["methods"],
                                   source_root=root / "source")
    omit = {"line", "bytecode_line", "source_location"}
    stable = lambda value: {row["id"]: {key: item for key, item in row.items() if key not in omit}
                            for row in value["records"]}
    assert stable(current) == stable(old)
    assert current["covered_edges"] == old["covered_edges"]
    assert current["source_mapping"]["remapped_lines"] > 0
    assert not current["source_mapping"]["errors"]
    limits = {}
    for row in current["records"]:
        name = row["file"]
        if name not in limits:
            with (root / "source" / name).open(encoding="utf-8", errors="replace") as stream:
                limits[name] = sum(1 for _ in stream)
        assert row["line"] == 0 and row["source_location"] == "unresolved" or 1 <= row["line"] <= limits[name]
    save(tmp_path / "result.json", {"source_mapping": current["source_mapping"],
        "input_sha256": json.loads((evidence / "witness.json").read_text())["input_sha256"],
        "old_raw_sha256": old["raw_sha256"], "new_raw_sha256": current["raw_sha256"],
        "edge_ids_and_execution_identical": True, "raw_edges": current["raw_edges"],
        "selected_edges": len(current["records"]), "covered_edges": current["covered_edges"],
        "coverage": combined["counters"]})


def test_real_okio_old_and_source_mapped_measurements_restore_together(tmp_path):
    from fbv3.jvm.guidance import Ledger, condition_observation
    from fbv3.jvm.probe import execute
    location = os.environ.get("FBV3_TEST_OKIO_CONTEXT_RUN")
    if not location:
        pytest.skip("set a completed unchanged Okio context-guidance run")
    root = Path(location).resolve()
    runtime = json.loads((root / "lg/jvm/jvm-runtime.json").read_text())
    identity = hashlib.sha256(json.dumps(runtime, sort_keys=True).encode()).hexdigest()
    workspace = tmp_path / "run/shared"
    campaign = workspace / "fuzz/jvm/1"
    for name in ("corpus", "crashes"):
        (campaign / name).mkdir(parents=True)
    source = workspace / "src/okio"
    shutil.copytree(root / "source", source, symlinks=True)
    ctx = {"ws_root": str(workspace), "jvm": {"project": "okio", "source": str(source),
        "image": runtime["image"], "recipe": runtime["recipe"], "runtime_sha256": identity,
        "runtime_files": runtime["files"], "build_out": str(root / "lg/jvm/out/address"),
        "campaign": str(campaign), "context_guidance": True, "memory_mb": 1024, "cpus": 1}}
    ledger = Ledger(ctx)
    ledger.initialize(runtime, previous=root)
    before = ledger.records("seeds")[0]
    assert "source_mapping" not in before["coverage"]["bytecode_branches"]
    original = tmp_path / "input"
    original.write_bytes(b"FBv3 Kotlin SMAP source-version continuation\x00\xff")
    current, _ = ledger.measured(execute(ctx, original, 180))
    assert current["sha256"] != before["sha256"]
    assert current["coverage"]["bytecode_branches"]["source_mapping"]["remapped_lines"] > 0
    old_rows = {row["id"]: row for row in ledger.branch_inventory(before["coverage"])}
    new_row = next(row for row in ledger.branch_inventory(current["coverage"])
                   if row.get("bytecode_line") and row["line"] > 0 and row["id"] in old_rows)
    old_row = old_rows[new_row["id"]]
    context = {"seed_sha256": before["sha256"], "location": {key: old_row[key] for key in ("file", "line")},
        "branch_goal": {"kind": "jvm_bytecode", "edge_id": old_row["id"]}}
    observed = condition_observation(ledger, context, current["sha256"])
    published = tmp_path / "run/results/context/jvm"
    ledger.publish(published)
    restored = Ledger({**ctx, "ws_root": str(tmp_path / "restored/shared")})
    restored.initialize(runtime, previous=tmp_path / "run")
    assert condition_observation(restored, context, current["sha256"]) == observed
    assert restored.get("seeds", before["sha256"])["coverage"] == before["coverage"]
    assert restored.get("seeds", current["sha256"])["coverage"] == current["coverage"]
    save(tmp_path / "result.json", {"runtime_sha256": identity, "old_seed": before["sha256"],
        "new_seed": current["sha256"], "source_mapping": current["coverage"]["bytecode_branches"]["source_mapping"],
        "old_line": old_row["line"], "new_line": new_row["line"], "observation": observed,
        "restored_seed_count": len(restored.seed_hashes())})


def test_real_coroutines_kotlin_two_call_graph_uses_existing_source_lines(tmp_path):
    location = os.environ.get("FBV3_TEST_COROUTINES_RUN")
    if not location:
        pytest.skip("set a completed unchanged kotlinx.coroutines package-mapping run")
    root = Path(location).resolve()
    source = json.loads((root / "results/source.json").read_text())
    assert source["source_commit"] == "5f8900478a8e20c073145b1608fbc71fe3d7378b" and not source["source_dirty"]
    runtime = json.loads((root / "lg/jvm/jvm-runtime.json").read_text())
    recipe, build = runtime["recipe"], root / "lg/jvm/out/address"
    assert bundle_manifest(build) == runtime["files"]
    identity = hashlib.sha256(json.dumps(runtime, sort_keys=True).encode()).hexdigest()
    measured = json.loads((root / "results/jvm.json").read_text())["after"]
    (tmp_path / "Fbv3CallGraph.java").write_text(INVENTORY_SOURCE)
    (tmp_path / "methods.txt").write_text("".join(row["name"] + "\n" for row in measured["methods"]
        if row.get("file") and row.get("line", 0) > 0))
    argv = command([*jar_view_args(recipe), "-Xmx512m", "-cp", "/opt/jazzer/jacococli.jar",
        "/analysis/Fbv3CallGraph.java", "/analysis/methods.txt",
        *("/out/" + name for name in recipe["project_classes"])], target_version=True)
    inspected = docker.run_container(["docker", "run", "--rm", "--network", "none",
        *docker.resource_args(1024, 1, 256), "--user", docker.uid_gid(),
        *docker.bind_mount(tmp_path, "/analysis", "ro"), *docker.bind_mount(build, "/out", "ro"),
        "--entrypoint", argv[0], runtime["image"], *argv[1:]], timeout=120)
    (tmp_path / "inventory.tsv").write_bytes(inspected.stdout)
    (tmp_path / "inventory.log").write_bytes(inspected.stderr)
    assert inspected.returncode == 0, inspected.stderr.decode(errors="replace")
    graph = build_graph(inspected.stdout.decode(), measured, identity, "kotlinx-coroutines", source_root=root / "source")
    save(tmp_path / "graph.json", graph)
    assert query(graph, "kotlinx.coroutines.CoroutineName.toString()Ljava/lang/String;")["ok"]
    assert graph["source_mapping"]["kotlin_classes"] > 0
    assert not graph["source_mapping"]["errors"], graph["source_mapping"]
    lines = {}
    for method in graph["methods"].values():
        name = method["file"].removeprefix("kotlinx-coroutines/")
        if name not in lines:
            with (root / "source" / name).open(encoding="utf-8", errors="replace") as stream:
                lines[name] = sum(1 for _ in stream)
        assert 1 <= method["line"] <= method["end_line"] <= lines[name]
    save(tmp_path / "result.json", {"runtime_sha256": identity, "source_mapping": graph["source_mapping"],
        "methods": len(graph["methods"]), "edges": len(graph["edges"]),
        "inventory_sha256": hashlib.sha256(inspected.stdout).hexdigest()})
