"""Index a real Bazel-built compiler without executing its project classes."""
import hashlib
import json
import os
import time
from pathlib import Path

import pytest

from fbv3.jvm.call_graph import INVENTORY_SOURCE, build_graph, query
from fbv3.jvm.evidence import bundle_manifest, save
from fbv3.jvm.java_tools import command, jar_view_args
from fbv3.sandbox import docker

pytestmark = pytest.mark.docker


def test_real_closure_compiler_large_call_inventory_is_bounded_and_queryable(tmp_path):
    location = os.environ.get("FBV3_TEST_CLOSURE_RUN")
    if not location:
        pytest.skip("set a completed unchanged Closure Compiler JVM run")
    root = Path(location).resolve()
    result = json.loads((root / "result.json").read_text())
    assert result["source"]["source_repository"] == "google/closure-compiler" and not result["source"]["source_dirty"]
    runtime = json.loads((root / "lg/jvm/jvm-runtime.json").read_text())
    recipe, build = runtime["recipe"], root / "lg/jvm/out/address"
    assert bundle_manifest(build) == runtime["files"]
    identity = hashlib.sha256(json.dumps(runtime, sort_keys=True).encode()).hexdigest()
    measured = json.loads((root / "results/jvm.json").read_text())["after"]
    assert len(measured["methods"]) > 10_000
    (tmp_path / "Fbv3CallGraph.java").write_text(INVENTORY_SOURCE)
    (tmp_path / "methods.txt").write_text("".join(row["name"] + "\n" for row in measured["methods"]
        if row.get("file") and row.get("line", 0) > 0))
    argv = command([*jar_view_args(recipe), "-Xmx768m", "-XX:ActiveProcessorCount=1", "-cp",
        "/opt/jazzer/jacococli.jar", "/analysis/Fbv3CallGraph.java", "/analysis/methods.txt",
        *("/out/" + name for name in recipe["project_classes"])], target_version=True)
    started = time.monotonic()
    inspected = docker.run_container(["docker", "run", "--rm", "--network", "none",
        *docker.resource_args(1024, 1, 128), "--user", docker.uid_gid(),
        *docker.bind_mount(tmp_path, "/analysis", "ro"), *docker.bind_mount(build, "/out", "ro"),
        "--entrypoint", argv[0], runtime["image"], *argv[1:]], timeout=120)
    inventory_seconds = time.monotonic() - started
    (tmp_path / "inventory.tsv").write_bytes(inspected.stdout)
    (tmp_path / "inventory.log").write_bytes(inspected.stderr)
    assert inspected.returncode == 0, inspected.stderr.decode(errors="replace")[-3000:]
    started = time.monotonic()
    graph = build_graph(inspected.stdout.decode(), measured, identity, "closure-compiler", source_root=root / "source")
    indexed_seconds = time.monotonic() - started
    save(tmp_path / "graph.json", graph)
    assert len(graph["methods"]) > 10_000 and graph["edges"]
    selected = next(name for name, row in graph["methods"].items()
                    if name.startswith("com.google.javascript.jscomp.Compiler.") and row["executed"])
    assert query(graph, selected)["ok"]
    assert all(edge["caller"] in graph["methods"] and edge["callee"] in graph["methods"] for edge in graph["edges"])
    save(tmp_path / "result.json", {"source": result["source"], "runtime_sha256": identity,
        "inventory_seconds": round(inventory_seconds, 3), "index_seconds": round(indexed_seconds, 3),
        "inventory_bytes": len(inspected.stdout), "graph_bytes": (tmp_path / "graph.json").stat().st_size,
        "methods": len(graph["methods"]), "edges": len(graph["edges"]), "truncated": graph["truncated"],
        "unmapped_calls": graph["unmapped_calls"], "source_mapping": graph["source_mapping"],
        "queried_method": selected})
