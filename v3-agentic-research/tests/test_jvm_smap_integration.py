"""Inspect real Kotlin 2 JVM output without loading project classes."""
import hashlib
import json
import os
from pathlib import Path

import pytest

from fbv3.jvm.call_graph import INVENTORY_SOURCE, build_graph, query
from fbv3.jvm.evidence import bundle_manifest, save
from fbv3.jvm.java_tools import command, jar_view_args
from fbv3.sandbox import docker

pytestmark = pytest.mark.docker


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
