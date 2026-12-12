"""Validate additional coverage engines against real retained project binaries."""
import json
import os
from pathlib import Path

import pytest

from fbv3.jvm import branch_details
from fbv3.jvm.coverage_report import command as report_command
from fbv3.jvm.evidence import bundle_manifest, coverage_xml, digest, save, source_index
from fbv3.jvm.launch import resolve_class_path
from fbv3.sandbox import docker

pytestmark = pytest.mark.docker


def test_real_lucene_engine_and_edges_match_independent_jacoco(tmp_path):
    location = os.environ.get("FBV3_TEST_JVM_ENGINE_LUCENE_RUN")
    image = os.environ.get("FBV3_TEST_JVM_ENGINE_IMAGE")
    if not location or not image:
        pytest.skip("set a retained unchanged Lucene run and the actual engine image")
    root = Path(location).resolve()
    metadata = json.loads((root / "results/source.json").read_text())
    assert metadata["source_commit"] == "eb7f67efc598ae69cdc795b97bcd04dfe2ff5128" and not metadata["source_dirty"]
    runtime = json.loads((root / "lg/jvm/jvm-runtime.json").read_text())
    build, recipe = root / "lg/jvm/out/address", runtime["recipe"]
    assert bundle_manifest(build) == runtime["files"]
    assert digest(build / "build-deps/jacocoagent.jar") == "37ae2f374ad77e85c59c6e5b46565226c3ac3cb460ac19de0bcb844ac2f43e33"
    seeds = tmp_path / "seeds"
    seeds.mkdir()
    (seeds / "ordinary").write_bytes(b"(ab|cd)+[0-9]?\0ab42")
    (seeds / "bounded").write_bytes(b"[a-z]{2,4}\0ab")
    (tmp_path / "Reference.java").write_text('''import java.nio.file.*;
public final class Reference {
 public static void main(String[] args) throws Exception {
  fuzz.LuceneFuzzer.fuzzerTestOneInput(new byte[0]);
  try(var paths=Files.list(Path.of(args[0]))) {
   for(Path p:paths.filter(Files::isRegularFile).sorted().toList())
    fuzz.LuceneFuzzer.fuzzerTestOneInput(Files.readAllBytes(p));
  }
 }
}''')
    def invoke(argv):
        value = docker.run_container(["docker", "run", "--rm", "--network", "none",
            *docker.resource_args(2048, 1, 256), "--user", docker.uid_gid(), "--entrypoint", argv[0],
            *docker.bind_mount(build, "/out", "ro"), *docker.bind_mount(tmp_path, "/control"),
            *docker.bind_mount(seeds, "/seeds", "ro"), image, *argv[1:]], timeout=180)
        assert value.returncode == 0, (value.stdout + value.stderr).decode(errors="replace")[-3000:]
        return value
    cp = ":".join("/out/" + name for name in resolve_class_path(recipe, build))
    invoke(["javac", "-g", "-cp", cp, "-d", "/control/reference", "/control/Reference.java"])
    ordinary = invoke(["java", "-ea", "-Xmx1024m",
        "-javaagent:/out/build-deps/jacocoagent.jar=destfile=/control/ordinary.exec,includes=org.apache.lucene.*",
        "-cp", cp + ":/control/reference", "Reference", "/seeds"])
    fuzzed = invoke(["/out/fbv3-jvm", "--coverage_dump=/control/jazzer.exec", "-runs=0", "/seeds"])
    (tmp_path / "ordinary.log").write_bytes(ordinary.stdout + ordinary.stderr)
    (tmp_path / "jazzer.log").write_bytes(fuzzed.stdout + fuzzed.stderr)
    analysis = tmp_path / "analysis"
    analysis.mkdir()
    invoke(branch_details.compile_command(analysis, "/control/analysis"))
    decoded, coverage = {}, {}
    sources = source_index(root / "source", selected=recipe["source_roots"])
    for label in ("ordinary", "jazzer"):
        invoke(report_command(recipe, build, tmp_path, "/control", label))
        measured = coverage_xml(tmp_path / (label + ".xml"), root / "source", sources=sources)
        coverage[label] = {key: measured[key] for key in ("counters", "methods", "lines")}
        invoke(branch_details.command(recipe, "/control/analysis", "/control/" + label + ".exec",
                                      "/control/" + label + ".tsv"))
        decoded[label] = branch_details.parse(tmp_path / (label + ".tsv"), tmp_path / (label + ".exec"),
                                             measured["methods"], source_root=root / "source")["records"]
    assert coverage["jazzer"] == coverage["ordinary"]
    assert decoded["jazzer"] == decoded["ordinary"]
    assert any(row["covered"] for row in decoded["jazzer"])
    assert bundle_manifest(build) == runtime["files"]
    hashes = invoke(["sha256sum", "/opt/jazzer/jazzer", "/opt/jazzer/jazzer_standalone.jar",
                     "/opt/jazzer/jacococli.jar"]).stdout.decode()
    save(tmp_path / "comparison.json", {"image": image, "engine_sha256sum": hashes,
        "source": metadata, "runtime_files": runtime["files"], "coverage": coverage["jazzer"]["counters"],
        "edges": len(decoded["jazzer"]), "covered_edges": sum(row["covered"] for row in decoded["jazzer"]),
        "ordinary_jacoco_coverage_identical": True, "ordinary_jacoco_edges_identical": True})


def test_real_netty_retained_engine_exposes_checked_precise_edges(tmp_path):
    location = os.environ.get("FBV3_TEST_JVM_PRECISE_NETTY_RUN")
    if not location:
        pytest.skip("set the retained unchanged Netty run using the current engine")
    from fbv3.jvm import branch_tool
    from fbv3.jvm.probe import execute
    from fbv3.jvm.recovery import accepted_campaign
    previous = Path(location).resolve()
    metadata = json.loads((previous / "results/source.json").read_text())
    assert metadata["source_commit"] == "6416031822ea659beb0a684b16f15680b9282c78" and not metadata["source_dirty"]
    _, runtime, identity = accepted_campaign(previous)
    # Keep the analysis-tool cache private while reading the original source.
    source = tmp_path / "source"
    source.symlink_to(previous / "source", target_is_directory=True)
    workspace = tmp_path / "shared"
    campaign = workspace / "fuzz/jvm/1"
    campaign.mkdir(parents=True)
    ordinary = tmp_path / "ordinary-http"
    ordinary.write_bytes(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
    cfg = {"recipe": runtime["recipe"], "image": runtime["image"], "runtime_sha256": identity,
        "runtime_files": runtime["files"], "build_out": str(previous / "lg/jvm/out/address"),
        "campaign": str(campaign), "source": str(source), "memory_mb": 2048, "cpus": 1,
        "context_guidance": True}
    value = execute({"ws_root": str(workspace), "jvm": cfg}, ordinary, 180)
    assert value["exit_code"] == 0 and value["fault"] is None
    edges = value["coverage"]["bytecode_branches"]
    assert edges["covered_ids"] and branch_tool.validated_engine(edges["tool"]["engine_files"])
    assert "branch_analysis_error" not in value
    witness = workspace / value["witness"].removeprefix("/ws/")
    coverage = json.loads((witness.parent / "coverage.json").read_text())
    checked, inventory = branch_details.retained(witness.parent, coverage["methods"], source_root=source)
    assert checked == edges and len(inventory) >= len(edges["covered_ids"])
    save(tmp_path / "comparison.json", {"source": metadata, "runtime_sha256": identity,
        "input_sha256": value["input_sha256"], "exit_code": value["exit_code"],
        "coverage": value["coverage"]["counters"], "edges": len(inventory),
        "covered_edges": len(edges["covered_ids"]), "tool": edges["tool"],
        "inventory_sha256": edges["inventory_sha256"], "witness": value["witness"]})
