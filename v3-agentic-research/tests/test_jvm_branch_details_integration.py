"""Independent conditional/switch truth checks for real JVM execution data."""
import os

import pytest

from fbv3.core.jvm.branch_details import command, compile_command, parse
from fbv3.core.jvm.coverage_report import command as report_command, selection
from fbv3.core.jvm.evidence import coverage_xml
from fbv3.common.sandbox import docker
from fbv3.harness.build.jvm.toolchain import IMAGE

pytestmark = pytest.mark.docker


def test_bytecode_edges_match_ordinary_java_results_and_switch_values(tmp_path):
    image = os.environ.get("FBV3_TEST_JVM_BRANCH_IMAGE") or IMAGE + "-jdk8"
    if not docker.image_exists(image):
        pytest.skip("install the target JDK 8 image")
    source = tmp_path / "p/BranchFixture.java"
    source.parent.mkdir()
    source.write_text('''package p;
public class BranchFixture {
 public static int conditional(int value) { if(value<7)return 1;return 2; }
 public static int dense(int value) { switch(value) {case 0:case 1:return 10;case 2:return 20;default:return 30;} }
 public static int sparse(int value) { switch(value) {case -1000:case 9000:return 11;case 42:return 22;default:return 33;} }
}''')
    (tmp_path / "Harness.java").write_text('''public class Harness {
 public static void fuzzerTestOneInput(byte[] input) { if(input.length==0)return;int v=input[0]&255;
  p.BranchFixture.conditional(v);p.BranchFixture.dense(v);p.BranchFixture.sparse(v);
 }
 public static void main(String[] args) {int v=Integer.parseInt(args[0]);System.out.println(
  p.BranchFixture.conditional(v)+":"+p.BranchFixture.dense(v)+":"+p.BranchFixture.sparse(v));}
}''')
    def invoke(argv):
        result = docker.run_container(["docker", "run", "--rm", "--network", "none",
            *docker.resource_args(1024, 1, 128), "--user", docker.uid_gid(), "--entrypoint", argv[0],
            *docker.bind_mount(tmp_path, "/out"), image, *argv[1:]], timeout=90)
        assert result.returncode == 0, (result.stdout + result.stderr).decode(errors="replace")[-3000:]
        return result
    invoke(["bash", "-c", "mkdir -p /out/project /out/harness; javac -g -d /out/project /out/p/BranchFixture.java; javac -g -cp /out/project -d /out/harness /out/Harness.java"])
    analysis = tmp_path / "analysis"
    analysis.mkdir()
    invoke(compile_command(analysis, "/out/analysis"))
    for value, ordinary in ((0, b"1:10:33"), (42, b"2:30:22")):
        assert invoke(["java", "-cp", "/out/project:/out/harness", "Harness", str(value)]).stdout.strip() == ordinary
        label = "coverage-" + str(value)
        (tmp_path / "input").write_bytes(bytes([value]))
        invoke(["/opt/jazzer/jazzer", "--cp=/out/project:/out/harness", "--target_class=Harness",
                "--instrumentation_includes=p.**", "--coverage_dump=/out/" + label + ".exec", "-runs=1", "/out/input"])
        recipe = {"project_classes": ["project"]}
        invoke(report_command(recipe, tmp_path, tmp_path, "/out", label))
        measured = coverage_xml(tmp_path / (label + ".xml"), tmp_path)
        invoke(command(recipe, "/out/analysis", "/out/" + label + ".exec", "/out/" + label + ".tsv",
                       report_prefix="/out/combined-" + str(value)))
        combined = coverage_xml(tmp_path / ("combined-" + str(value) + ".xml"), tmp_path)
        assert {key: measured[key] for key in ("counters", "methods", "lines")} == {
            key: combined[key] for key in ("counters", "methods", "lines")}
        assert selection(tmp_path / ("combined-" + str(value) + "-classfiles.tsv"))["classes"] == 1
        edges = parse(tmp_path / (label + ".tsv"), tmp_path / (label + ".exec"), measured["methods"], source_root=tmp_path)["records"]
        conditional = [edge for edge in edges if ".conditional(" in edge["function"]]
        assert {edge["opcode"] for edge in conditional} == {"IF_ICMPGE"}
        assert conditional[0]["bytecode_context"] == [
            {"instruction": 0, "opcode": "ILOAD", "operand": "slot=0 value:I"},
            {"instruction": 1, "opcode": "BIPUSH", "operand": "7"},
            {"instruction": 2, "opcode": "IF_ICMPGE", "operand": "instruction=5"}]
        assert [(edge["kind"], edge["covered"]) for edge in conditional] == [("fallthrough", value == 0), ("jump", value == 42)]
        dense = [edge for edge in edges if ".dense(" in edge["function"] and edge["covered"]]
        sparse = [edge for edge in edges if ".sparse(" in edge["function"] and edge["covered"]]
        assert len(dense) == len(sparse) == 1
        assert dense[0]["opcode"] == "TABLESWITCH" and sparse[0]["opcode"] == "LOOKUPSWITCH"
        assert (dense[0]["default"], dense[0]["case_values"]) == ((False, [0, 1]) if value == 0 else (True, []))
        assert (sparse[0]["default"], sparse[0]["case_values"]) == ((True, []) if value == 0 else (False, [42]))
