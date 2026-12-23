"""Check that JaCoCo and call indexing select the target JVM's JAR view."""
import xml.etree.ElementTree as ET

import pytest

from fbv3.core.jvm.call_graph import INVENTORY_SOURCE, build_graph
from fbv3.core.jvm.coverage_report import command as report_command, error as report_error
from fbv3.core.jvm.java_tools import command as analysis_java, jar_view_args
from fbv3.common.sandbox import docker
from fbv3.harness.build.jvm.toolchain import IMAGE

pytestmark = pytest.mark.docker


@pytest.mark.parametrize("version,expected,options,view", (
    (8, "base", [], 8), (11, "modern", [], 11),
    (8, "base", ["-Djdk.util.jar.version=11"], 8),
    (11, "base", ["-Djdk.util.jar.version=8"], 8),
    (11, "base", ["-Djdk.util.jar.enableMultiRelease=false"], 11),
))
def test_multirelease_jar_uses_target_jdk_for_coverage_and_calls(tmp_path, version, expected, options, view):
    base = IMAGE
    image = base + "-jdk" + str(version)
    if not docker.image_exists(base) or not docker.image_exists(image):
        pytest.skip("install target JDK 8/11 images")
    for variant, invoked in (("base", "base"), ("modern", "modern")):
        source = tmp_path / variant / "p/Versioned.java"
        source.parent.mkdir(parents=True)
        source.write_text("package p; public class Versioned {\n"
            " public static int branch(byte[] input) { return " + invoked + "(input); }\n"
            " static int base(byte[] input) { return input.length > 0 ? 1 : 2; }\n"
            " static int modern(byte[] input) { return input.length > 1 ? 3 : 4; }\n}\n")
    (tmp_path / "Harness.java").write_text("public class Harness { public static void fuzzerTestOneInput(byte[] input) { p.Versioned.branch(input); } }\n")
    (tmp_path / "manifest.mf").write_text("Manifest-Version: 1.0\nMulti-Release: true\n\n")
    (tmp_path / "input").write_bytes(b"aa")
    def invoke(selected_image, argv, timeout=90):
        return docker.run_container(["docker", "run", "--rm", "--network", "none", "--entrypoint", argv[0],
            *docker.resource_args(1024, 1, 128), "--user", docker.uid_gid(),
            *docker.bind_mount(tmp_path, "/out"), selected_image, *argv[1:]], timeout=timeout)
    built = invoke(base, ["bash", "-c", '''set -eu
mkdir -p /out/classes8 /out/classes11 /out/harness
javac --release 8 -g -d /out/classes8 /out/base/p/Versioned.java
javac --release 11 -g -d /out/classes11 /out/modern/p/Versioned.java
jar --create --file /out/project.jar --manifest /out/manifest.mf -C /out/classes8 . --release 11 -C /out/classes11 .
javac --release 8 -g -cp /out/project.jar -d /out/harness /out/Harness.java'''])
    assert built.returncode == 0, built.stderr.decode()
    fuzzed = invoke(image, ["/opt/jazzer/jazzer", "--cp=/out/project.jar:/out/harness", "--target_class=Harness",
        "--instrumentation_includes=p.**", "--coverage_dump=/out/coverage.exec",
        *(["--jvm_args=" + ":".join(options)] if options else []), "-runs=1", "/out/input"])
    assert fuzzed.returncode == 0, fuzzed.stderr.decode()
    raw = invoke(image, ["java", "-jar", "/opt/jazzer/jacococli.jar", "report", "/out/coverage.exec",
                         "--classfiles", "/out/project.jar", "--xml", "/out/raw.xml"])
    assert raw.returncode != 0 and b"different class with same name" in raw.stderr
    recipe = {"project_classes": ["project.jar"], "jvm_args": options}
    reported = invoke(image, report_command(recipe, tmp_path, tmp_path, "/out", "coverage"))
    (tmp_path / "report.log").write_bytes(reported.stdout + reported.stderr)
    assert reported.returncode == 0, reported.stderr.decode()
    methods = ET.parse(tmp_path / "coverage.xml").findall(".//class/method")
    covered = {m.get("name") for m in methods if any(c.get("type") == "METHOD" and int(c.get("covered")) for c in m.findall("counter"))}
    assert expected in covered
    assert ({"base", "modern"} - {expected}).isdisjoint(covered)
    receipt = (tmp_path / "coverage-classfiles.tsv").read_text()
    assert receipt.startswith("V\t" + str(version) + "\t" + str(view) + "\n") and "\nZ\t1\t" in receipt
    names = ["p.Versioned." + name + "([B)I" for name in ("branch", "base", "modern")]
    (tmp_path / "Fbv3CallGraph.java").write_text(INVENTORY_SOURCE)
    (tmp_path / "methods.txt").write_text("\n".join(names) + "\n")
    indexed = invoke(image, analysis_java([*jar_view_args(recipe), "-cp", "/opt/jazzer/jacococli.jar", "/out/Fbv3CallGraph.java",
        "/out/methods.txt", "/out/project.jar"], target_version=True))
    assert indexed.returncode == 0, indexed.stderr.decode()
    graph = build_graph(indexed.stdout.decode(), {"methods": [dict(name=n,file="p/Versioned.java",line=1,covered=False) for n in names]}, "a"*64)
    assert [edge["callee"] for edge in graph["edges"] if edge["caller"] == names[0]] == ["p.Versioned." + expected + "([B)I"]
    if version == 11 and not options:
        # A custom loader or incorrect runtime setting must not turn different
        # class bytes into plausible zero-coverage evidence.
        wrong_view = {"project_classes": ["project.jar"],
                      "jvm_args": ["-Djdk.util.jar.version=8"]}
        (tmp_path / "mismatch.exec").write_bytes((tmp_path / "coverage.exec").read_bytes())
        mismatch = invoke(image, report_command(wrong_view, tmp_path, tmp_path, "/out", "mismatch"))
        assert mismatch.returncode != 0
        assert b"class bytes differ from the executed JVM" in mismatch.stderr
        assert not (tmp_path / "mismatch.xml").exists()
        # The ordinary CLI also needs the guard: unlike the helper it emits a
        # warning and still exits zero when supplied different class bytes.
        plain = {"project_classes": ["classes8"]}
        reported_plain = invoke(image, report_command(plain, tmp_path, tmp_path, "/out", "mismatch"))
        assert reported_plain.returncode == 0
        assert "class bytes differ from the executed JVM" in report_error(reported_plain)
        matched = invoke(image, report_command({"project_classes": ["classes11"]}, tmp_path, tmp_path, "/out", "mismatch"))
        assert not report_error(matched)
