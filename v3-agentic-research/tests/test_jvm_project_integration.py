"""Project adapters against unchanged, pinned upstream Java sources."""
import json
import os
import subprocess
import time
from pathlib import Path

import pytest

from fbv3.config import JvmConfig, Task
from fbv3.jvm.evidence import save
from fbv3.jvm.runner import run
from fbv3.source import git_metadata

pytestmark = pytest.mark.docker


def _project(env, commit):
    selected = os.environ.get(env)
    builder = os.environ.get("FBV3_TEST_JVM_BUILD_IMAGE")
    if not selected or not builder:
        pytest.skip("set " + env + " and an installed Maven/JDK build image")
    source = Path(selected).resolve()
    metadata = git_metadata(source)
    assert metadata["source_commit"] == commit, metadata
    if metadata["source_dirty"]:
        # Picocli's release contains mixed-EOL HTML blobs despite its own
        # text=eol attributes. Git reports those fresh, byte-identical files
        # dirty. Verify every reported path against the actual commit blob.
        untracked = subprocess.check_output(["git", "-C", str(source), "ls-files", "--others", "--exclude-standard", "-z"])
        assert not untracked, metadata
        changed = subprocess.check_output(["git", "-C", str(source), "diff", "--name-only", "-z", "HEAD"])
        for name in changed.decode().split("\0"):
            if name:
                assert (source / name).read_bytes() == subprocess.check_output(
                    ["git", "-C", str(source), "show", "HEAD:" + name]), name
    return source, builder


def _run_project(tmp_path, source, builder, name, recipe, seeds, *, seconds=900):
    build = tmp_path / "build.json"
    save(build, recipe)
    corpus = tmp_path / "seeds"
    corpus.mkdir()
    for number, data in enumerate(seeds):
        (corpus / str(number)).write_bytes(data)
    root = tmp_path / name
    task = Task.from_dict({"name": name, "project": name, "language": "jvm",
        "source_dir": str(source), "output": str(root), "resource_profile": "standard",
        "agents": {"max_sessions": 1},
        "stages": ["integrate", "directed"], "jvm": {"image": os.environ.get("FBV3_TEST_JVM_IMAGE", JvmConfig().image),
            "build_image": builder, "initial_build": str(build)},
        "integrate": {"allow_network": True, "max_rounds": 1, "build_timeout_s": seconds - 120,
            "build_memory_mb": 4096, "build_cpus": 2}, "limits": {"ws_memory_mb": 768, "ws_cpus": 1},
        "harness": {"review": False}, "directed": {"mode": "baseline", "duration_seconds": 1,
            "corpus_dirs": [str(corpus)], "rss_limit_mb": 3072, "fuzzer_memory_mb": 4096, "fuzzer_cpus": 2,
            "per_input_timeout_s": 30}, "triage": {"enabled": False}})
    result = run(task, deadline=time.monotonic() + seconds)
    assert result["status"] == "completed", result.get("end_reason")
    assert not result["crashes"], result["crashes"]
    return root, json.loads((root / "results/jvm.json").read_text())


def test_real_gradle_multimodule_cli(tmp_path):
    source, builder = _project("FBV3_TEST_PICOCLI_SOURCE", "5fcd4415a2cf834a12b4cb1e262a007beaa6b4af")
    recipe = {"build_sh": '''export GRADLE_USER_HOME=/work/gradle-cache
bash ./gradlew --no-daemon --max-workers=2 -Dorg.gradle.jvmargs=-Xmx1536m :classes
mkdir -p "$OUT/project" "$OUT/examples" "$OUT/harness"
cp -a build/classes/java/main/. "$OUT/project/"
javac --release 11 -g -cp "$OUT/project" -d "$OUT/examples" "$SRC/picocli-examples/src/main/java/picocli/examples/dateformat/DateFormatExample.java"
javac --release 11 -g -cp "$OUT/project:$OUT/examples" -d "$OUT/harness" "$HARNESS/fuzz/CliFuzzer.java"
''', "target_class": "fuzz.CliFuzzer", "harness_path": "fuzz/CliFuzzer.java",
        "harness_code": '''package fuzz;
import java.io.*;
import java.nio.charset.StandardCharsets;
import picocli.CommandLine;
import picocli.examples.dateformat.DateFormatExample;
public final class CliFuzzer {
 public static void fuzzerTestOneInput(byte[] input) {
  String text = new String(input, StandardCharsets.UTF_8);
  new CommandLine(new DateFormatExample()).setExpandAtFiles(false)
   .setOut(new PrintWriter(Writer.nullWriter())).setErr(new PrintWriter(Writer.nullWriter()))
   .execute(text.split("\\u0000", -1));
 }
}
''', "class_path": ["project", "examples", "harness"], "project_classes": ["project", "examples"],
        "source_roots": ["src/main/java", "picocli-examples/src/main/java"],
        "instrumentation_includes": ["picocli.**"]}
    root, measured = _run_project(tmp_path, source, builder, "picocli", recipe,
        [b"--date=2020-01-01", b"--help", b"--date\x00bad-date"], seconds=1200)
    methods = measured["after"]["methods"]
    assert any(m["name"].startswith("picocli.examples.dateformat.DateFormatExample.call(") and m["covered"] for m in methods)
    assert any(m["name"].startswith("picocli.CommandLine.execute(") and m["covered"] for m in methods)
    assert "gradle" in json.loads((root / "results/jvm-project.json").read_text())["build_systems"]


def test_real_spring_application_with_h2_database(tmp_path):
    source, builder = _project("FBV3_TEST_PETCLINIC_SOURCE", "1a87d2987d2cb7bd4247859db286b068cad1c40c")
    recipe = {"build_sh": '''mvn -B -q -Dmaven.test.skip=true -Dcheckstyle.skip=true -Dspring-javaformat.skip=true compile
mkdir -p "$OUT/project" "$OUT/harness" "$OUT/deps"
cp -a target/classes/. "$OUT/project/"
mvn -B -q dependency:copy-dependencies -DincludeScope=runtime -DoutputDirectory="$OUT/deps"
javac --release 17 -g -cp "$OUT/project:$OUT/deps/*" -d "$OUT/harness" "$HARNESS/org/springframework/samples/petclinic/owner/PetclinicFuzzer.java"
''', "target_class": "org.springframework.samples.petclinic.owner.PetclinicFuzzer",
        "harness_path": "org/springframework/samples/petclinic/owner/PetclinicFuzzer.java",
        "harness_code": '''package org.springframework.samples.petclinic.owner;
import java.nio.charset.StandardCharsets;
import org.springframework.boot.SpringApplication;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.samples.petclinic.PetClinicApplication;
import org.springframework.ui.ExtendedModelMap;
import org.springframework.validation.BeanPropertyBindingResult;
import org.springframework.web.servlet.mvc.support.RedirectAttributesModelMap;
public final class PetclinicFuzzer {
 private static ConfigurableApplicationContext context;
 private static OwnerController controller;
 public static void fuzzerInitialize() {
  context = SpringApplication.run(PetClinicApplication.class,
    "--spring.main.web-application-type=none", "--spring.main.banner-mode=off",
    "--spring.datasource.url=jdbc:h2:mem:petclinic;DB_CLOSE_DELAY=-1",
    "--spring.sql.init.mode=always", "--spring.docker.compose.enabled=false",
    "--logging.level.root=ERROR");
  controller = context.getBean(OwnerController.class);
  if (context.getBean(OwnerRepository.class).count() == 0) throw new AssertionError("real H2 fixtures missing");
 }
 public static void fuzzerTestOneInput(byte[] input) {
  Owner owner = new Owner();
  owner.setLastName(new String(input, StandardCharsets.UTF_8));
  controller.processFindForm(1, owner, new BeanPropertyBindingResult(owner, "owner"),
    new ExtendedModelMap(), new RedirectAttributesModelMap());
 }
 public static void fuzzerTearDown() { context.close(); }
}
''', "class_path": ["project", "harness"], "class_path_dirs": ["deps"],
        "project_classes": ["project"], "source_roots": ["src/main/java"],
        "jvm_args": ["-Dspring.devtools.restart.enabled=false"],
        "instrumentation_includes": ["org.springframework.samples.petclinic.**"]}
    _, measured = _run_project(tmp_path, source, builder, "petclinic", recipe, [b"", b"Franklin", b"NotFound"], seconds=1200)
    assert any(m["name"].startswith("org.springframework.samples.petclinic.owner.OwnerController.processFindForm(")
               and m["covered"] for m in measured["after"]["methods"])


def test_real_named_java_module_survives_continuation(tmp_path):
    from fbv3.continuation import prepare
    source, builder = _project("FBV3_TEST_PICOCLI_SOURCE", "5fcd4415a2cf834a12b4cb1e262a007beaa6b4af")
    recipe = {"build_sh": '''mkdir -p "$OUT/modules/info.picocli" "$OUT/harness"
javac --release 11 -g -d "$OUT/modules/info.picocli" "$SRC/src/main/java/picocli/CommandLine.java" "$SRC/src/main/java9/module-info.java"
javac --release 11 -g --module-path "$OUT/modules" --add-modules info.picocli -d "$OUT/harness" "$HARNESS/fuzz/ModuleFuzzer.java"
''', "target_class": "fuzz.ModuleFuzzer", "harness_path": "fuzz/ModuleFuzzer.java",
        "harness_code": '''package fuzz;
import java.nio.charset.StandardCharsets;
import picocli.CommandLine;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Model.OptionSpec;
public final class ModuleFuzzer {
 public static void fuzzerInitialize() {
  if (!"info.picocli".equals(CommandLine.class.getModule().getName())) throw new AssertionError("named module missing");
 }
 public static void fuzzerTestOneInput(byte[] input) {
  CommandSpec spec = CommandSpec.create().name("module-test");
  spec.addOption(OptionSpec.builder("--number").type(int.class).build());
  try { new CommandLine(spec).setExpandAtFiles(false).parseArgs("--number=" + new String(input, StandardCharsets.UTF_8)); }
  catch (CommandLine.ParameterException expected) { /* public parseArgs contract */ }
 }
}
''', "class_path": ["harness"], "project_classes": ["modules/info.picocli"],
        "source_roots": ["src/main/java"], "instrumentation_includes": ["picocli.**"],
        "jvm_args": ["--module-path={runtime}/modules", "--add-modules=info.picocli"],
        "expected_exceptions": [{"exception": "picocli.CommandLine.ParameterException", "reason": "public invalid-argument rejection",
            "citations": ["src/main/java/picocli/CommandLine.java:1547"]}]}
    root, measured = _run_project(tmp_path, source, builder, "picocli-module", recipe, [b"123", b"invalid"])
    assert any(m["name"].startswith("picocli.CommandLine.parseArgs(") and m["covered"] for m in measured["after"]["methods"])
    assert (root / "lg/jvm/out/address/modules/info.picocli/module-info.class").is_file()
    contracts = json.loads((root / "lg/jvm/exception-contracts.json").read_text())
    assert contracts["catches"][0]["resolved_exception"] == "picocli.CommandLine.ParameterException"
    continued = prepare(root, output=str(tmp_path / "continued"), duration=1, budget=5, no_triage=True)
    assert run(continued, deadline=time.monotonic() + 300)["status"] == "completed"


def test_real_existing_junit_fuzz_test_with_transitive_dependencies(tmp_path):
    selected = os.environ.get("FBV3_TEST_JAZZER_SOURCE")
    builder = os.environ.get("FBV3_TEST_JVM_BUILD_IMAGE")
    if not selected or not builder:
        pytest.skip("set pinned Jazzer v0.30.0 source and a Maven build image")
    source = Path(selected).resolve()
    metadata = git_metadata(source)
    assert metadata["source_commit"] == "dd9416b74d263b56fc848cd782b061baf5f962a6" and not metadata["source_dirty"]
    original = "examples/junit/src/test/java/com/example/ValidFuzzTests.java"
    # A separate dependency descriptor selects the installed Jazzer version;
    # all upstream Java files and its own build descriptors remain untouched.
    build_sh = '''mkdir -p "$OUT/project" "$OUT/harness" "$OUT/deps"
cat > /work/fbv3-dependencies.xml <<'POM'
<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion>
<groupId>org.fuzzingbrain</groupId><artifactId>adapter-dependencies</artifactId><version>1</version>
<dependencies><dependency><groupId>com.code-intelligence</groupId><artifactId>jazzer-junit</artifactId><version>0.30.0</version></dependency>
<dependency><groupId>org.junit.jupiter</groupId><artifactId>junit-jupiter</artifactId><version>5.9.2</version></dependency>
</dependencies></project>
POM
mvn -B -q -f /work/fbv3-dependencies.xml dependency:copy-dependencies -DoutputDirectory="$OUT/deps"
javac --release 11 -g -d "$OUT/project" "$SRC/examples/junit/src/main/java/com/example/Parser.java"
javac --release 11 -g -cp "$OUT/project:$OUT/deps/*:$JAZZER_HOME/jazzer_standalone.jar" -d "$OUT/harness" "$HARNESS/com/example/ValidFuzzTests.java"
'''
    recipe = {"build_sh": build_sh, "target_class": "com.example.ValidFuzzTests",
        "target_method": "noCrashFuzz", "original_harness_path": original,
        "harness_path": "com/example/ValidFuzzTests.java", "harness_code": (source / original).read_text(),
        "class_path": ["project", "harness"], "class_path_dirs": ["deps"],
        "project_classes": ["project"], "source_roots": ["examples/junit/src/main/java"],
        "instrumentation_includes": ["com.example.Parser"]}
    build = tmp_path / "build.json"
    save(build, recipe)
    seeds = tmp_path / "seeds"
    seeds.mkdir()
    (seeds / "ordinary").write_bytes(b"abcdefghij")
    root = tmp_path / "junit"
    task = Task.from_dict({"name": "existing-junit", "project": "jazzer", "language": "jvm",
        "source_dir": str(source), "output": str(root), "resource_profile": "small",
        "stages": ["integrate", "directed"], "jvm": {"image": os.environ.get("FBV3_TEST_JVM_IMAGE", JvmConfig().image),
            "build_image": builder, "initial_build": str(build)},
        "integrate": {"allow_network": True, "max_rounds": 1}, "harness": {"review": False},
        "directed": {"mode": "baseline", "duration_seconds": 1, "corpus_dirs": [str(seeds)]},
        "triage": {"enabled": False}})
    result = run(task, deadline=time.monotonic() + 500)
    assert result["status"] == "completed", result.get("end_reason")
    measured = json.loads((root / "results/jvm.json").read_text())
    assert any(m["name"].startswith("com.example.Parser.parse(") and m["covered"] for m in measured["after"]["methods"])
    assert not result["crashes"]
    assert list((root / "results/jvm/runtime/deps").glob("*.jar"))
    assert json.loads((root / "builds/1/exception-contracts.json").read_text())["catches"] == []
