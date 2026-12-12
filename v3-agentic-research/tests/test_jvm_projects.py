import json
import shutil
import subprocess
from pathlib import Path

import pytest

from fbv3.config import ConfigError
from fbv3.jvm.evidence import source_index, validate_recipe
from fbv3.jvm.launch import launcher, sources
from fbv3.jvm.project import inspect, prompt_inventory


def test_project_inventory_respects_the_operation_deadline_and_stop(tmp_path):
    import time
    from threading import Event
    from fbv3.budget import BudgetExpired
    (tmp_path / "Api.java").write_text("public class Api {}\n")
    with pytest.raises(BudgetExpired):
        inspect(tmp_path, deadline=time.monotonic() - 1)
    stopped = Event()
    stopped.set()
    with pytest.raises(BudgetExpired):
        inspect(tmp_path, stopped=stopped)
    assert inspect(tmp_path, deadline=time.monotonic() + 30)["java_source_files"] == 1


def recipe():
    return {"build_sh": "javac", "target_class": "fuzz.Entry", "harness_path": "fuzz/Entry.java",
            "harness_code": "package fuzz; class Entry {}", "class_path": ["project.jar", "harness"],
            "project_classes": ["project.jar"], "instrumentation_includes": ["org.example.**"]}


def test_project_inventory_does_not_execute_builds_or_follow_outputs(tmp_path):
    (tmp_path / "pom.xml").write_text('<project xmlns="http://maven.apache.org/POM/4.0.0"><packaging>pom</packaging>'
        '<properties><maven.compiler.release>17</maven.compiler.release></properties><modules><module>app</module></modules></project>')
    (tmp_path / "app").mkdir()
    (tmp_path / "app/build.gradle.kts").write_text('java { toolchain { languageVersion = JavaLanguageVersion.of(21) } }\nsourceCompatibility = JavaVersion.VERSION_1_8\ntargetCompatibility = "1.8"')
    (tmp_path / "app/App.java").write_text('class App { public static void main(String[] args) {} @FuzzTest void parse(String s) {} }')
    (tmp_path / "target").mkdir()
    (tmp_path / "target/pom.xml").write_text("broken")
    result = inspect(tmp_path)
    assert result["build_systems"] == ["gradle", "maven"]
    assert result["java_source_files"] == 1 and not result["errors"]
    assert {x["value"] for x in result["jdk_requirements"]} == {"8", "17", "21"}
    assert {x["kind"] for x in result["entry_candidates"]} == {"main", "junit_fuzz"}


def test_project_inventory_finds_kotlin_implementations_and_entry_points(tmp_path):
    (tmp_path / "App.kt").write_text('''@org.springframework.boot.autoconfigure.SpringBootApplication
class App { external fun parse(input: ByteArray): Int }
fun main(args: Array<String>) {}''')
    (tmp_path / "build.gradle.kts").write_text('plugins { kotlin("jvm") version "1.9.25" }')
    (tmp_path / "build").mkdir()
    (tmp_path / "build/Generated.kt").write_text("fun main() {}")
    result = inspect(tmp_path)
    assert result["java_source_files"] == 0
    assert result["jvm_source_files"] == {"java": 0, "kotlin": 1}
    assert result["kotlin_script_files"] == 1
    assert {row["kind"] for row in result["entry_candidates"]} == {"main", "spring"}
    assert result["native_entry_candidates"] == [{"file": "App.kt", "line": 2}]


def test_saved_recipe_keeps_legacy_sources_and_selects_compiled_kotlin(tmp_path):
    from fbv3.jvm.evidence import coverage_xml, recipe_sources
    for name in ("main/org/example/Parser.java", "common/org/example/Parser.kt", "jvm/org/example/Parser.kt"):
        file = tmp_path / name
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text("package org.example")
    xml = tmp_path / "report.xml"
    xml.write_text('''<report><package name="org/example">
      <class name="org/example/ParserKt" sourcefilename="Parser.kt">
        <method name="read" desc="([B)V" line="12"><counter type="METHOD" missed="0" covered="1"/></method>
        <counter type="METHOD" missed="0" covered="1"/></class></package></report>''')
    legacy = recipe_sources(tmp_path, recipe())
    assert legacy == {"Parser.java": ["main/org/example/Parser.java"]}
    selected = {**recipe(), "source_languages": ["java", "kotlin"], "source_roots": ["main", "common", "jvm"]}
    assert not coverage_xml(xml, tmp_path, sources=recipe_sources(tmp_path, selected))["methods"]
    selected["source_excludes"] = ["common/org/example/Parser.kt"]
    measured = coverage_xml(xml, tmp_path, sources=recipe_sources(tmp_path, selected))
    assert measured["counters"]["METHOD"] == {"covered": 1, "total": 1}
    assert measured["methods"][0]["file"] == "jvm/org/example/Parser.kt"
    selected["source_excludes"] = ["common"]
    assert coverage_xml(xml, tmp_path, sources=recipe_sources(tmp_path, selected)) == measured
    selected["source_excludes"] = ["not-present"]
    with pytest.raises(ConfigError, match="source exclusion"):
        recipe_sources(tmp_path, selected)
    selected["source_excludes"] = ["../outside"]
    with pytest.raises(ConfigError, match="relative JVM bundle path"):
        validate_recipe(selected)


@pytest.mark.parametrize("languages", [[], "kotlin", ["kotlin", "kotlin"], ["unknown"], [None]])
def test_recipe_rejects_unsupported_source_language_selection(languages):
    with pytest.raises(ConfigError, match="source_languages"):
        validate_recipe({**recipe(), "source_languages": languages})


def test_project_inventory_records_ant_bazel_and_nested_wrapper_requirements(tmp_path):
    (tmp_path / "build.xml").write_text('<project default="jars"><property name="jdk" value="17"/>'
        '<property name="javac.source" value="${jdk}"/><target name="compile">'
        '<javac source="${javac.source}" target="${jdk}"/></target></project>')
    (tmp_path / "bootstrap.sh").write_text("exit 99")
    (tmp_path / ".bazelversion").write_text("5.3.0\n")
    (tmp_path / "MODULE.bazel").write_text("module(name='library')")
    (tmp_path / ".bazelrc").write_text("build --java_language_version=17 --tool_java_runtime_version=remotejdk_21\n")
    nested = tmp_path / "module/gradle/wrapper"
    nested.mkdir(parents=True)
    (nested / "gradle-wrapper.properties").write_text(r"distributionUrl=https\://services.gradle.org/distributions/gradle-8.14-bin.zip")
    (tmp_path / "module/gradlew").write_text("exit 99")
    result = inspect(tmp_path)
    assert result["build_systems"] == ["ant", "bazel"]
    assert result["wrappers"] == ["bootstrap.sh", "module/gradlew"]
    assert {item["value"] for item in result["jdk_requirements"]} == {"17", "remotejdk_21"}
    assert {item["tool"] for item in result["build_versions"]} == {"bazel", "gradle"}
    assert any(item.get("default_target") == "jars" for item in result["modules"])


def test_project_inventory_resolves_declared_maven_and_gradle_jdks(tmp_path):
    (tmp_path / "gradle").mkdir()
    (tmp_path / "gradle/libs.versions.toml").write_text(
        '[versions]\nminJava = "25"\njava-tooling = "1.2.3"\njdk-version = { strictly = "21" }\n')
    (tmp_path / "gradle/gradle-daemon-jvm.properties").write_text("toolchainVersion=25\n")
    (tmp_path / "pom.xml").write_text('''<project xmlns="http://maven.apache.org/POM/4.0.0">
      <properties><target.jdk>17</target.jdk><maven.compiler.release>${target.jdk}</maven.compiler.release></properties>
      <build><plugins><plugin><artifactId>maven-compiler-plugin</artifactId>
        <configuration><release>${maven.compiler.release}</release></configuration></plugin>
        <plugin><artifactId>maven-enforcer-plugin</artifactId><configuration><rules>
          <requireJavaVersion><version>[${target.jdk},)</version></requireJavaVersion>
        </rules></configuration></plugin></plugins></build></project>''')
    result = inspect(tmp_path)
    requirements = {(row["property"], row["value"]) for row in result["jdk_requirements"]}
    assert {("versions.minJava", "25"), ("versions.jdk-version", "21"),
            ("gradle.daemon.java", "25"), ("maven.compiler.release", "17"),
            ("maven.enforcer.java", "[17,)")} <= requirements
    assert not any("tooling" in key for key, _ in requirements)
    assert not result["errors"]


def test_project_inventory_identifies_real_jni_build_requirements(tmp_path):
    (tmp_path / "CMakeLists.txt").write_text("project(example LANGUAGES C CXX)")
    (tmp_path / "native.c").write_text("#include <jni.h>\n")
    (tmp_path / "Bridge.java").write_text('class Bridge { static { System.loadLibrary("real"); } native int read(byte[] data); }')
    result = inspect(tmp_path)
    assert result["build_systems"] == ["cmake"] and result["native_source_files"] == 1
    assert result["native_source_examples"] == ["native.c"]
    assert len(result["native_entry_candidates"]) == 2


def test_selected_source_roots_resolve_duplicate_modules(tmp_path):
    for module in ("a", "b"):
        p = tmp_path / module / "src/main/java/org/example/Parser.java"
        p.parent.mkdir(parents=True)
        p.write_text("package org.example; class Parser {}")
    assert len(source_index(tmp_path)["Parser.java"]) == 2
    assert source_index(tmp_path, selected=["b/src/main/java"])["Parser.java"] == ["b/src/main/java/org/example/Parser.java"]
    with pytest.raises(ConfigError):
        source_index(tmp_path, selected=["../escape"])


def test_large_project_prompt_prioritizes_existing_fuzz_entries():
    original = {"modules": [{"path": str(i)} for i in range(100)],
        "entry_candidates": [{"kind": "main", "file": str(i)} for i in range(200)] + [{"kind": "jazzer", "file": "Fuzzer.java"}]}
    result = prompt_inventory(original)
    assert result["entry_candidates"][0]["file"] == "Fuzzer.java"
    assert result["omitted"] == {"modules": 20, "entry_candidates": 81}
    assert len(original["entry_candidates"]) == 201
    assert len(prompt_inventory(original, targeted=True)["entry_candidates"]) == 20


@pytest.mark.parametrize("field,value", [
    ("runtime_files", ["../outside"]), ("runtime_files", ["."]), ("source_roots", ["/source"]),
    ("harness_sources", {"fuzz/Entry.java": "replacement"}),
    ("harness_sources", {"bad.txt": "source"}),
    ("jvm_args", ["-Djazzer.hooks=false"]), ("jvm_args", ["-javaagent:other.jar"]),
    ("target_args", [""]),
    ("runtime_env", {"JAZZER_HOOKS": "0"}), ("runtime_env", {"JAVA_HOME": "/another-jdk"}),
    ("runtime_env", {"_JAVA_OPTIONS": "-Xmx9g"}), ("runtime_env", {42: "invalid"}),
    ("native_sanitizers", ["unsupported"]), ("target_method", "test;exit"),
])
def test_extended_recipe_rejects_invalid_contract(field, value):
    with pytest.raises(ConfigError):
        validate_recipe({**recipe(), field: value})


def test_launcher_retains_literal_properties_and_required_vm_limits():
    value = validate_recipe({**recipe(), "jvm_args": ["-Dtest.url=http://localhost:8080", "-Xmx9g"],
        "target_args": ["has space", "literal$(echo no)"], "runtime_env": {"APP_DATA": "{runtime}/data"},
        "runtime_files": ["data"], "workdir_files": ["data"], "runtime_setup_sh": "test -d data",
        "target_method": "parse", "harness_sources": {"fuzz/Helper.java": "package fuzz; class Helper {}"}})
    script = launcher(value, 512, 1)
    assert "http\\://localhost\\:8080" in script
    assert script.index("-Xmx9g") < script.index("-Xmx128m")
    assert "--target_method=parse" in script and 'bash "$here/fbv3-jvm-setup.sh"' in script
    assert set(sources(value)) == {"fuzz/Entry.java", "fuzz/Helper.java"}


def test_explicit_gc_replaces_jazzer_default_without_selecting_two_collectors():
    script = launcher(validate_recipe({**recipe(), "jvm_args": ["-XX:+UseG1GC"]}), 512, 1)
    assert r"-XX\:-UseParallelGC" in script and r"-XX\:+UseG1GC" in script
    assert "UseSerialGC" not in script


@pytest.mark.skipif(not shutil.which("javac"), reason="needs a real JDK")
def test_selected_junit_inventory_includes_initializers_and_callbacks(tmp_path):
    from fbv3.jvm.contracts import INVENTORY_SOURCE, inventory
    tool = tmp_path / "Fbv3CatchInventory.java"
    tool.write_text(INVENTORY_SOURCE)
    source = tmp_path / "Cases.java"
    source.write_text('''class Cases {
 static { initialize(); }
 static void initialize() { try {} catch (IllegalStateException e) {} }
 void selected() { Runnable callback = this::helper; callback.run(); }
 void helper() { try {} catch (IllegalArgumentException e) {} }
 void unrelated() { try {} catch (RuntimeException e) {} }
}''')
    result = subprocess.run(["java", str(tool), str(source), "selected"], capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stderr
    assert {row["exception"] for row in inventory(result.stdout)} == {"IllegalStateException", "IllegalArgumentException"}
