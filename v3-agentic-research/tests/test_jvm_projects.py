import pytest

from fbv3.common.config import ConfigError
from fbv3.core.jvm.evidence import source_index, validate_recipe
from fbv3.core.jvm.launch import launcher


def recipe():
    return {"build_sh": "javac", "target_class": "fuzz.Entry", "harness_path": "fuzz/Entry.java",
            "harness_code": "package fuzz; class Entry {}", "class_path": ["project.jar", "harness"],
            "project_classes": ["project.jar"], "instrumentation_includes": ["org.example.**"], "source_languages": ["java", "kotlin"]}


def test_a_recipe_selects_the_compiled_kotlin_source(tmp_path):
    from fbv3.core.jvm.evidence import coverage_xml, recipe_sources
    for name in ("main/org/example/Parser.java", "common/org/example/Parser.kt", "jvm/org/example/Parser.kt"):
        file = tmp_path / name
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text("package org.example")
    xml = tmp_path / "report.xml"
    xml.write_text('''<report><package name="org/example">
      <class name="org/example/ParserKt" sourcefilename="Parser.kt">
        <method name="read" desc="([B)V" line="12"><counter type="METHOD" missed="0" covered="1"/></method>
        <counter type="METHOD" missed="0" covered="1"/></class></package></report>''')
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


def test_selected_source_roots_resolve_duplicate_modules(tmp_path):
    for module in ("a", "b"):
        p = tmp_path / module / "src/main/java/org/example/Parser.java"
        p.parent.mkdir(parents=True)
        p.write_text("package org.example; class Parser {}")
    assert len(source_index(tmp_path)["Parser.java"]) == 2
    assert source_index(tmp_path, selected=["b/src/main/java"])["Parser.java"] == ["b/src/main/java/org/example/Parser.java"]
    with pytest.raises(ConfigError):
        source_index(tmp_path, selected=["../escape"])


@pytest.mark.parametrize("field,value", [
    ("runtime_files", ["../outside"]), ("runtime_files", ["."]), ("source_roots", ["/source"]),
    ("jvm_args", ["-Djazzer.hooks=false"]), ("jvm_args", ["-javaagent:other.jar"]),
    ("runtime_env", {"JAZZER_HOOKS": "0"}), ("runtime_env", {"JAVA_HOME": "/another-jdk"}),
    ("runtime_env", {"_JAVA_OPTIONS": "-Xmx9g"}), ("runtime_env", {42: "invalid"}),
    ("native_sanitizers", ["unsupported"]),
])
def test_extended_recipe_rejects_invalid_contract(field, value):
    with pytest.raises(ConfigError):
        validate_recipe({**recipe(), field: value})


def test_launcher_retains_literal_properties_and_required_vm_limits():
    value = validate_recipe({**recipe(), "jvm_args": ["-Dtest.url=http://localhost:8080", "-Xmx9g"],
        "runtime_env": {"APP_DATA": "{runtime}/data"},
        "runtime_files": ["data"], "workdir_files": ["data"], "runtime_setup_sh": "test -d data"})
    script = launcher(value, "fuzz_parse", 512, 1)
    assert "http\\://localhost\\:8080" in script
    assert script.index("-Xmx9g") < script.index("-Xmx128m")
    assert 'bash "$here/fuzz_parse-setup.sh"' in script


def test_explicit_gc_replaces_jazzer_default_without_selecting_two_collectors():
    script = launcher(validate_recipe({**recipe(), "jvm_args": ["-XX:+UseG1GC"]}), "fuzz_parse", 512, 1)
    assert r"-XX\:-UseParallelGC" in script and r"-XX\:+UseG1GC" in script
    assert "UseSerialGC" not in script
