import pytest

from fbv3.config import ConfigError
from fbv3.jvm.evidence import coverage_xml, input_coverage, recipe_sources
from fbv3.jvm.source_map import HEADER_LIMIT, declared_package, validate_mapping


@pytest.mark.parametrize("filename,text,package", [
    ("Flat.java", "/* package wrong; */ @p.Name(value=\"package fake;\") package real.name; class Flat {}", "real/name"),
    ("Flat.java", "\ufeff// package wrong;\npackage real /* name */ . name ;", "real/name"),
    ("Flat.java", "package café.пример; class Flat {}", "café/пример"),
    ("Flat.java", "public class Flat { String text=\"package fake;\"; }", ""),
    ("Flat.java", "// \\u000a package hidden;\nclass Flat {}", "hidden"),
    ("Flat.java", "package \\u0070.example;", "p/example"),
    ("Flat.java", "package \\uuuu0070.\\uD835\\uDC00;", "p/\U0001d400"),
    ("Flat.java", r"// \\u000a package fake;" + "\npackage real;", "real"),
    ("Flat.java", "package real.name", None),
    ("Flat.kt", "/* outer /* package wrong */ still comment */\n@file:JvmName(\"Api\")\npackage real.name\nclass Flat", "real/name"),
    ("Flat.kt", '@file:[Suppress("package wrong") OptIn(Foo::class)]\npackage `when`.name\nclass Flat', "when/name"),
    ("Flat.kts", "#!/usr/bin/env kotlin\n@file:Suppress(\"unused\")\npackage sample\nprintln(1)", "sample"),
    ("Flat.kt", 'val text="package fake"', ""),
    ("Flat.kt", '@file:Suppress("${unsupported}")\npackage real', None),
    ("Flat.kt", "/*" + "x" * HEADER_LIMIT + "*/ package hidden", None),
])
def test_declared_package_reads_only_unambiguous_headers(tmp_path, filename, text, package):
    path = tmp_path / filename
    path.write_text(text)
    assert declared_package(path) == package


def test_declared_package_does_not_decode_unrelated_body_as_utf8(tmp_path):
    path = tmp_path / "Flat.java"
    path.write_bytes(b'package p; class Flat { String text="\xe9"; }')
    assert declared_package(path) == "p"
    path.write_bytes("package p; class Flat {}".encode("utf-16"))
    assert declared_package(path) is None


@pytest.mark.parametrize("text,package,legacy", [
    ("package p.€; class Flat {}", "p/€", None),
    ("package p.‿x; class Flat {}", "p/‿x", None),
    ("package p.a\\u200cb; class Flat {}", "p/ab", None),
    ("package p.a\\u0000b; class Flat {}", "p/ab", None),
    ("// comment\rpackage real.cr; class Flat {}", "real/cr", ""),
    ("// \\u000d package real.escaped; class Flat {}", "real/escaped", ""),
    ("pa\\u0000ckage real.keyword; class Flat {}", "real/keyword", ""),
    ("\u00a0package invalid; class Flat {}", None, "invalid"),
])
def test_package_v2_uses_java_identifier_and_line_rules_without_changing_v1(tmp_path, text, package, legacy):
    path = tmp_path / "Flat.java"
    path.write_text(text, encoding="utf-8")
    assert declared_package(path, mapping="package-v2") == package
    assert declared_package(path, mapping="package-v1") == legacy
    if package is not None:
        assert recipe_sources(tmp_path, {"source_mapping": "package-v2"}).matched(package, "Flat.java") == "Flat.java"
        assert not recipe_sources(tmp_path, {"source_mapping": "package-v1"}).matched(package, "Flat.java")


@pytest.mark.parametrize("padding,tail", [(8189, "package p; class Flat {}"),
    (8191, "/* header */ package p; class Flat {}"), (8187, "\\u0070ackage p; class Flat {}")])
def test_package_header_crossing_read_boundary_is_not_the_unnamed_package(tmp_path, padding, tail):
    path = tmp_path / "Flat.java"
    path.write_text(" " * padding + tail)
    assert declared_package(path) == "p"


@pytest.mark.parametrize("mapping", ["package-v1", "package-v2"])
def test_versioned_package_mapping_preserves_legacy_and_rejects_ambiguity(tmp_path, mapping):
    for name, body in {"common/src/Flat.kt": "package p.q\nclass Flat",
                       "other/src/Flat.kt": "package other\nclass Flat",
                       "java/Entry.java": "package p.q; class Entry {}"}.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body)
    xml = tmp_path / "coverage.xml"
    xml.write_text('''<report><package name="p/q"><class name="p/q/Flat" sourcefilename="Flat.kt">
      <method name="read" desc="()V" line="2"><counter type="METHOD" covered="1" missed="0"/></method>
      <counter type="METHOD" covered="1" missed="0"/></class></package></report>''')
    recipe = {"source_languages": ["java", "kotlin"]}
    assert not coverage_xml(xml, tmp_path, sources=recipe_sources(tmp_path, recipe))["methods"]
    recipe["source_mapping"] = mapping
    measured = coverage_xml(xml, tmp_path, sources=recipe_sources(tmp_path, recipe))
    assert measured["methods"][0]["file"] == "common/src/Flat.kt"
    assert measured["source_mapping"]["selected_files"] == 3
    assert measured["source_mapping"]["mapping"] == mapping
    assert input_coverage(measured)["source_mapping"] == measured["source_mapping"]
    (tmp_path / "other/src/Flat.kt").write_text("package p.q\nclass Flat")
    ambiguous = coverage_xml(xml, tmp_path, sources=recipe_sources(tmp_path, recipe))
    assert not ambiguous["methods"]
    assert ambiguous["source_mapping"]["ambiguous_source_groups"] == 1
    recipe["source_excludes"] = ["other"]
    assert coverage_xml(xml, tmp_path, sources=recipe_sources(tmp_path, recipe))["methods"] == measured["methods"]


def test_package_mapping_reports_uncertain_source_headers(tmp_path):
    (tmp_path / "Uncertain.java").write_text("package \\u007x; class Uncertain {}")
    sources = recipe_sources(tmp_path, {"source_mapping": "package-v1"})
    assert sources.matched("p", "Uncertain.java") == ""
    assert sources.summary()["unresolved_files"] == ["Uncertain.java"]
    assert sources.summary()["unresolved_headers"] == 1
    with pytest.raises(ConfigError, match="source_mapping"):
        validate_mapping("guess")
