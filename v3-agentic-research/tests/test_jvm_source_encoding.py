import json
import os
import time
from pathlib import Path

import pytest

from fbv3.config import ConfigError
from fbv3.jvm.evidence import build_script, recipe_artifacts_match, recipe_sources, save
from fbv3.jvm.project import inspect
from fbv3.jvm.source_encoding import validate


def test_explicit_encoding_preserves_non_ascii_package_and_harness_bytes(tmp_path):
    path = tmp_path / "source/Api.java"
    path.parent.mkdir()
    path.write_bytes("package café; public class Api {}\n".encode("ISO-8859-1"))
    recipe = {"source_mapping": "package-v2", "source_encoding": "ISO-8859-1",
              "harness_encoding": "ISO-8859-1", "harness_path": "Harness.java",
              "harness_code": "// café\nclass Harness {}", "build_sh": "true"}
    index = recipe_sources(path.parent, recipe)
    assert index.matched("café", "Api.java") == "Api.java"
    assert index.summary()["source_encoding"] == "ISO-8859-1"
    assert not recipe_sources(path.parent, {"source_mapping": "package-v2"}).matched("café", "Api.java")
    group = tmp_path / "group"
    (group / "harness").mkdir(parents=True)
    (group / "harness/Harness.java").write_bytes(recipe["harness_code"].encode("ISO-8859-1"))
    (group / "build.sh").write_text(build_script(recipe))
    assert recipe_artifacts_match(group, recipe)
    assert not recipe_artifacts_match(group, {**recipe, "harness_encoding": "UTF-8"})
    for name in ("rot_13", "zlib_codec", "unknown", "UTF-8\nwhoami"):
        with pytest.raises(ConfigError):
            validate(name)


def test_project_inventory_retains_encoding_declarations_and_actual_invalid_utf8(tmp_path):
    (tmp_path / "pom.xml").write_text('<project><properties><charset>ISO-8859-1</charset>'
        '<project.build.sourceEncoding>${charset}</project.build.sourceEncoding></properties></project>')
    (tmp_path / "Api.java").write_bytes(b"// caf\xe9\npublic class Api {}\n")
    value = inspect(tmp_path)
    assert value["source_encoding_requirements"][0]["value"] == "ISO-8859-1"
    assert value["non_utf8_source_prefixes"] == {"count": 1, "examples": ["Api.java"], "prefix_bytes": 2_000_000}


@pytest.mark.docker
def test_real_legacy_commons_lang_encoding_build_coverage_and_export(tmp_path):
    from fbv3.bundles import export_bundle, verify_bundle
    from fbv3.config import JvmConfig, Task
    from fbv3.jvm import exception_contracts
    from fbv3.jvm.java_tools import command
    from fbv3.recovery import recover
    from fbv3.jvm.runner import run
    from fbv3.sandbox import docker
    from fbv3.source import git_metadata
    location = os.environ.get("FBV3_TEST_COMMONS_LANG_26_SOURCE")
    if not location:
        pytest.skip("set an unchanged Commons Lang 2.6 checkout")
    source = Path(location).resolve()
    metadata = git_metadata(source)
    assert metadata["source_commit"] == "0fe6a434f20b45c027badd89bd393dd4085cf1f2" and not metadata["source_dirty"]
    entities = source / "src/main/java/org/apache/commons/lang/Entities.java"
    with pytest.raises(UnicodeDecodeError):
        entities.read_bytes().decode("utf-8")
    image = JvmConfig().image
    requested = {"source_encoding": "ISO-8859-1", "expected_exceptions": [{"exception": "IOException",
        "reason": "underlying writer failure", "citations": ["src/main/java/org/apache/commons/lang/Entities.java:851"]}]}
    (tmp_path / "Fbv3ExceptionContracts.java").write_text(exception_contracts.SOURCE)
    (tmp_path / "requests.tsv").write_text(exception_contracts.requests(requested, source, "commons-lang"))
    for encoding in ("UTF-8", "ISO-8859-1"):
        args = command(["-Dfbv3.sourceEncoding=" + encoding, "/analysis/Fbv3ExceptionContracts.java", "/source", "/analysis/requests.tsv"])
        checked = docker.run_container(["docker", "run", "--rm", "--network", "none", *docker.resource_args(768, 1, 128),
            "--user", docker.uid_gid(), "--entrypoint", args[0], *docker.bind_mount(tmp_path, "/analysis", "ro"),
            *docker.bind_mount(source, "/source", "ro"), image, *args[1:]], timeout=60)
        (tmp_path / (encoding + "-contract.log")).write_bytes(checked.stdout + checked.stderr)
        assert (checked.returncode == 0) == (encoding == "ISO-8859-1")
        if encoding == "ISO-8859-1":
            assert exception_contracts.inventory(checked.stdout.decode()) == {}, "Entities is package-private"
    recipe = {"build_sh": '''mkdir -p "$OUT/project" "$OUT/harness"
javac --release 8 -encoding "$FBV3_JVM_SOURCE_ENCODING" -g -sourcepath "$SRC/src/main/java" -d "$OUT/project" "$SRC/src/main/java/org/apache/commons/lang/StringEscapeUtils.java"
javac --release 8 -encoding "$FBV3_JVM_HARNESS_ENCODING" -g -cp "$OUT/project" -d "$OUT/harness" "$HARNESS/fuzz/HtmlFuzzer.java"''',
        "source_encoding": "ISO-8859-1", "harness_encoding": "ISO-8859-1", "source_mapping": "package-v2",
        "source_roots": ["src/main/java"], "target_class": "fuzz.HtmlFuzzer", "harness_path": "fuzz/HtmlFuzzer.java",
        "harness_code": '''package fuzz;
import java.io.IOException;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import org.apache.commons.lang.StringEscapeUtils;
// Exercise café and the actual public Writer API.
public final class HtmlFuzzer {
 public static void fuzzerTestOneInput(byte[] data) {
  try { StringEscapeUtils.unescapeHtml(new StringWriter(),new String(data,StandardCharsets.UTF_8)); }
  catch(IOException rejected) {}
 }
}''', "class_path": ["project", "harness"], "project_classes": ["project"],
        "instrumentation_includes": ["org.apache.commons.lang.**"], "expected_exceptions": [{"exception": "IOException",
        "reason": "underlying Writer failure", "citations": ["commons-lang/src/main/java/org/apache/commons/lang/StringEscapeUtils.java:556-559"]}]}
    save(tmp_path / "recipe.json", recipe)
    (tmp_path / "seeds").mkdir()
    (tmp_path / "seeds/html").write_bytes(b"&lt;Fran&ccedil;ais&gt;")
    root = tmp_path / "commons-lang"
    task = Task.from_dict({"name": "commons-lang-encoding", "project": "commons-lang", "language": "jvm",
        "source_dir": str(source), "output": str(root), "resource_profile": "small", "agents": {"max_sessions": 1},
        "stages": ["integrate", "directed"], "integrate": {"max_rounds": 1, "build_memory_mb": 1024, "build_cpus": 1},
        "jvm": {"image": image, "initial_build": str(tmp_path / "recipe.json"), "max_crashes": 1},
        "harness": {"review": False}, "directed": {"mode": "baseline", "duration_seconds": 1,
            "corpus_dirs": [str(tmp_path / "seeds")], "fuzzer_memory_mb": 1024, "fuzzer_cpus": 1, "rss_limit_mb": 512},
        "triage": {"enabled": False, "replay_attempts": 2}})
    result = run(task, deadline=time.monotonic() + 300)
    assert result["status"] == "completed", result.get("end_reason")
    measured = json.loads((root / "results/jvm.json").read_text())["after"]
    assert measured["source_mapping"]["source_encoding"] == "ISO-8859-1"
    assert any(row["covered"] and row["name"].startswith("org.apache.commons.lang.Entities.unescape(") for row in measured["methods"])
    proof = json.loads((root / "lg/jvm/exception-contracts.json").read_text())
    assert proof["catches"][0]["resolved_exception"] == "java.io.IOException"
    assert recover(root, refresh_reports=True)["report_repaired"]
    assert verify_bundle(export_bundle(root, tmp_path / "commons-lang-encoding.tar.gz"))["ok"]
