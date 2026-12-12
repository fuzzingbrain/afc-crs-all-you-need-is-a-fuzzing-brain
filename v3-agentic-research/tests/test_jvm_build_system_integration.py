"""Real Ant and Bazel Java builds, source coverage, and portable evidence."""
import json
import os
import time
from pathlib import Path

import pytest

from fbv3.bundles import export_bundle, verify_bundle
from fbv3.config import JvmConfig, Task
from fbv3.jvm.evidence import save
from fbv3.jvm.runner import run
from fbv3.jvm.toolchain import BUILDER_IMAGE
from fbv3.sandbox import docker
from fbv3.source import git_metadata

pytestmark = pytest.mark.docker
IMAGE = os.environ.get("FBV3_TEST_JVM_IMAGE", JvmConfig().image)
BUILDER = os.environ.get("FBV3_TEST_JAVA_BUILDER_IMAGE", BUILDER_IMAGE)


def project(variable, commit):
    path = os.environ.get(variable)
    if not path:
        pytest.skip("set " + variable + " to its pinned upstream checkout")
    assert docker.image_exists(IMAGE) and docker.image_exists(BUILDER)
    source = Path(path).resolve()
    metadata = git_metadata(source)
    assert metadata["source_commit"] == commit and not metadata["source_dirty"], metadata
    return source


def execute(tmp_path, source, name, recipe, seed, *, network, seconds):
    recipe_path = tmp_path / "recipe.json"
    save(recipe_path, recipe)
    corpus = tmp_path / "seeds"
    corpus.mkdir()
    (corpus / "ordinary").write_bytes(seed)
    root = tmp_path / name
    task = Task.from_dict({"name": name, "project": name, "language": "jvm",
        "source_dir": str(source), "output": str(root), "resource_profile": "standard",
        "agents": {"max_sessions": 1}, "stages": ["integrate", "directed"],
        "integrate": {"allow_network": network, "max_rounds": 1, "build_timeout_s": seconds - 120,
            "build_memory_mb": 4096, "build_cpus": 2},
        "jvm": {"image": IMAGE, "build_image": BUILDER, "initial_build": str(recipe_path), "max_crashes": 1},
        "harness": {"review": False}, "directed": {"mode": "baseline", "duration_seconds": 1,
            "corpus_dirs": [str(corpus)], "fuzzer_memory_mb": 2048, "fuzzer_cpus": 1, "rss_limit_mb": 1024},
        "triage": {"enabled": False, "replay_attempts": 2}})
    result = run(task, deadline=time.monotonic() + seconds)
    assert result["status"] == "completed", result.get("end_reason")
    assert not result["crashes"], result["crashes"]
    measured = json.loads((root / "results/jvm.json").read_text())
    assert measured["after"]["counters"]["METHOD"]["covered"] > 0
    assert verify_bundle(export_bundle(root, tmp_path / (name + ".tar.gz")))["ok"]
    return root, measured


def test_real_ant_build_and_selector_api(tmp_path):
    source = project("FBV3_TEST_ANT_SOURCE", "92fe5ca29625d30b98704806d6379fe9acb001e3")
    recipe = {"build_sh": '''ant -noinput -Ddebug=true jars
mkdir -p "$OUT/project" "$OUT/harness"
cp build/lib/ant.jar "$OUT/project/ant.jar"
javac -g -cp "$OUT/project/ant.jar" -d "$OUT/harness" "$HARNESS/fuzz/AntFuzzer.java"''',
        "target_class": "fuzz.AntFuzzer", "harness_path": "fuzz/AntFuzzer.java",
        "harness_code": '''package fuzz;
import java.nio.charset.StandardCharsets;
import org.apache.tools.ant.types.selectors.SelectorUtils;
public final class AntFuzzer {
 public static void fuzzerTestOneInput(byte[] data) {
  String value=new String(data,StandardCharsets.UTF_8);
  int split=value.indexOf('\\0');
  String pattern=split<0 ? value : value.substring(0,split);
  String path=split<0 ? value : value.substring(split+1);
  SelectorUtils.matchPath(pattern,path,true);
  SelectorUtils.matchPatternStart(pattern,path,false);
 }
}''', "class_path": ["project/ant.jar", "harness"], "project_classes": ["project/ant.jar"],
        "source_roots": ["src/main"], "instrumentation_includes": ["org.apache.tools.ant.**"]}
    root, measured = execute(tmp_path, source, "ant", recipe,
        b"**/*.java\x00src/main/Example.java", network=False, seconds=900)
    assert "ant" in json.loads((root / "results/jvm-project.json").read_text())["build_systems"]
    assert any(row["covered"] and row["name"].startswith("org.apache.tools.ant.types.selectors.SelectorUtils.matchPath(")
               for row in measured["after"]["methods"])


def test_real_bazel_closure_compiler_and_generated_sources(tmp_path):
    source = project("FBV3_TEST_CLOSURE_SOURCE", "6dbacebc05f4de80dbc9d2afd0b3927453df76ea")
    recipe = {"build_sh": '''bazelisk --batch --host_jvm_args=-Xmx1536m --host_jvm_args=-Djavax.net.ssl.trustStore=/etc/ssl/certs/java/cacerts build --jobs="$FBV3_BUILD_JOBS" --local_ram_resources=2048 --local_cpu_resources="$FBV3_BUILD_JOBS" --worker_max_instances=1 --javacopt=-g //:compiler_lib_no_runtime_libs //:compiler_uberjar_deploy.jar
mkdir -p "$OUT/project" "$OUT/harness"
cp bazel-bin/compiler_uberjar_deploy.jar "$OUT/project/compiler.jar"
cp bazel-bin/libcompiler_lib_no_runtime_libs.jar "$OUT/project/compiler-classes.jar"
javac --release 11 -g -cp "$OUT/project/compiler.jar" -d "$OUT/harness" "$HARNESS/fuzz/ClosureFuzzer.java"''',
        "target_class": "fuzz.ClosureFuzzer", "harness_path": "fuzz/ClosureFuzzer.java",
        "harness_code": '''package fuzz;
import java.nio.charset.StandardCharsets;
import com.google.javascript.jscomp.Compiler;
import com.google.javascript.jscomp.CompilerOptions;
import com.google.javascript.jscomp.SourceFile;
public final class ClosureFuzzer {
 public static void fuzzerTestOneInput(byte[] data) {
  Compiler compiler=new Compiler();
  CompilerOptions options=new CompilerOptions();
  options.setLanguageIn(CompilerOptions.LanguageMode.ECMASCRIPT_NEXT);
  compiler.initOptions(options);
  compiler.parse(SourceFile.fromCode("input.js",new String(data,StandardCharsets.UTF_8)));
 }
}''', "class_path": ["project/compiler.jar", "harness"], "project_classes": ["project/compiler-classes.jar"],
        "source_roots": ["src"], "instrumentation_includes": ["com.google.javascript.**"]}
    root, measured = execute(tmp_path, source, "closure", recipe,
        b"function f(x) { return x?.value ?? 42; }\n", network=True, seconds=1200)
    assert "bazel" in json.loads((root / "results/jvm-project.json").read_text())["build_systems"]
    assert any(row["covered"] and row["name"].startswith("com.google.javascript.jscomp.Compiler.parse(")
               for row in measured["after"]["methods"])
