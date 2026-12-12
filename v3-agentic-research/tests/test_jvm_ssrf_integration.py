"""Real Commons Text CVE-2022-42889, with an offline HTTP consequence oracle."""
from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path

import pytest

from fbv3 import replay
from fbv3.config import JvmConfig, Task
from fbv3.jvm.evidence import save
from fbv3.jvm.reproduction import copy_dependencies
from fbv3.jvm.runner import run
from fbv3.reproduction_oracle import configure
from fbv3.sandbox import docker
from fbv3.source import git_metadata
from fbv3.triage import prepare_reproducer_bundle, run_reproducer, write_reproducer_sources

pytestmark = pytest.mark.docker
IMAGE = os.environ.get("FBV3_TEST_JVM_IMAGE", JvmConfig().image)
COMMITS = ("cb85bed468e99d34b88d0c81fe20eb3b1615660e", "9397c1cdce7e78ffb3f53267d47c857d54c45d1c")
DEPS = {"3.11": "4ee380259c068d1dbe9e84ab52186f2acd65de067ec09beff731fca1697fdb16",
        "3.12.0": "d919d904486c037f8d193412da0c92e22a9fa24230b9d67a57855c5c31c7e94e"}
REQUEST_PATH = "/fbv3-cve-2022-42889"
INPUT = ("${url:UTF-8:http://127.0.0.1:18080" + REQUEST_PATH + "}").encode()
HARNESS = """package fuzz;
import java.nio.charset.StandardCharsets;
import org.apache.commons.text.StringSubstitutor;
public final class TextFuzzer {
 public static void fuzzerTestOneInput(byte[] input) {
  try { StringSubstitutor.createInterpolator().replace(new String(input, StandardCharsets.UTF_8)); }
  catch (IllegalArgumentException expected) { /* documented invalid lookup rejection */ }
 }
}"""


@pytest.fixture(scope="module")
def sources():
    paths = [os.environ.get(key) for key in ("FBV3_TEST_COMMONS_TEXT_SOURCE", "FBV3_TEST_COMMONS_TEXT_FIXED_SOURCE")]
    if not all(paths):
        pytest.skip("set both pinned Commons Text checkout paths")
    assert docker.image_exists(IMAGE), IMAGE
    result = tuple(Path(path).resolve() for path in paths)
    for path, commit in zip(result, COMMITS):
        info = git_metadata(path)
        assert info["source_commit"] == commit and not info["source_dirty"], info
    return result


def recipe(version):
    dependency = "deps/commons-lang3-" + version + ".jar"
    downloads = "\n".join(
        'curl -fLSs --retry 2 https://repo.maven.apache.org/maven2/org/apache/commons/commons-lang3/'
        + ver + '/commons-lang3-' + ver + '.jar -o "$OUT/deps/commons-lang3-' + ver + '.jar"\n'
        + "printf '%s  %s\\n' " + digest + ' "$OUT/deps/commons-lang3-' + ver + '.jar" | sha256sum -c -'
        for ver, digest in DEPS.items())
    return {"build_sh": 'mkdir -p "$OUT/project" "$OUT/harness" "$OUT/deps"\n' + downloads + '\n'
        + 'find "$SRC/src/main/java" -name "*.java" -print > "$OUT/sources.list"\n'
        + 'javac --release 8 -encoding ISO-8859-1 -g -cp "$OUT/' + dependency
        + '" -d "$OUT/project" @"$OUT/sources.list"\n'
        + 'javac -g -cp "$OUT/project:$OUT/' + dependency
        + '" -d "$OUT/harness" "$HARNESS/fuzz/TextFuzzer.java"',
        "target_class": "fuzz.TextFuzzer", "harness_path": "fuzz/TextFuzzer.java", "harness_code": HARNESS,
        "class_path": ["project", "harness", dependency],
        "build_dependencies": ["deps/commons-lang3-" + ver + ".jar" for ver in DEPS],
        "project_classes": ["project"], "instrumentation_includes": ["org.apache.commons.text.**"],
        "expected_exceptions": [{"exception": "IllegalArgumentException", "reason": "public replacement rejects invalid lookups",
            "citations": ["commons-text/src/main/java/org/apache/commons/text/StringSubstitutor.java:803-818"]}]}


def test_real_text_lookup_sends_http_request_and_fixed_defaults_do_not(sources, tmp_path):
    seeds = tmp_path / "seeds"
    seeds.mkdir()
    trigger = seeds / "url-lookup"
    trigger.write_bytes(INPUT)
    sha = hashlib.sha256(INPUT).hexdigest()
    for source, version, dependency in zip(sources, ("1.9", "1.10.0"), DEPS):
        root = tmp_path / version
        build = tmp_path / ("recipe-" + version + ".json")
        save(build, recipe(dependency))
        task = Task.from_dict({"name": "commons-text-" + version, "project": "commons-text", "language": "jvm",
            "source_dir": str(source), "output": str(root), "resource_profile": "small",
            "stages": ["integrate", "directed"], "integrate": {"allow_network": True},
            "jvm": {"image": IMAGE, "initial_build": str(build), "max_crashes": 1},
            "harness": {"review": False}, "directed": {"mode": "baseline", "duration_seconds": 1,
                "corpus_dirs": [str(seeds)]}, "triage": {"enabled": False, "replay_attempts": 2}})
        assert run(task, deadline=time.monotonic() + 480)["status"] == "completed"
        measured = json.loads((root / "results/jvm.json").read_text())
        assert measured["after"]["counters"]["METHOD"]["covered"] > 0
        matching = [row for row in measured["findings"] if row["input_sha256"] == sha
                    and row["fault"]["class"] == "com.code_intelligence.jazzer.api.FuzzerSecurityIssueMedium"]
        assert bool(matching) == (version == "1.9")
        if matching:
            assert matching[0]["stable_replay"]
            fid = "jvm-" + matching[0]["fault"]["signature_short"]
    expected = replay.saved_fault(tmp_path / "1.9/results/findings" / fid)
    app = tmp_path / "production"
    write_reproducer_sources(app, """mkdir -p "$FBV3_OUTPUT/classes"
python3 "$FBV3_BUNDLE/select_dependency.py" "$FBV3_SOURCE/pom.xml" > "$FBV3_OUTPUT/dependency"
dep="$(cat "$FBV3_OUTPUT/dependency")"
find "$FBV3_SOURCE/src/main/java" -name '*.java' -print > "$FBV3_OUTPUT/sources.list"
javac --release 8 -encoding ISO-8859-1 -g -cp "$FBV3_BUNDLE/dependencies/deps/commons-lang3-$dep.jar" -d "$FBV3_OUTPUT/classes" @"$FBV3_OUTPUT/sources.list"
javac -g -cp "$FBV3_OUTPUT/classes" -d "$FBV3_OUTPUT/classes" "$FBV3_BUNDLE/App.java" """,
        """dep="$(cat "$FBV3_OUTPUT/dependency")"
exec java -Xmx256m -cp "$FBV3_OUTPUT/classes:$FBV3_BUNDLE/dependencies/deps/commons-lang3-$dep.jar" App "$FBV3_INPUT" """,
        {"select_dependency.py": """import sys,xml.etree.ElementTree as E
ns={'m':'http://maven.apache.org/POM/4.0.0'}
root=E.parse(sys.argv[1]).getroot()
versions=[d.findtext('m:version',namespaces=ns) for d in root.findall('m:dependencies/m:dependency',ns) if d.findtext('m:artifactId',namespaces=ns)=='commons-lang3']
assert len(versions)==1 and versions[0] in ('3.11','3.12.0')
print(versions[0])
""", "App.java": """import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import org.apache.commons.text.StringSubstitutor;
public final class App {
 public static void main(String[] args) throws Exception {
  System.out.println(StringSubstitutor.createInterpolator().replace(Files.readString(Path.of(args[0]),StandardCharsets.UTF_8)));
 }
}"""})
    group = tmp_path / "1.9/lg/jvm"
    runtime = json.loads((group / "jvm-runtime.json").read_text())
    copied = copy_dependencies(app, group / "out/address", runtime,
                               ["deps/commons-lang3-" + ver + ".jar" for ver in DEPS])
    assert copied["files"] == {"deps/commons-lang3-" + ver + ".jar": digest for ver, digest in DEPS.items()}
    configure(app, trigger, expected, {"kind": "http_request", "port": 18080, "method": "GET", "path": REQUEST_PATH})
    assert prepare_reproducer_bundle(app, trigger)
    for source, version in zip(sources, ("1.9", "1.10.0")):
        for attempt in range(2):
            result = run_reproducer(image=runtime["image"], source=source, artifact=trigger, bundle=app,
                out=tmp_path / f"ordinary-{version}-{attempt}", expected=expected,
                timeout_s=120, memory_mb=1024, cpus=1)
            assert result["phase"] == "run" and not result["incomplete_reason"]
            assert result["matched"] == (version == "1.9")
            assert result["production_oracle"]["matched"] == result["matched"]
            assert result["exit_code"] == 0 and not result["crash_class"]
