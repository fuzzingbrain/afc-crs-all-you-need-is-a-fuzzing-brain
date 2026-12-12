"""Real Java 25 Lucene coverage against an independent JaCoCo agent."""
from __future__ import annotations
import json,os,time
from pathlib import Path
import pytest
from fbv3.bundles import export_bundle, verify_bundle
from fbv3.config import Task
from fbv3.jvm.evidence import coverage_xml,save,source_index
from fbv3.jvm.runner import run
from fbv3.sandbox import docker
from fbv3.source import git_metadata

pytestmark=pytest.mark.docker
COMMIT="eb7f67efc598ae69cdc795b97bcd04dfe2ff5128"
AGENT_SHA="37ae2f374ad77e85c59c6e5b46565226c3ac3cb460ac19de0bcb844ac2f43e33"

def recipe():
    return {'build_sh':'''mkdir -p "$OUT/build-deps"
curl -fLSs --retry 2 https://repo.maven.apache.org/maven2/org/jacoco/org.jacoco.agent/0.8.16/org.jacoco.agent-0.8.16-runtime.jar -o "$OUT/build-deps/jacocoagent.jar"
printf '%s  %s\\n' ''' + AGENT_SHA + ''' "$OUT/build-deps/jacocoagent.jar" | sha256sum -c -
export JAVA25_HOME="$JAVA_HOME"
./gradlew --no-daemon --max-workers="$FBV3_BUILD_JOBS" -Dorg.gradle.jvmargs=-Xmx1536m :lucene:core:jar
mkdir -p "$OUT/project" "$OUT/harness"
for jar in lucene/core/build/libs/lucene-core-*.jar; do
  case "$jar" in *-sources.jar|*-javadoc.jar|*-tests.jar) continue;; esac
  cp "$jar" "$OUT/project/lucene-core.jar"
done
test -f "$OUT/project/lucene-core.jar"
javac -g -cp "$OUT/project/lucene-core.jar" -d "$OUT/harness" "$HARNESS/fuzz/LuceneFuzzer.java"''',
 'target_class':'fuzz.LuceneFuzzer','harness_path':'fuzz/LuceneFuzzer.java',
 'harness_code':'''package fuzz;
import java.nio.charset.StandardCharsets;
import org.apache.lucene.util.automaton.*;
public final class LuceneFuzzer {
 public static void fuzzerTestOneInput(byte[] input) {
  String value=new String(input,StandardCharsets.UTF_8);
  int split=value.indexOf((char)0);
  String pattern=split<0?value:value.substring(0,split);
  String subject=split<0?"":value.substring(split+1);
  try {
   Automaton a=new RegExp(pattern).toAutomaton();
   new CharacterRunAutomaton(a).run(subject);
  } catch (IllegalArgumentException | TooComplexToDeterminizeException expected) {
   // Publicly documented invalid expression or automaton-complexity rejection.
  }
 }
}''',
 'class_path':['project/lucene-core.jar','harness'],'project_classes':['project/lucene-core.jar'],
 'build_dependencies':['build-deps/jacocoagent.jar'],
 'source_roots':['lucene/core/src/java','lucene/core/src/java25','lucene/core/src/generated'],'instrumentation_includes':['org.apache.lucene.**'],
 'expected_exceptions':[{'exception':'IllegalArgumentException','reason':'invalid regular expressions and unresolved named automata are rejected by the documented public API','citations':['lucene/lucene/core/src/java/org/apache/lucene/util/automaton/RegExp.java:503-536','lucene/lucene/core/src/java/org/apache/lucene/util/automaton/RegExp.java:615-636']},
 {'exception':'TooComplexToDeterminizeException','reason':'the public automaton conversion rejects work beyond its determinization limit','citations':['lucene/lucene/core/src/java/org/apache/lucene/util/automaton/RegExp.java:615-636']} ]}


def test_real_lucene_cumulative_coverage_matches_ordinary_jacoco(tmp_path):
    location=os.environ.get("FBV3_TEST_LUCENE_SOURCE")
    image=os.environ.get("FBV3_TEST_JVM25_IMAGE")
    if not location or not image:
        pytest.skip("set pinned Lucene source and a Java 25 Jazzer image")
    source=Path(location).resolve()
    info=git_metadata(source)
    assert info["source_commit"]==COMMIT and not info["source_dirty"]
    assert docker.image_exists(image)
    seeds=tmp_path/"seeds";seeds.mkdir()
    (seeds/"ordinary").write_bytes(b"(ab|cd)+[0-9]?\0ab42")
    build=tmp_path/"recipe.json";save(build,recipe())
    root=tmp_path/"run"
    task=Task.from_dict({"name":"lucene-jdk25","project":"lucene","language":"jvm",
        "source_dir":str(source),"output":str(root),"resource_profile":"standard",
        "stages":["integrate","directed"],"agents":{"max_sessions":1},
        "integrate":{"allow_network":True,"max_rounds":1,"build_timeout_s":960,"build_memory_mb":4096,"build_cpus":2},
        "jvm":{"image":image,"initial_build":str(build),"max_crashes":2},"harness":{"review":False},
        "directed":{"mode":"baseline","duration_seconds":1,"corpus_dirs":[str(seeds)],
                    "fuzzer_memory_mb":2048,"fuzzer_cpus":1,"rss_limit_mb":1024},
        "triage":{"enabled":False,"replay_attempts":2}})
    assert run(task,deadline=time.monotonic()+1200)["status"]=="completed"
    measured=json.loads((root/"results/jvm.json").read_text())
    names=lambda value:{m["name"] for m in value["methods"] if m["covered"]}
    assert names(measured["before"]) <= names(measured["after"])
    runtime=root/"lg/jvm/out/address"
    (tmp_path/"Reference.java").write_text("""import java.nio.file.*;
public final class Reference {
 public static void main(String[] args) throws Exception {
  fuzz.LuceneFuzzer.fuzzerTestOneInput(new byte[0]);
  try(var paths=Files.list(Path.of(args[0]))) {
   for(Path p:paths.filter(Files::isRegularFile).sorted().toList())
    fuzz.LuceneFuzzer.fuzzerTestOneInput(Files.readAllBytes(p));
  }
 }
}""")
    for phase,corpus in (("before",seeds),("after",root/"shared/fuzz/jvm/1/corpus")):
        out=tmp_path/("reference-"+phase);out.mkdir()
        script="""set -eu
javac -g -cp /out/project/lucene-core.jar:/out/harness -d /work /control/Reference.java
java -ea -Xmx1024m -javaagent:/out/build-deps/jacocoagent.jar=destfile=/work/coverage.exec,includes=org.apache.lucene.* -cp /out/project/lucene-core.jar:/out/harness:/work Reference /corpus
java -jar /opt/jazzer/jacococli.jar report /work/coverage.exec --classfiles /out/project/lucene-core.jar --xml /work/coverage.xml
"""
        proc=docker.run_container(["docker","run","--rm","--network","none",*docker.resource_args(2048,1,256),
            "--user",docker.uid_gid(),"--entrypoint","bash",*docker.bind_mount(runtime,"/out","ro"),
            *docker.bind_mount(corpus,"/corpus","ro"),*docker.bind_mount(tmp_path,"/control","ro"),
            *docker.bind_mount(out,"/work"),"-w","/work",image,"-lc",script],timeout=180)
        (out/"replay.log").write_bytes(proc.stdout+proc.stderr)
        assert proc.returncode==0,(out/"replay.log").read_text(errors="replace")[-3000:]
        reference=coverage_xml(out/"coverage.xml",source,sources=source_index(source,selected=recipe()["source_roots"]))
        save(out/"coverage.json",reference)
        assert reference["counters"]==measured[phase]["counters"]
        assert names(reference)==names(measured[phase])
    assert verify_bundle(export_bundle(root, tmp_path/"lucene-report.tar.gz"))["ok"]
