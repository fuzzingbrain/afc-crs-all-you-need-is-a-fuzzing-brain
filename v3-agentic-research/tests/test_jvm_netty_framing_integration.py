"""An upstream Netty HTTP framing defect through its real channel pipeline."""
import base64
import hashlib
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
COMMITS = ("6416031822ea659beb0a684b16f15680b9282c78", "047be555991da782e37ede6bfcbad5d61ceec294")
INPUT = b"GET /__fbv3_inner__ HTTP/1.1\r\nHost: localhost\r\n\r\n"
PROPERTY = "rejected_http_request_body"
HARNESS = '''package fuzz;
import io.netty.buffer.Unpooled;
import io.netty.channel.embedded.EmbeddedChannel;
import io.netty.handler.codec.http.*;
import io.netty.util.ReferenceCountUtil;
import java.nio.charset.StandardCharsets;
import fbv3.api.PropertyChecks;
public final class HttpFramingFuzzer {
 public static void fuzzerTestOneInput(byte[] body) {
  byte[] header=("POST /outer HTTP/1.1\\r\\nHost: localhost\\r\\nExpect: 100-continue\\r\\nContent-Length: "
    +body.length+"\\r\\n\\r\\n").getBytes(StandardCharsets.US_ASCII);
  EmbeddedChannel channel=new EmbeddedChannel(new HttpServerCodec(),new HttpObjectAggregator(8));
  StringBuilder accepted=new StringBuilder();
  try {
   channel.writeInbound(Unpooled.wrappedBuffer(header,body));
   Object message;
   while((message=channel.readInbound())!=null) {
    try { if(message instanceof HttpRequest) accepted.append(((HttpRequest)message).uri()).append('\\n'); }
    finally { ReferenceCountUtil.release(message); }
   }
  } finally { channel.finishAndReleaseAll(); }
  PropertyChecks.check("rejected_http_request_body",accepted.toString());
 }
}'''


def recipe():
    return {"build_sh": '''mkdir -p "$OUT/project" "$OUT/harness" "$OUT/lib"
bash ./mvnw -B -q -Pfast -pl codec-http -Dmaven.test.skip=true -Dmaven.javadoc.skip=true compile dependency:copy-dependencies -DincludeScope=runtime -DoutputDirectory="$OUT/lib"
cp -a codec-http/target/classes/. "$OUT/project/"
javac --release 8 -g -cp "$OUT/project:$OUT/lib/*:$FBV3_PROPERTY_CLASSPATH" -d "$OUT/harness" "$HARNESS/fuzz/HttpFramingFuzzer.java"
''', "target_class": "fuzz.HttpFramingFuzzer", "harness_path": "fuzz/HttpFramingFuzzer.java",
        "harness_code": HARNESS, "class_path": ["project", "harness"], "class_path_dirs": ["lib"],
        "project_classes": ["project"], "source_roots": ["codec-http/src/main/java"],
        "instrumentation_includes": ["io.netty.handler.codec.http.**"],
        "semantic_properties": [{"id": PROPERTY,
            "description": "The default HTTP aggregator discards an oversized rejected Expect request body. A URI present only in that already-buffered Content-Length body must not become an accepted request URI.",
            "citations": ["netty/codec-http/src/main/java/io/netty/handler/codec/http/HttpObjectAggregator.java:110-128"],
            "check": {"kind": "forbidden_bytes", "value_base64": base64.b64encode(b"/__fbv3_inner__").decode(),
                      "ascii_case_insensitive": False}}]}


def test_real_netty_expect_body_cannot_become_a_second_request(tmp_path):
    locations = [os.environ.get(key) for key in ("FBV3_TEST_NETTY_FRAMING_SOURCE", "FBV3_TEST_NETTY_FRAMING_FIXED_SOURCE")]
    builder = os.environ.get("FBV3_TEST_NETTY_BUILDER", BUILDER_IMAGE)
    if not all(locations) or not docker.image_exists(builder):
        pytest.skip("set unchanged Netty 4.2.21.Final/4.2.22.Final checkouts and the Java builder")
    sources = [Path(value).resolve() for value in locations]
    for source, commit in zip(sources, COMMITS):
        metadata = git_metadata(source)
        assert metadata["source_commit"] == commit and not metadata["source_dirty"]
    save(tmp_path / "recipe.json", recipe())
    seeds = tmp_path / "seeds"
    seeds.mkdir()
    (seeds / "original-body").write_bytes(INPUT)
    (seeds / "ordinary").write_bytes(b"ordinary")
    controls = []
    for source, version in zip(sources, ("4.2.21", "4.2.22")):
        root = tmp_path / version
        task = Task.from_dict({"name": "netty-expect-" + version, "project": "netty", "language": "jvm",
            "source_dir": str(source), "output": str(root), "resource_profile": "standard",
            "stages": ["integrate", "directed"], "agents": {"max_sessions": 1},
            "integrate": {"allow_network": True, "max_rounds": 1, "build_memory_mb": 4096, "build_cpus": 2},
            "jvm": {"image": os.environ.get("FBV3_TEST_UNSAFE_IMAGE", JvmConfig().image), "build_image": builder,
                    "initial_build": str(tmp_path / "recipe.json"), "max_crashes": 5},
            "harness": {"review": False}, "directed": {"mode": "baseline", "duration_seconds": 1,
                "corpus_dirs": [str(seeds)], "fuzzer_memory_mb": 2048, "fuzzer_cpus": 1, "rss_limit_mb": 1024},
            "triage": {"enabled": False, "replay_attempts": 2}})
        result = run(task, deadline=time.monotonic() + 1200)
        assert result["status"] == "completed", result.get("end_reason")
        measured = json.loads((root / "results/jvm.json").read_text())
        assert measured["after"]["counters"]["METHOD"]["covered"] > 0
        matched = [row for row in measured["findings"] if row["input_sha256"] == hashlib.sha256(INPUT).hexdigest()
                   and (row.get("fault") or {}).get("class") == "jvm-property:" + PROPERTY]
        assert bool(matched) == (version == "4.2.21")
        if matched:
            assert matched[0]["stable_replay"]
        archive = export_bundle(root, tmp_path / ("netty-" + version + ".tar.gz"))
        controls.append({"version": version, "source": result["source"], "status": result["status"],
                         "findings": matched, "coverage": measured["after"]["counters"],
                         "archive": verify_bundle(archive)})
    save(tmp_path / "control.json", {"advisory": "https://github.com/netty/netty/security/advisories/GHSA-q5q7-jv2r-2vfm",
        "input_sha256": hashlib.sha256(INPUT).hexdigest(), "controls": controls})


def test_real_netty_framing_reproducer_rebuilds_unchanged_source_offline(tmp_path):
    from fbv3 import replay
    from fbv3.jvm.reproduction import copy_dependencies, dependency_inventory
    from fbv3.reproduction_oracle import configure
    from fbv3.triage import prepare_reproducer_bundle, run_reproducer, write_reproducer_sources
    selected = os.environ.get("FBV3_TEST_NETTY_FRAMING_REPORT")
    if not selected:
        pytest.skip("set the completed Netty source-build defect/fix control")
    previous = Path(selected).resolve()
    finding = next(path.parent for path in (previous / "4.2.21/results/findings").glob("*/crash.json")
                   if json.loads(path.read_text())["crash_class"] == "jvm-property:" + PROPERTY)
    expected = replay.saved_fault(finding)
    trigger = finding / "crash_input.bin"
    assert trigger.read_bytes() == INPUT
    program = '''import io.netty.buffer.Unpooled;
import io.netty.channel.embedded.EmbeddedChannel;
import io.netty.handler.codec.http.*;
import io.netty.util.ReferenceCountUtil;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;
public final class App {
 public static void main(String[] args) throws Exception {
  byte[] body=Files.readAllBytes(Paths.get(args[0]));
  String headers="POST /outer HTTP/1.1\\r\\nHost: localhost\\r\\nExpect: 100-continue\\r\\nContent-Length: "+body.length+"\\r\\n\\r\\n";
  EmbeddedChannel channel=new EmbeddedChannel(new HttpServerCodec(),new HttpObjectAggregator(8));
  StringBuilder accepted=new StringBuilder();
  try {
   channel.writeInbound(Unpooled.wrappedBuffer(headers.getBytes(StandardCharsets.US_ASCII),body));
   Object value;
   while((value=channel.readInbound())!=null) {
    try { if(value instanceof HttpRequest) accepted.append(((HttpRequest)value).uri()).append('\\n'); }
    finally { ReferenceCountUtil.release(value); }
   }
  } finally { channel.finishAndReleaseAll(); }
  Files.write(Paths.get(args[1]),accepted.toString().getBytes(StandardCharsets.US_ASCII));
 }
}'''
    controls = []
    for version, commit in zip(("4.2.21", "4.2.22"), COMMITS):
        root = previous / version
        source = root / "source"
        assert git_metadata(source)["source_commit"] == commit and not git_metadata(source)["source_dirty"]
        runtime = json.loads((root / "lg/jvm/jvm-runtime.json").read_text())
        output = root / "lg/jvm/out/address"
        app = finding / "reproducer" if version == "4.2.21" else tmp_path / "fixed-reproducer"
        write_reproducer_sources(app, '''mkdir -p "$FBV3_OUTPUT/classes"
find "$FBV3_SOURCE/codec-http/src/main/java" -name '*.java' -print > "$FBV3_OUTPUT/sources.list"
javac --release 8 -g -cp "$FBV3_BUNDLE/dependencies/lib/*" -d "$FBV3_OUTPUT/classes" @"$FBV3_OUTPUT/sources.list"
javac --release 8 -g -cp "$FBV3_OUTPUT/classes:$FBV3_BUNDLE/dependencies/lib/*" -d "$FBV3_OUTPUT/classes" "$FBV3_BUNDLE/App.java"''',
            'exec java -Xmx512m -cp "$FBV3_OUTPUT/classes:$FBV3_BUNDLE/dependencies/lib/*" App "$FBV3_INPUT" "$FBV3_OUTPUT/result.bin"',
            {"App.java": program})
        inventory = dependency_inventory(output, runtime)
        copy_dependencies(app, output, runtime, list(inventory))
        configure(app, trigger, expected, {"kind": "property_output", "property_id": PROPERTY,
            "path": "result.bin", "sha256": hashlib.sha256(b"/__fbv3_inner__\n").hexdigest()})
        assert prepare_reproducer_bundle(app, trigger)
        observations = []
        for attempt in range(2):
            result = run_reproducer(image=runtime["image"], source=source, artifact=trigger, bundle=app,
                out=tmp_path / f"ordinary-{version}-{attempt}", expected=expected,
                timeout_s=180, memory_mb=2048, cpus=1)
            assert result["phase"] == "run" and not result["incomplete_reason"], result
            assert result["exit_code"] == 0 and result["matched"] == (version == "4.2.21"), result
            assert result["production_oracle"]["property_violated"] == (version == "4.2.21")
            observations.append(result)
        controls.append({"version": version, "source_commit": commit, "image": runtime["image"],
                         "dependencies": inventory, "ordinary_java": observations})
    archive = export_bundle(previous / "4.2.21", tmp_path / "netty-production.tar.gz")
    checked = verify_bundle(archive)
    exported = replay.replay_report(archive, finding_id=finding.name, timeout_s=180,
                                    output=tmp_path / "exported-production")
    assert exported["matched"] and exported["exit_code"] == 0
    save(tmp_path / "control.json", {"controls": controls, "archive": checked, "exported_replay": exported})
