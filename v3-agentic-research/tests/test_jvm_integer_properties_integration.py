"""Check genuine numeric accessors from an unchanged retained Netty runtime."""
import hashlib
import json
import os
import struct
from pathlib import Path

import pytest

from fbv3.jvm.evidence import bundle_manifest, digest, save
from fbv3.jvm.java_tools import command
from fbv3.jvm.launch import resolve_class_path
from fbv3.jvm.properties import api_source, implementation_sha256, matches, validate_contracts
from fbv3.sandbox import docker

pytestmark = pytest.mark.docker


def test_real_netty_numeric_results_match_documented_aggregation_contract(tmp_path):
    selected = os.environ.get("FBV3_TEST_JVM_INTEGER_PROPERTY_RUN")
    if not selected:
        pytest.skip("set a retained unchanged Netty HTTP runtime")
    root = Path(selected).resolve()
    metadata = json.loads((root / "results/source.json").read_text())
    assert metadata["source_commit"] == "6416031822ea659beb0a684b16f15680b9282c78" and not metadata["source_dirty"]
    runtime = json.loads((root / "lg/jvm/jvm-runtime.json").read_text())
    original = root / "lg/jvm/out/address"
    assert bundle_manifest(original) == runtime["files"]
    items = [{"id": "aggregated_length", "description": "Delivered full request content respects configured maximum 8",
        "citations": ["netty/codec-http/src/main/java/io/netty/handler/codec/http/HttpObjectAggregator.java:109-115"],
        "check": {"kind": "integer_range", "minimum": 0, "maximum": 8}},
        {"id": "aggregation_status", "description": "The documented aggregator emits only its listed response statuses",
        "citations": ["netty/codec-http/src/main/java/io/netty/handler/codec/http/HttpObjectAggregator.java:60-78"],
        "check": {"kind": "allowed_integers", "values": [100, 413, 417]}}]
    recipe = {"semantic_properties": items}
    assert validate_contracts(recipe, root / "source", "netty") == items
    code = api_source(recipe)
    (tmp_path / "PropertyChecks.java").write_text(code)
    (tmp_path / "Main.java").write_text('''import java.io.*;
import java.nio.file.*;
import io.netty.buffer.Unpooled;
import io.netty.channel.embedded.EmbeddedChannel;
import io.netty.handler.codec.PrematureChannelClosureException;
import io.netty.handler.codec.http.*;
import io.netty.util.ReferenceCountUtil;
import fbv3.api.PropertyChecks;
public final class Main {
 private static void retain(String path,long value) throws Exception {
  try(DataOutputStream stream=new DataOutputStream(new FileOutputStream(path))){stream.writeLong(value);}
 }
 public static void main(String[] args) throws Exception {
  EmbeddedChannel channel=new EmbeddedChannel(new HttpRequestDecoder(),new HttpObjectAggregator(8));
  try {
   channel.writeInbound(Unpooled.wrappedBuffer(Files.readAllBytes(Paths.get(args[0]))));
   Object message;int count=0;
   while((message=channel.readInbound())!=null) {
    try {if(message instanceof FullHttpRequest){
     long actual=((FullHttpRequest)message).content().readableBytes();
     PropertyChecks.check("aggregated_length",actual);retain(args[1]+"/length-"+(count++)+".bin",actual);
    }}finally{ReferenceCountUtil.release(message);}
   }
   count=0;
   while((message=channel.readOutbound())!=null) {
    try {if(message instanceof HttpResponse){
     long actual=((HttpResponse)message).status().code();
     PropertyChecks.check("aggregation_status",actual);retain(args[1]+"/status-"+(count++)+".bin",actual);
    }}finally{ReferenceCountUtil.release(message);}
   }
  } finally {
   try {channel.finishAndReleaseAll();}
   catch(PrematureChannelClosureException documentedClose){System.err.println(documentedClose.getClass().getName());}
  }
 }
}''')
    paths = resolve_class_path({**runtime["recipe"], "semantic_properties": []}, original)
    classpath = ":".join(["/control/classes", *("/target/" + p for p in paths)])
    def invoke(args):
        return docker.run_container(["docker", "run", "--rm", "--network", "none", *docker.resource_args(1024, 1, 128),
            "--user", docker.uid_gid(), "--entrypoint", args[0], *docker.bind_mount(original, "/target", "ro"),
            *docker.bind_mount(tmp_path, "/control"), runtime["image"], *args[1:]], timeout=90)
    built = invoke(command(["--release", "8", "-g", "-cp", classpath, "-d", "/control/classes",
                            "/control/PropertyChecks.java", "/control/Main.java"], tool="javac"))
    assert built.returncode == 0, built.stderr.decode(errors="replace")
    cases = [("ordinary", b"POST /ordinary HTTP/1.1\r\nHost: localhost\r\nContent-Length: 3\r\n\r\nabc", [3], []),
             ("continue", b"POST /ordinary HTTP/1.1\r\nHost: localhost\r\nExpect: 100-continue\r\nContent-Length: 3\r\n\r\nabc", [3], [100]),
             ("oversized", b"POST /ordinary HTTP/1.1\r\nHost: localhost\r\nExpect: 100-continue\r\nContent-Length: 9\r\n\r\nabcdefghi", [], [413]),
             ("unsupported", b"POST /ordinary HTTP/1.1\r\nHost: localhost\r\nExpect: unsupported\r\nContent-Length: 0\r\n\r\n", [], [417])]
    records = []
    for name, data, lengths, statuses in cases:
        directory = tmp_path / name; directory.mkdir(); (directory / "input").write_bytes(data)
        result = invoke(["java", "-Xmx256m", "-XX:ActiveProcessorCount=1", "-cp", classpath,
                         "Main", "/control/" + name + "/input", "/control/" + name])
        (directory / "execution.log").write_bytes(result.stdout + result.stderr)
        assert result.returncode == 0, (result.stdout + result.stderr).decode(errors="replace")
        actual = {}
        for prefix, wanted, item in (("length", lengths, items[0]), ("status", statuses, items[1])):
            files = sorted(directory.glob(prefix + "-*.bin"))
            values = [struct.unpack(">q", p.read_bytes())[0] for p in files]
            assert values == wanted
            assert all(not matches(item["check"], p.read_bytes()) for p in files)
            actual[prefix] = [{"value": value, "sha256": digest(p)} for p, value in zip(files, values)]
        records.append({"case": name, "input_sha256": digest(directory / "input"),
                        "execution_sha256": digest(directory / "execution.log"), **actual})
    assert bundle_manifest(original) == runtime["files"]
    save(tmp_path / "control.json", {"classification": "actual public-API numeric-output acceptance; no target defect claim",
        "source": metadata, "runtime_sha256": hashlib.sha256(json.dumps(runtime, sort_keys=True).encode()).hexdigest(),
        "implementation_sha256": implementation_sha256(), "property_source_sha256": digest(tmp_path / "PropertyChecks.java"),
        "observer_source_sha256": digest(tmp_path / "Main.java"), "checks": items, "cases": records})
