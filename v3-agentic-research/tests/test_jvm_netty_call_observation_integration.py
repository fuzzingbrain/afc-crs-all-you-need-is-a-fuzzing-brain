"""Observe the actual Netty defect/fix path without changing its behavior."""
import os
from pathlib import Path

import pytest

from fbv3.jvm.evidence import save
from test_jvm_constructor_trace_integration import control
from test_jvm_netty_framing_integration import COMMITS, INPUT

pytestmark = pytest.mark.docker
METHOD = ("io.netty.handler.codec.http.DefaultHttpRequest.<init>("
          "Lio/netty/handler/codec/http/HttpVersion;Lio/netty/handler/codec/http/HttpMethod;"
          "Ljava/lang/String;Lio/netty/handler/codec/http/HttpHeaders;Z)V")
HARNESS = '''package fuzz;
import io.netty.buffer.Unpooled;
import io.netty.channel.embedded.EmbeddedChannel;
import io.netty.handler.codec.http.*;
import io.netty.util.ReferenceCountUtil;
import java.nio.charset.StandardCharsets;
public final class ConstructorArguments {
 public static void fuzzerTestOneInput(byte[] body) {
  byte[] headers=("POST /outer HTTP/1.1\\r\\nHost: localhost\\r\\nExpect: 100-continue\\r\\nContent-Length: "
    +body.length+"\\r\\n\\r\\n").getBytes(StandardCharsets.US_ASCII);
  EmbeddedChannel channel=new EmbeddedChannel(new HttpServerCodec(),new HttpObjectAggregator(8));
  StringBuilder accepted=new StringBuilder();
  try {
   channel.writeInbound(Unpooled.wrappedBuffer(headers,body));
   Object message;
   while((message=channel.readInbound())!=null) {
    try { if(message instanceof HttpRequest) accepted.append(((HttpRequest)message).uri()).append(';'); }
    finally { ReferenceCountUtil.release(message); }
   }
  } finally { channel.finishAndReleaseAll(); }
  System.out.println("FBV3_RESULT="+accepted);
 }
}'''


def test_actual_netty_constructor_observation_distinguishes_defect_from_fix(tmp_path):
    location = os.environ.get("FBV3_TEST_NETTY_FRAMING_REPORT")
    if not location:
        pytest.skip("set the genuine completed Netty defect/fix workflow")
    root = Path(location).resolve()
    results = []
    for version, commit in zip(("4.2.21", "4.2.22"), COMMITS):
        directory = tmp_path / version
        directory.mkdir()
        value = control(directory, root / version, commit, "netty", METHOD, HARNESS, INPUT.decode("ascii"))
        assert value["ordinary_result"] == ["FBV3_RESULT=" + ("/__fbv3_inner__;" if version == "4.2.21" else "")]
        for phase, receipt in value["observations"].items():
            uris = [event["arguments"][2].get("text") for event in receipt["events"]]
            assert "/outer" in uris
            assert ("/__fbv3_inner__" in uris) == (version == "4.2.21"), (phase, uris)
        assert value["project_coverage_identical"]
        results.append({"version": version, **value})
    save(tmp_path / "control.json", {"method": METHOD, "controls": results})
