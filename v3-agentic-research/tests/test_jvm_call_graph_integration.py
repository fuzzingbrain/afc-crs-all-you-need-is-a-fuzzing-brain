"""Read actual JVM bytecode without loading target classes."""
import os
from pathlib import Path

import pytest

from fbv3.config import JvmConfig
from fbv3.jvm.call_graph import INVENTORY_SOURCE, build_graph, query
from fbv3.sandbox import docker

pytestmark = pytest.mark.docker


def test_real_bytecode_interface_lambda_and_overload_calls(tmp_path):
    image = os.environ.get("FBV3_TEST_JVM_IMAGE", JvmConfig().image)
    if not docker.image_exists(image):
        pytest.skip("install the pinned Jazzer image")
    (tmp_path / "Fbv3CallGraph.java").write_text(INVENTORY_SOURCE)
    (tmp_path / "Calls.java").write_text('''package p;
interface Api { int read(byte[] input); }
class Impl implements Api {
 public int read(byte[] input) { return input.length; }
 public int read(int input) { return input; }
}
public class Calls {
 static { if (System.nanoTime()!=0) throw new AssertionError("must not initialize target"); }
 public static int run(Api api) {
  Runnable r=()->helper(); r.run();
  return api.read(new byte[0]);
 }
 static void helper() { }
 private static int secret() { return 7; }
 static class Nested { static int run() { return Calls.secret(); } }
}''')
    names = ["p.Calls.run(Lp/Api;)I", "p.Calls.lambda$run$0()V", "p.Calls.helper()V",
             "p.Impl.read([B)I", "p.Impl.read(I)I", "p.Calls.secret()I", "p.Calls$Nested.run()I"]
    (tmp_path / "methods.txt").write_text("\n".join(names) + "\n")
    script = '''set -eu
mkdir -p /analysis/classes
javac --release 8 -g -d /analysis/classes /analysis/Calls.java
java -Xmx384m -XX:ActiveProcessorCount=1 -cp /opt/jazzer/jacococli.jar /analysis/Fbv3CallGraph.java /analysis/methods.txt /analysis/classes'''
    proc = docker.run_container(["docker", "run", "--rm", "--network", "none", "--entrypoint", "bash",
        *docker.resource_args(768, 1, 128), "--user", docker.uid_gid(),
        *docker.bind_mount(tmp_path, "/analysis"), image, "-c", script], timeout=60)
    (tmp_path / "inventory.tsv").write_bytes(proc.stdout)
    (tmp_path / "inventory.log").write_bytes(proc.stderr)
    assert proc.returncode == 0, proc.stderr.decode()
    measured = {"methods": [{"name": name, "file": "p/Calls.java", "line": 1, "covered": False} for name in names]}
    graph = build_graph(proc.stdout.decode(), measured, "a" * 64, "project")
    result = query(graph, names[0])
    assert result["ok"]
    assert {edge["callee"] for edge in result["edges"]} == {names[1], names[2], names[3]}
    assert all(edge["callsite"].startswith("project/p/Calls.java:") for edge in result["edges"])
    assert graph["dynamic_calls"][0]["bootstrap"].startswith("java.lang.invoke.LambdaMetafactory.")
    nested = query(graph, "p.Calls$Nested.run()I")
    assert any(edge["callee"] == "p.Calls.secret()I" and edge["source"] == "compiled_bridge_candidate"
               and edge["via"] == ["p.Calls.access$000()I"] for edge in nested["edges"])
