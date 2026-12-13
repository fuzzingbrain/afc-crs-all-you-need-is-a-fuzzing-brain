import hashlib
import json
import os
import subprocess
from pathlib import Path

import pytest

from fbv3.jvm import observation
from fbv3.jvm.evidence import bundle_manifest, digest, save


def test_observation_launcher_preserves_runtime_setup_and_shell_literals():
    recipe = {"jvm_args": ["--module-path={runtime}/mods", "--add-modules=example"],
        "runtime_env": {"EXAMPLE": "literal $(false) {runtime}"},
        "workdir_files": ["config/app.properties"], "runtime_setup_sh": "true"}
    text = observation.launcher(recipe, ["project", "lib/name with space.jar"], 1024, 1)
    assert 'fbv3-jvm-setup.sh' in text and 'FBV3_JVM_WORKDIR' in text
    assert "'literal $(false) '" in text and "-Xmx512m" in text
    assert "/out/project:/out/lib/name with space.jar:/observer/classes" in text
    assert text.endswith("fbv3.observe.Observation /input\n")


def test_observation_retains_compile_failure_and_rejects_target_class_shadowing(tmp_path, monkeypatch):
    from fbv3.sandbox import docker
    build, workspace = tmp_path / "runtime", tmp_path / "shared"
    (build / "project/p").mkdir(parents=True)
    (build / "project/p/Real.class").write_bytes(b"retained target")
    runtime = {"recipe": {"class_path": ["project"], "project_classes": ["project"]},
        "files": bundle_manifest(build), "image": "sha256:image"}
    identity = hashlib.sha256(json.dumps(runtime, sort_keys=True).encode()).hexdigest()
    cfg = {"recipe": runtime["recipe"],
        "runtime_sha256": identity, "runtime_files": runtime["files"], "image": runtime["image"],
        "build_out": str(build), "campaign": str(workspace / "fuzz/jvm/1"), "memory_mb": 1024, "cpus": 1}
    path = tmp_path / "input"; path.write_bytes(b"input")
    calls = []
    def failed(args, **kwargs):
        calls.append(args)
        return subprocess.CompletedProcess(args, 1, b"", b"actual compiler diagnostic")
    monkeypatch.setattr(docker, "run_container", failed)
    result = observation.execute({"ws_root": str(workspace), "jvm": cfg}, "invalid source", path, 30)
    assert not result["ok"] and result["exit_code"] is None and result["compile_exit_code"] == 1
    assert "actual compiler diagnostic" in result["error"] and len(calls) == 1
    witness = json.loads((workspace / result["witness"].removeprefix("/ws/")).read_text())
    assert not witness["execution_complete"] and witness["files"]["input"] == digest(path)
    destination = tmp_path / "results/jvm/api-observations"
    published = observation.publish(Path(cfg["campaign"]), destination, runtime)
    assert len(published) == 1
    retained = destination / published[0]["id"]
    assert observation.checked(retained, identity, runtime["image"]) == witness
    original = workspace / result["witness"].removeprefix("/ws/")
    (original.parent / "compile.log").write_bytes(b"changed compiler diagnostic")
    assert observation.publish(Path(cfg["campaign"]), destination, runtime) == []
    assert observation.checked(retained, identity, runtime["image"]) == witness
    assert json.loads((destination.parent / "api-observations.json").read_text())["errors"]
    with pytest.raises(ValueError, match="64 KiB"):
        observation.execute({"ws_root": str(workspace), "jvm": cfg}, "x" * 65537, path, 30)
    def wrong_namespace(args, **kwargs):
        calls.append(args)
        root = next(p for p in Path(cfg["campaign"]).glob("api-observations/*") if not (p / "compile.log").exists())
        for name in ("fbv3/observe/Observation.class", "p/Real.class"):
            dest = root / "classes" / name; dest.parent.mkdir(parents=True, exist_ok=True); dest.write_bytes(b"compiled")
        return subprocess.CompletedProcess(args, 0, b"", b"")
    monkeypatch.setattr(docker, "run_container", wrong_namespace)
    result = observation.execute({"ws_root": str(workspace), "jvm": cfg}, "source", path, 30)
    assert not result["ok"] and "nested classes" in result["error"] and len(calls) == 2


@pytest.mark.parametrize("invalid", [[], {"error": None}])
def test_invalid_witness_is_reported_before_publication(tmp_path, invalid):
    campaign = tmp_path / "campaign"
    source = campaign / "api-observations" / ("a" * 32)
    source.mkdir(parents=True)
    save(source / "witness.json", invalid)
    destination = tmp_path / "results/api-observations"
    assert observation.publish(campaign, destination, {"image": "local"}) == []
    index = json.loads((destination.parent / "api-observations.json").read_text())
    assert index["errors"][0]["id"] == source.name
    assert not (destination / source.name).exists()


@pytest.mark.docker
def test_real_netty_public_api_observation_uses_pinned_dependencies(tmp_path):
    selected = os.environ.get("FBV3_TEST_JVM_OBSERVATION_RUN")
    if not selected:
        pytest.skip("set a completed unchanged Netty HTTP run")
    previous = Path(selected).resolve()
    metadata = json.loads((previous / "results/source.json").read_text())
    assert metadata["source_commit"] == "6416031822ea659beb0a684b16f15680b9282c78" and not metadata["source_dirty"]
    runtime = json.loads((previous / "lg/jvm/jvm-runtime.json").read_text())
    identity = hashlib.sha256(json.dumps(runtime, sort_keys=True).encode()).hexdigest()
    workspace = tmp_path / "shared"
    cfg = {"recipe": runtime["recipe"], "image": runtime["image"], "runtime_sha256": identity,
        "runtime_files": runtime["files"], "build_out": str(previous / "lg/jvm/out/address"),
        "campaign": str(workspace / "fuzz/jvm/1"), "memory_mb": 2048, "cpus": 1}
    code = '''package fbv3.observe;
import java.nio.file.*;
import io.netty.buffer.Unpooled;
import io.netty.channel.embedded.EmbeddedChannel;
import io.netty.handler.codec.http.*;
import io.netty.util.ReferenceCountUtil;
public final class Observation {
 public static void main(String[] args) throws Exception {
  EmbeddedChannel channel = new EmbeddedChannel(new HttpServerCodec(), new HttpObjectAggregator(1048576));
  try {
   channel.writeInbound(Unpooled.wrappedBuffer(Files.readAllBytes(Paths.get(args[0]))));
   Object message;
   while ((message = channel.readInbound()) != null) {
    try { if (message instanceof HttpRequest) {
     HttpRequest request = (HttpRequest) message;
     System.out.println(request.method().name() + " " + request.uri());
    }} finally { ReferenceCountUtil.release(message); }
   }
  } finally { channel.finishAndReleaseAll(); }
 }
}'''
    inp = tmp_path / "request"; inp.write_bytes(b"GET /fbv3-observation HTTP/1.1\r\nHost: localhost\r\n\r\n")
    result = observation.execute({"ws_root": str(workspace), "jvm": cfg}, code, inp, 180)
    assert result["ok"] and result["exit_code"] == 0 and result["stdout"] == "GET /fbv3-observation\n", result
    path = workspace / result["witness"].removeprefix("/ws/")
    witness = json.loads(path.read_text())
    assert witness["runtime_sha256"] == identity and witness["input_sha256"] == digest(inp)
    assert all(digest(path.parent / name) == sha for name, sha in witness["files"].items())
    assert bundle_manifest(path.parent / "classes") == witness["classes"]
    failed = observation.execute({"ws_root": str(workspace), "jvm": cfg},
        code.replace("request.uri()", "request.noSuchPublicMethod()"), inp, 180)
    assert not failed["ok"] and failed["compile_exit_code"] != 0 and failed["exit_code"] is None
    assert "noSuchPublicMethod" in failed["error"]
    assert bundle_manifest(Path(cfg["build_out"])) == runtime["files"]
    exported = observation.publish(Path(cfg["campaign"]), tmp_path / "results/jvm/api-observations", runtime)
    assert len(exported) == 2
    save(tmp_path / "control.json", {"source": metadata, "runtime_sha256": identity,
        "observation": result, "witness_sha256": digest(path), "compile_failure": failed})


@pytest.mark.docker
def test_real_netty_api_observation_distinguishes_the_retained_defect_and_fix(tmp_path):
    selected = os.environ.get("FBV3_TEST_NETTY_FRAMING_REPORT")
    if not selected:
        pytest.skip("set the genuine completed Netty defect/fix workflow")
    previous = Path(selected).resolve()
    body = b"GET /__fbv3_inner__ HTTP/1.1\r\nHost: localhost\r\n\r\n"
    request = (b"POST /outer HTTP/1.1\r\nHost: localhost\r\nExpect: 100-continue\r\nContent-Length: "
               + str(len(body)).encode() + b"\r\n\r\n" + body)
    inp = tmp_path / "request"; inp.write_bytes(request)
    code = '''package fbv3.observe;
import java.nio.file.*;
import io.netty.buffer.Unpooled;
import io.netty.channel.embedded.EmbeddedChannel;
import io.netty.handler.codec.http.*;
import io.netty.util.ReferenceCountUtil;
public final class Observation {
 public static void main(String[] args) throws Exception {
  EmbeddedChannel channel = new EmbeddedChannel(new HttpServerCodec(), new HttpObjectAggregator(8));
  try {
   channel.writeInbound(Unpooled.wrappedBuffer(Files.readAllBytes(Paths.get(args[0]))));
   Object message;
   while ((message = channel.readInbound()) != null) {
    try { if (message instanceof HttpRequest) System.out.println(((HttpRequest)message).uri()); }
    finally { ReferenceCountUtil.release(message); }
   }
  } finally { channel.finishAndReleaseAll(); }
 }
}'''
    controls = []
    commits = ("6416031822ea659beb0a684b16f15680b9282c78", "047be555991da782e37ede6bfcbad5d61ceec294")
    for version, commit in zip(("4.2.21", "4.2.22"), commits):
        root = previous / version
        source = json.loads((root / "results/source.json").read_text())
        assert source["source_commit"] == commit and not source["source_dirty"]
        runtime = json.loads((root / "lg/jvm/jvm-runtime.json").read_text())
        identity = hashlib.sha256(json.dumps(runtime, sort_keys=True).encode()).hexdigest()
        workspace = tmp_path / version / "shared"
        cfg = {"recipe": runtime["recipe"], "image": runtime["image"], "runtime_sha256": identity,
            "runtime_files": runtime["files"], "build_out": str(root / "lg/jvm/out/address"),
            "campaign": str(workspace / "fuzz/jvm/1"), "memory_mb": 2048, "cpus": 1}
        value = observation.execute({"ws_root": str(workspace), "jvm": cfg}, code, inp, 180)
        assert value["ok"] and value["exit_code"] == 0, value
        assert value["stdout"] == ("/__fbv3_inner__\n" if version == "4.2.21" else "")
        witness = workspace / value["witness"].removeprefix("/ws/")
        assert observation.checked(witness.parent, identity, runtime["image"])["input_sha256"] == digest(inp)
        controls.append({"version": version, "source": source, "observation": value})
    save(tmp_path / "control.json", {"scope": "Known genuine defect/fix acceptance; not blind discovery",
        "input_sha256": digest(inp), "controls": controls})
