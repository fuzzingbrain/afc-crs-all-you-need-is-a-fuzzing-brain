"""Bounded callsite observations in a pinned Jazzer execution."""
from __future__ import annotations

import base64
import hashlib
import json
import re
import shutil
import tempfile
import time
import uuid
from pathlib import Path

FORMAT = "fbv3-jvm-call-trace-v1"
ENTRY_FORMAT = "fbv3-jvm-call-entry-v1"
HOOK_CLASS = "fbv3.trace.CallHooks"
MAX_BYTES = 8 * 1024 * 1024

SOURCE = r'''package fbv3.trace;
import com.code_intelligence.jazzer.api.HookType;
import com.code_intelligence.jazzer.api.MethodHook;
import java.lang.invoke.MethodHandle;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.Base64;
public final class CallHooks {
 private static final String PLAN="__PLAN__";
 private static Writer out; private static int count,bytes; private static boolean failed,truncated;
 private static String enc(byte[] value){return Base64.getEncoder().encodeToString(value);}
 private static String text(String value){
  if(value==null)value="";
  if(value.length()>1024)throw new IllegalArgumentException("oversized trace identity");
  return enc(value.getBytes(StandardCharsets.UTF_8));
 }
 private static byte[] chars(String value,int length){
  byte[] bytes=new byte[length*2];
  for(int i=0;i<length;i++){char c=value.charAt(i);bytes[i*2]=(byte)(c>>>8);bytes[i*2+1]=(byte)c;}
  return bytes;
 }
 private static String value(Object actual){
  String kind="object",type=actual==null?"":actual.getClass().getName();int length=-1,prefix=0;byte[] data=new byte[0];
  if(actual==null){kind="null";length=0;}
  else if(actual instanceof String){kind="string_utf16be";String s=(String)actual;length=s.length();prefix=Math.min(length,128);data=chars(s,prefix);}
  else if(actual instanceof byte[]){kind="bytes";byte[] b=(byte[])actual;length=b.length;prefix=Math.min(length,256);data=java.util.Arrays.copyOf(b,prefix);}
  else if(actual instanceof char[]){kind="chars_utf16be";char[] a=(char[])actual;length=a.length;prefix=Math.min(length,128);data=chars(new String(a,0,prefix),prefix);}
  else if(actual instanceof Character){kind="char";String s=Integer.toString(((Character)actual).charValue());data=s.getBytes(StandardCharsets.US_ASCII);length=prefix=s.length();}
  else if(actual instanceof Boolean||actual instanceof Byte||actual instanceof Short||actual instanceof Integer||actual instanceof Long||actual instanceof Float||actual instanceof Double){
   kind="scalar";String s=String.valueOf(actual);data=s.getBytes(StandardCharsets.US_ASCII);length=prefix=s.length();
  }else if(actual.getClass().isArray()){kind="array";length=java.lang.reflect.Array.getLength(actual);}
  return kind+"|"+length+"|"+prefix+"|"+text(type)+"|"+enc(data);
 }
 private static void write(String row)throws IOException{out.write(row);out.write('\n');out.flush();bytes+=row.length()+1;}
 private static synchronized void finish(){
  if(out==null)return;
  try{if(!failed)write("Z\t"+count+"\t"+(truncated?1:0));out.close();}catch(Throwable ignored){failed=true;}
 }
 static{
  try{
   out=new BufferedWriter(new OutputStreamWriter(Files.newOutputStream(Paths.get("/trace/calls.tsv"),StandardOpenOption.CREATE_NEW,StandardOpenOption.WRITE),StandardCharsets.US_ASCII));
   write("H\tfbv3-jvm-call-trace-v1\t"+PLAN);
   Runtime.getRuntime().addShutdownHook(new Thread(new Runnable(){public void run(){finish();}},"fbv3-call-trace"));
  }catch(Throwable ignored){failed=true;}
 }
 private static synchronized void record(int selected,Object receiver,Object[] args,Object result,int hookId){
  if(failed||out==null)return;
  if(count>=128){truncated=true;return;}
  try{
   int actual=args.length,kept=Math.min(actual,16);
   StringBuilder row=new StringBuilder("C\t"+(count+1)+"\t"+Thread.currentThread().getId()+"\t"+selected+"\t"+hookId+"\t"+text(receiver==null?"":receiver.getClass().getName())+"\t"+actual+"\t"+kept);
   for(int i=0;i<kept;i++)row.append('\t').append(value(args[i]));
   row.append('\t').append(value(result));
   StackTraceElement[] stack=Thread.currentThread().getStackTrace();int frames=Math.min(stack.length,24);
   row.append('\t').append(stack.length).append('\t').append(frames);
   for(int i=0;i<frames;i++){StackTraceElement f=stack[i];row.append('\t').append(text(f.getClassName())).append('|').append(text(f.getMethodName())).append('|').append(text(f.getFileName())).append('|').append(f.getLineNumber());}
   if(bytes+row.length()+1024>8388608){truncated=true;return;}
   write(row.toString());count++;
  }catch(Throwable ignored){failed=true;}
 }
__HOOKS__
}'''

# Add a template only after an ordinary-Java execution comparison has passed.
VALIDATED_IMPLEMENTATIONS = {"f104d14a3dd0090293d66f6016d212bfeb97a26aec65b3cfed0edc465e2e8997",
                             "ee96c5174501349c27ad5dbca7677a6230178c4961d47574440ae4ee92e4a313"}


def key(value) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _template(format: str) -> str:
    if format == FORMAT:
        return SOURCE
    if format == ENTRY_FORMAT:
        return SOURCE.replace(FORMAT, ENTRY_FORMAT)
    raise ValueError("unsupported JVM call observation format")


def _phase(value: dict) -> str:
    format = value.get("format", FORMAT)
    _template(format)
    return "entry" if format == ENTRY_FORMAT else "return"


def implementation_sha256(format: str = FORMAT) -> str:
    value = hashlib.sha256(_template(format).encode()).hexdigest()
    if value not in VALIDATED_IMPLEMENTATIONS:
        raise ValueError("JVM call observer needs an independent execution control before deployment")
    return value


def load_graph(cfg: dict) -> dict:
    from fbv3.jvm.evidence import digest
    path = Path(cfg.get("call_graph", ""))
    if (not re.fullmatch(r"[0-9a-f]{64}", cfg.get("call_graph_sha256", ""))
            or path.is_symlink() or not path.is_file() or digest(path) != cfg["call_graph_sha256"]):
        raise ValueError("compiled JVM call graph is missing or changed")
    graph = json.loads(path.read_text())
    if graph.get("runtime_sha256") != cfg["runtime_sha256"]:
        raise ValueError("compiled JVM call graph belongs to another runtime")
    return graph


def _descriptor(value: str) -> int:
    """Check a complete JVM descriptor and count its formal parameters."""
    if not isinstance(value, str) or len(value) > 4096 or not value.startswith("("):
        raise ValueError("invalid compiled JVM method descriptor")
    def field(pos, void=False):
        if pos >= len(value):
            raise ValueError("truncated JVM descriptor")
        kind = value[pos]
        if kind in "BCDFIJSZ" or void and kind == "V":
            return pos + 1
        if kind == "[":
            start = pos
            while pos < len(value) and value[pos] == "[":
                pos += 1
            if pos - start > 255:
                raise ValueError("oversized JVM array descriptor")
            return field(pos)
        if kind == "L":
            end = value.find(";", pos + 1)
            if end < 0 or not value[pos + 1:end] or any(c in value[pos + 1:end] for c in ".;[()"):
                raise ValueError("invalid JVM reference descriptor")
            return end + 1
        raise ValueError("invalid JVM descriptor type")
    pos, count = 1, 0
    while pos < len(value) and value[pos] != ")":
        pos, count = field(pos), count + 1
        if count > 255:
            raise ValueError("oversized JVM method descriptor")
    if pos >= len(value) or field(pos + 1, True) != len(value):
        raise ValueError("invalid JVM method return descriptor")
    return count


def plan(cfg: dict, methods: list[str], *, phase: str = "return") -> dict:
    return _plan(load_graph(cfg), cfg, methods, phase=phase)


def _plan(graph: dict, cfg: dict, methods: list[str], *, phase: str = "return") -> dict:
    if phase not in ("entry", "return"):
        raise ValueError("select JVM call observation phase entry or return")
    if (not isinstance(methods, list) or not 1 <= len(methods) <= 8
            or any(not isinstance(name, str) for name in methods) or len(set(methods)) != len(methods)):
        raise ValueError("select one to eight distinct compiled JVM methods")
    selected = []
    for name in methods:
        row = graph["methods"].get(name)
        if row is None:
            raise ValueError("select an exact method descriptor from query_call_graph: " + name)
        head, sep, rest = name.partition("(")
        owner, dot, member = head.rpartition(".")
        if (not dot or not sep or member == "<clinit>"
                or any(ord(c) < 32 for c in name) or len(name) > 4096):
            raise ValueError("call observation requires a compiled method or instance constructor")
        descriptor = "(" + rest
        if member == "<init>" and not descriptor.endswith(")V"):
            raise ValueError("observed constructor descriptor must return void")
        callers = sorted({edge["caller"].partition("(")[0].rsplit(".", 1)[0]
                          for edge in graph["edges"] if edge["callee"] == name})
        additional = list(dict.fromkeys([cfg["recipe"]["target_class"], owner, *callers]))
        if any(len(item) > 4096 or any(ord(c) < 32 for c in item) for item in additional):
            raise ValueError("oversized or invalid JVM call observer class identity")
        selected.append({"method": name, "owner": owner, "member": member, "descriptor": descriptor,
            "argument_count": _descriptor(descriptor), "file": row["file"], "line": row["line"],
            "additional_callers": additional[:128], "additional_callers_truncated": len(additional) > 128})
    return {"format": ENTRY_FORMAT if phase == "entry" else FORMAT,
            "runtime_sha256": cfg["runtime_sha256"], "target_class": cfg["recipe"]["target_class"],
            "call_graph_sha256": cfg["call_graph_sha256"], "methods": selected}


def source(value: dict) -> str:
    lines = []
    entry = _phase(value) == "entry"
    for index, row in enumerate(value["methods"]):
        strings = lambda values: ",".join(json.dumps(v, ensure_ascii=True) for v in values)
        lines += [" @MethodHook(type=HookType." + ("BEFORE" if entry else "AFTER") + ",targetClassName=" + json.dumps(row["owner"])
            + ",targetMethod=" + json.dumps(row["member"]) + ",targetMethodDescriptor=" + json.dumps(row["descriptor"])
            + ",additionalClassesToHook={" + strings(row["additional_callers"]) + "})",
            " public static void call" + str(index) + "(MethodHandle m,Object receiver,Object[] args,int id"
            + ("" if entry else ",Object result") + "){record("
            + str(index) + ",receiver,args," + ("null" if entry else "result") + ",id);}"]
    return _template(value.get("format", FORMAT)).replace("__PLAN__", key(value)).replace("__HOOKS__", "\n".join(lines))


def _text(value: str) -> str:
    return base64.b64decode(value, validate=True).decode("utf-8")


def _value(value: str) -> dict:
    kind, total, prefix, encoded_class, encoded = value.split("|")
    length, kept = int(total), int(prefix)
    data = base64.b64decode(encoded, validate=True)
    if (kind not in {"null", "object", "array", "string_utf16be", "chars_utf16be", "bytes", "char", "scalar"}
            or length < -1 or not 0 <= kept <= 256 or len(data) > 256
            or length >= 0 and kept > length):
        raise ValueError("invalid bounded JVM call value")
    if kind.endswith("utf16be") and (kept > 128 or len(data) != kept * 2):
        raise ValueError("invalid JVM UTF-16 value prefix")
    if kind == "bytes" and len(data) != kept:
        raise ValueError("invalid JVM byte-array prefix")
    result = {"kind": kind, "runtime_type": _text(encoded_class), "length": length,
              "prefix_length": kept, "data_base64": encoded, "truncated": length > kept}
    if kind.endswith("utf16be"):
        result["text"] = data.decode("utf-16-be", errors="replace")
    elif kind in ("scalar", "char"):
        result["text"] = data.decode("ascii")
    return result


def parse(path: Path, value: dict) -> dict:
    if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_BYTES:
        raise ValueError("JVM call trace is missing or oversized")
    lines = path.read_text(encoding="ascii").splitlines()
    entry = _phase(value) == "entry"
    if not lines or lines[0] != "H\t" + value.get("format", FORMAT) + "\t" + key(value):
        raise ValueError("JVM call trace belongs to a different observation plan")
    events = []
    for line in lines[1:-1]:
        fields = line.split("\t")
        if len(fields) < 11 or fields[0] != "C":
            raise ValueError("invalid JVM call trace record")
        sequence, thread, selected, hook = map(int, fields[1:5])
        argc, kept = map(int, fields[6:8])
        if (sequence != len(events) + 1 or sequence > 128 or thread < 1
                or not 0 <= selected < len(value["methods"]) or not -(2**31) <= hook < 2**31
                or argc != value["methods"][selected]["argument_count"] or kept != min(argc, 16)):
            raise ValueError("JVM call trace method or sequence changed")
        pos = 8 + kept
        args, result = [_value(item) for item in fields[8:pos]], _value(fields[pos])
        if entry and fields[pos] != "null|0|0||":
            raise ValueError("entry observation cannot contain a return value")
        stack_total, stack_kept = map(int, fields[pos + 1:pos + 3])
        if stack_total < 0 or stack_kept != min(stack_total, 24) or len(fields) != pos + 3 + stack_kept:
            raise ValueError("invalid bounded JVM call stack")
        stack = []
        for item in fields[pos + 3:]:
            owner, member, file, number = item.split("|")
            stack.append({"class": _text(owner), "method": _text(member), "file": _text(file), "line": int(number)})
        events.append({"sequence": sequence, "thread_id": thread, "declared_method": value["methods"][selected]["method"],
            "hook_id": hook, "receiver_class": _text(fields[5]), "arguments": args,
            "argument_count": argc, "arguments_truncated": kept != argc,
            **({} if entry else {"return_value": result}),
            "stack": stack, "stack_truncated": stack_kept != stack_total, "outcome": "entered" if entry else "returned"})
    if (len(lines) < 2 or lines[-1] not in ("Z\t" + str(len(events)) + "\t0", "Z\t" + str(len(events)) + "\t1")):
        raise ValueError("JVM call observer did not finish")
    return {"events": events, "event_count": len(events), "truncated": lines[-1].endswith("\t1"),
            "note": ("Callsite entry arguments were observed before the invocation. Return values and exception outcomes remain unproven."
                     if entry else "Successful callsite returns were observed. Receiver dispatch and exception paths require their own evidence.")}


def _files(directory: Path, excluded: str) -> dict:
    from fbv3.jvm.evidence import bundle_manifest
    return {name: sha for name, sha in bundle_manifest(directory).items() if name != excluded}


def _tool(ledger, directory: Path, value: dict, image: str, graphs=None) -> dict:
    from fbv3.jvm.branch_tool import validated_engine
    receipt = json.loads((directory / "manifest.json").read_text())
    implementation = hashlib.sha256(_template(value.get("format", FORMAT)).encode()).hexdigest()
    version = receipt.get("format")
    if version not in ("fbv3-jvm-call-tool-v1", "fbv3-jvm-call-tool-v2"):
        raise ValueError("unsupported saved JVM call observer")
    graph = (directory / "call-graph.json" if version.endswith("v1") else
             ledger.root / "call-graphs" / (value["call_graph_sha256"] + ".json"))
    cfg = {"runtime_sha256": value["runtime_sha256"], "recipe": {"target_class": value["target_class"]},
           "call_graph": str(graph), "call_graph_sha256": value["call_graph_sha256"]}
    cache_key = (str(graph), value["call_graph_sha256"])
    if graphs is None:
        graph_value = load_graph(cfg)
    else:
        if cache_key not in graphs:
            graphs[cache_key] = load_graph(cfg)
        graph_value = graphs[cache_key]
    checked_plan = _plan(graph_value, cfg, [row["method"] for row in value["methods"]], phase=_phase(value))
    if (directory.is_symlink() or checked_plan != value
            or receipt.get("plan") != value
            or receipt.get("image") != image or implementation not in VALIDATED_IMPLEMENTATIONS
            or receipt.get("implementation_sha256") != implementation or not validated_engine(receipt.get("engine_files"))
            or (directory / "CallHooks.java").read_text() != source(value)
            or receipt.get("files") != _files(directory, "manifest.json")
            or not (directory / "hooks.jar").is_file()):
        raise ValueError("saved JVM call observer changed")
    return receipt


def _retain_graph(cfg: dict, ledger, deadline: float) -> Path:
    from fbv3.jvm.evidence import digest
    from fbv3.locks import file_lock
    sha = cfg["call_graph_sha256"]
    if not re.fullmatch(r"[0-9a-f]{64}", sha):
        raise ValueError("invalid JVM call graph identity")
    parent = ledger.root / "call-graphs"
    destination = parent / (sha + ".json")
    with file_lock(parent / (sha + ".lock"), "retain JVM call graph", wait_s=max(0, min(90, deadline - time.monotonic()))):
        if destination.exists():
            if destination.is_symlink() or digest(destination) != sha:
                raise ValueError("retained JVM call graph changed")
            return destination
        with tempfile.TemporaryDirectory(prefix=".graph-", dir=parent) as temporary:
            staged = Path(temporary) / "graph.json"
            shutil.copyfile(cfg["call_graph"], staged)
            if digest(staged) != sha:
                raise ValueError("compiled JVM call graph changed during retention")
            staged.replace(destination)
    return destination


def ensure(cfg: dict, ledger, value: dict, run, deadline: float) -> tuple[Path, dict]:
    from fbv3.jvm.branch_tool import VALIDATED_FILES, validated_engine
    from fbv3.jvm.evidence import save
    from fbv3.jvm.java_tools import command
    from fbv3.locks import file_lock
    image = cfg["image"]
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", image):
        raise ValueError("JVM call observation requires an immutable runtime image")
    implementation = implementation_sha256(value["format"])
    identity = key([implementation, image, value])
    parent, destination = ledger.root / "call-tools", ledger.root / "call-tools" / identity
    with file_lock(parent / (identity + ".lock"), "compile JVM call observer", wait_s=max(0, min(90, deadline - time.monotonic()))):
        if destination.exists():
            return destination, _tool(ledger, destination, value, image)
        inspected = run(["sha256sum", *VALIDATED_FILES])
        engine = {}
        for line in inspected.stdout.decode(errors="replace").splitlines():
            fields = line.split(None, 1)
            if len(fields) == 2 and re.fullmatch(r"[0-9a-f]{64}", fields[0]):
                engine[fields[1].lstrip("*")] = fields[0]
        if inspected.returncode or not validated_engine(engine):
            raise ValueError("runtime engine has no matching independent call-observer validation")
        _retain_graph(cfg, ledger, deadline)
        with tempfile.TemporaryDirectory(prefix=".compile-", dir=parent) as temporary:
            staged = Path(temporary) / "tool"
            staged.mkdir()
            (staged / "CallHooks.java").write_text(source(value), encoding="utf-8")
            mounts = [(staged, "/call-tools", "rw")]
            compiled = run(command(["--release", "8", "-g", "-cp", "/opt/jazzer/jazzer_standalone.jar",
                "-d", "/call-tools/classes", "/call-tools/CallHooks.java"], tool="javac"), mounts)
            (staged / "compile.log").write_bytes(compiled.stdout + compiled.stderr)
            if compiled.returncode:
                raise RuntimeError("JVM call observer compilation failed: " + compiled.stderr.decode(errors="replace")[-2000:])
            packaged = run(["jar", "cf", "/call-tools/hooks.jar", "-C", "/call-tools/classes", "."], mounts)
            (staged / "jar.log").write_bytes(packaged.stdout + packaged.stderr)
            if packaged.returncode:
                raise RuntimeError("JVM call observer packaging failed: " + packaged.stderr.decode(errors="replace")[-2000:])
            save(staged / "manifest.json", {"format": "fbv3-jvm-call-tool-v2", "image": image, "plan": value,
                "implementation_sha256": implementation, "engine_files": engine, "files": _files(staged, "manifest.json")})
            receipt = _tool(ledger, staged, value, image)
            staged.replace(destination)
        return destination, receipt


def _control(seed: dict, output: str, code: int, target: str) -> dict:
    from fbv3.jvm.evidence import fault, fault_format
    expected = seed.get("fault")
    actual = fault(output, target, format=fault_format(expected or {}))
    matches = (code == seed["exit_code"] and bool(actual) and actual["signature"] == expected["signature"] if expected
               else seed["exit_code"] == 0 and code == 0 and actual is None)
    return {"matched": bool(matches) and code != 124, "original_exit_code": seed["exit_code"], "exit_code": code,
            "original_fault": expected, "fault": actual}


def execute(ctx: dict, seed_sha256: str, methods: list[str], timeout: int, *, refresh: bool = False,
            phase: str = "return") -> dict:
    from fbv3.budget import remaining_timeout
    from fbv3.jvm.evidence import bundle_manifest, digest, save
    from fbv3.jvm.guidance import Ledger
    from fbv3.jvm.launch import resolve_class_path
    from fbv3.sandbox import docker
    deadline = time.monotonic() + timeout
    cfg, ledger = ctx["jvm"], Ledger(ctx).require()
    seed, value = ledger.get("seeds", seed_sha256), plan(cfg, methods, phase=phase)
    build = Path(cfg["build_out"])
    if bundle_manifest(build) != cfg["runtime_files"]:
        raise ValueError("JVM runtime changed before call observation")
    parent = ledger.root / "call-traces"
    parent.mkdir(exist_ok=True)
    if not refresh:
        for saved in sorted(parent.glob("*/witness.json")):
            if not re.fullmatch(r"[0-9a-f]{64}", saved.parent.name):
                continue
            candidate = json.loads(saved.read_text())
            if (candidate.get("input_sha256") == seed_sha256 and candidate.get("plan") == value
                    and candidate.get("image") == cfg["image"] and candidate.get("status") == "available"):
                return {**response(verify(ledger, saved.parent)), "cached": True}
    with tempfile.TemporaryDirectory(prefix=".trace-", dir=parent) as temporary:
        work = Path(temporary) / "execution"
        work.mkdir()
        shutil.copyfile(ledger.input(seed_sha256), work / "input")
        def run(args, mounts=()):
            return docker.run_container(["docker", "run", "--rm", *docker.label_args(ctx.get("run_id", ""), "jvm-call-trace"),
                "--network", "none", "--user", docker.uid_gid(), "-e", "HOME=/tmp", "--entrypoint", args[0],
                *docker.resource_args(cfg["memory_mb"], cfg["cpus"]), *docker.bind_mount(build, "/out", "ro"),
                *docker.bind_mount(work, "/trace"), *docker.bind_mount(work / "input", "/input", "ro"),
                *(arg for host, guest, mode in mounts for arg in docker.bind_mount(host, guest, mode)),
                cfg["image"], *args[1:]], timeout=remaining_timeout(120, deadline))
        tool, _ = ensure(cfg, ledger, value, run, deadline)
        cp = ":".join([*("/out/" + name for name in resolve_class_path(cfg["recipe"], build)), "/call-tools/hooks.jar"])
        result = run(["/out/fbv3-jvm", "--cp=" + cp, "--custom_hooks=" + HOOK_CLASS,
            "--reproducer_path=/tmp", "--keep_going=1", "-artifact_prefix=/tmp/fbv3-call-", "-runs=1", "/input"],
            [(tool, "/call-tools", "ro")])
        output = result.stdout + result.stderr
        (work / "execution.log").write_bytes(output)
        control = _control(seed, output.decode(errors="replace"), result.returncode, cfg["recipe"]["target_class"])
        observed, error = {}, ""
        try:
            observed = parse(work / "calls.tsv", value)
        except (OSError, ValueError, IndexError) as exc:
            error = str(exc)
        if bundle_manifest(build) != cfg["runtime_files"]:
            raise ValueError("JVM runtime changed during call observation")
        witness = {"format": value["format"], "runtime_sha256": ledger.identity, "input_sha256": seed_sha256,
            "plan": value, "tool": tool.name, "tool_manifest_sha256": digest(tool / "manifest.json"),
            "image": cfg["image"], "control": control, "observed": observed,
            "status": "available" if not error and control["matched"] else "unavailable",
            "error": error or ("observed execution differs from the original measured input" if not control["matched"] else ""),
            "files": _files(work, "witness.json"), "nonce": uuid.uuid4().hex}
        identifier = key(witness)
        save(work / "witness.json", {"id": identifier, **witness})
        destination = parent / identifier
        work.replace(destination)
    return {**response(verify(ledger, destination)), "cached": False}


def verify(ledger, directory: Path, *, _graphs=None) -> dict:
    from fbv3.jvm.evidence import digest
    value = json.loads((directory / "witness.json").read_text())
    identifier = value.get("id", "")
    tool_id = value.get("tool", "")
    if (directory.is_symlink() or not re.fullmatch(r"[0-9a-f]{64}", identifier) or directory.name != identifier
            or key({k: v for k, v in value.items() if k != "id"}) != identifier
            or value.get("format") not in (FORMAT, ENTRY_FORMAT) or value.get("runtime_sha256") != ledger.identity
            or value.get("plan", {}).get("format") != value.get("format")
            or value.get("plan", {}).get("runtime_sha256") != ledger.identity
            or not re.fullmatch(r"[0-9a-f]{64}", tool_id)
            or value.get("files") != _files(directory, "witness.json")
            or digest(directory / "input") != value.get("input_sha256")):
        raise ValueError("saved JVM call observation changed")
    tool = ledger.root / "call-tools" / tool_id
    if digest(tool / "manifest.json") != value.get("tool_manifest_sha256"):
        raise ValueError("saved JVM call observer receipt changed")
    receipt = _tool(ledger, tool, value["plan"], value["image"], _graphs)
    if tool_id != key([receipt["implementation_sha256"], value["image"], value["plan"]]):
        raise ValueError("saved JVM call observer identity changed")
    seed = ledger.get("seeds", value["input_sha256"])
    runtime = json.loads((ledger.root / "manifest.json").read_text())
    control = _control(seed, (directory / "execution.log").read_text(errors="replace"),
                       value["control"]["exit_code"], runtime["recipe"]["target_class"])
    if (control != value["control"] or value["image"] != runtime["image"]
            or value["plan"].get("target_class") != runtime["recipe"]["target_class"]):
        raise ValueError("saved JVM call observation has a different execution control")
    if value["status"] == "available":
        if not control["matched"] or parse(directory / "calls.tsv", value["plan"]) != value["observed"]:
            raise ValueError("saved JVM call observation has no intact execution evidence")
    elif value["status"] != "unavailable" or not value.get("error"):
        raise ValueError("invalid JVM call observation status")
    value["witness"] = "/ws/" + (ledger.canonical_root / "call-traces" / identifier / "witness.json").relative_to(ledger.workspace).as_posix()
    return value


def verify_all(ledger) -> dict:
    values, graphs = [], {}
    for path in sorted((ledger.root / "call-traces").glob("*")):
        if re.fullmatch(r"[0-9a-f]{64}", path.name):
            values.append(verify(ledger, path, _graphs=graphs))
    return {"call_observations": len(values), "available_call_observations": sum(row["status"] == "available" for row in values)}


def context_evidence(ledger, seed_sha256: str, reference: dict) -> dict:
    """Bind one observed callsite event to the exact measured context input."""
    identifier, sequence = reference.get("trace_id", ""), reference.get("sequence")
    if (not isinstance(identifier, str) or not re.fullmatch(r"[0-9a-f]{64}", identifier)
            or type(sequence) is not int or not 1 <= sequence <= 128):
        raise ValueError("select an exact JVM trace_id and observed event sequence")
    value = verify(ledger, ledger.root / "call-traces" / identifier)
    if value["status"] != "available" or value["input_sha256"] != seed_sha256:
        raise ValueError("JVM call evidence belongs to a different measured input or is unavailable")
    event = next((row for row in value["observed"]["events"] if row["sequence"] == sequence), None)
    if event is None:
        raise ValueError("selected JVM call event was not observed")
    return {"trace_id": identifier, "sequence": sequence,
            "declared_method": event["declared_method"], "outcome": event["outcome"]}


def response(value: dict) -> dict:
    observed = value["observed"] if value["status"] == "available" else {}
    events = []
    for original in observed.get("events", [])[:8]:
        event = dict(original)
        event["arguments"] = event["arguments"][:6]
        event["arguments_truncated"] = event["argument_count"] > len(event["arguments"])
        event["stack"] = [row for row in event["stack"] if not row["class"].startswith(("java.", "jdk.", "sun.", "fbv3.trace.", "com.code_intelligence.jazzer."))][:8]
        event["stack_truncated"] = True
        events.append(event)
    return {"ok": value["status"] == "available", "status": value["status"], "error": value["error"],
        "trace_id": value["id"], "input_sha256": value["input_sha256"], "runtime_sha256": value["runtime_sha256"],
        "witness": value["witness"], "event_count": observed.get("event_count", 0), "events": events,
        "truncated": observed.get("truncated", False) or len(events) < observed.get("event_count", 0),
        "note": observed.get("note", "No accepted call observation is available.")}
