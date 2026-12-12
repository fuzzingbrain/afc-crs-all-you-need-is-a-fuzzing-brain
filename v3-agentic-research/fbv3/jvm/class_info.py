"""Inspect erased class signatures in the actual pinned target JVM."""
from __future__ import annotations

import base64
import hashlib
import re
import shlex
import time
import uuid
from pathlib import Path

LEGACY_FORMAT = "fbv3-jvm-class-info-v1"
FORMAT = "fbv3-jvm-class-info-v2"
MAX_OUTPUT = 2 * 1024 * 1024
SOURCE = r'''package fbv3.inspect;
import java.io.*;
import java.lang.invoke.MethodType;
import java.lang.reflect.*;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;
public final class Fbv3ClassInfo {
 static String enc(String value){return Base64.getEncoder().encodeToString(value.getBytes(StandardCharsets.UTF_8));}
 static String digest(InputStream in)throws Exception{
  if(in==null)throw new IOException("class resource is unavailable");
  MessageDigest sha=MessageDigest.getInstance("SHA-256");byte[] buffer=new byte[8192];int count,total=0;
  while((count=in.read(buffer))!=-1){total+=count;if(total>4194304)throw new IOException("class resource size limit");sha.update(buffer,0,count);}
  StringBuilder result=new StringBuilder();for(byte b:sha.digest())result.append(String.format("%02x",b&255));return result.toString();
 }
 static String names(Class<?>[] values){StringJoiner result=new StringJoiner(",");for(Class<?> value:values)result.add(value.getName());return result.toString();}
 static String row(Executable member){
  String descriptor=MethodType.methodType(member instanceof Method?((Method)member).getReturnType():void.class,member.getParameterTypes()).toMethodDescriptorString();
  return (member instanceof Method?"M":"C")+"\t"+enc(member.getDeclaringClass().getName())+"\t"+
    enc(member instanceof Method?member.getName():"<init>")+"\t"+enc(descriptor)+"\t"+member.getModifiers()+"\t"+enc(names(member.getExceptionTypes()));
 }
 public static void main(String[] args)throws Exception{
  boolean all=args[1].equals("declared");
  Class<?> type=Class.forName(args[0],false,ClassLoader.getSystemClassLoader());
  String module="";
  try{Object value=Class.class.getMethod("getModule").invoke(type);Object name=value.getClass().getMethod("getName").invoke(value);module=name==null?"":name.toString();}
  catch(NoSuchMethodException olderJava){}
  String resource="/"+type.getName().replace('.','/')+".class";URL location=type.getResource(resource);
  String sha;try(InputStream in=type.getResourceAsStream(resource)){sha=digest(in);}
  List<String> rows=new ArrayList<>();
  for(Constructor<?> member:all?type.getDeclaredConstructors():type.getConstructors())rows.add(row(member));
  for(Method member:all?type.getDeclaredMethods():type.getMethods())rows.add(row(member));
  if(rows.size()>8192)throw new IOException("class member count limit");
  Collections.sort(rows);int bytes=0;for(String row:rows){bytes+=row.length()+1;if(row.length()>32768||bytes>1900000)throw new IOException("class member output limit");}
  Class<?> parent=type.getSuperclass();
  System.out.println("H\tfbv3-jvm-class-info-v2\t"+System.getProperty("java.specification.version")+"\t"+enc(type.getName())+"\t"+enc(location==null?"":location.toString())+"\t"+sha+"\t"+args[1]+"\t"+enc(module)+"\t"+enc(parent==null?"":parent.getName())+"\t"+enc(names(type.getInterfaces()))+"\t"+type.getModifiers());
  for(String row:rows)System.out.println(row);
  System.out.println("Z\t"+rows.size());
 }
}'''


def parse(output: bytes, class_name: str, visibility: str) -> dict:
    from fbv3.jvm.call_trace import _descriptor
    if len(output) > MAX_OUTPUT:
        raise ValueError("JVM class inspection exceeds its output limit")
    lines = output.decode("ascii").splitlines()
    fields = lines[0].split("\t") if lines else []
    text = lambda value: base64.b64decode(value, validate=True).decode("utf-8")
    modern = len(fields) == 11 and fields[:2] == ["H", FORMAT]
    legacy = len(fields) == 8 and fields[:2] == ["H", LEGACY_FORMAT]
    if (not (modern or legacy) or not re.fullmatch(r"(?:1\.)?\d+", fields[2])
            or text(fields[3]) != class_name or not re.fullmatch(r"[0-9a-f]{64}", fields[5])
            or fields[6] != visibility):
        raise ValueError("invalid JVM class inspection identity")
    members = []
    for line in lines[1:-1]:
        parts = line.split("\t")
        if len(parts) != 6 or parts[0] not in ("C", "M") or not parts[4].isdecimal():
            raise ValueError("invalid JVM class member")
        owner, name, descriptor = map(text, parts[1:4])
        _descriptor(descriptor)
        if (parts[0] == "C" and (name != "<init>" or not descriptor.endswith(")V"))) or not owner or not name:
            raise ValueError("invalid JVM class member signature")
        members.append({"kind": "constructor" if parts[0] == "C" else "method", "owner": owner,
            "name": name, "descriptor": descriptor, "modifiers": int(parts[4]),
            "throws": text(parts[5]).split(",") if parts[5] else []})
    if len(members) > 8192 or len(lines) < 2 or lines[-1] != "Z\t" + str(len(members)):
        raise ValueError("JVM class inspection did not finish")
    hierarchy = {}
    if modern:
        if not fields[10].isdecimal():
            raise ValueError("invalid JVM class modifiers")
        hierarchy = {"superclass": text(fields[8]), "interfaces": text(fields[9]).split(",") if fields[9] else [],
                     "modifiers": int(fields[10])}
    return {"class_name": class_name, "java_version": int(fields[2].removeprefix("1.")),
            "resource": text(fields[4]), "resource_sha256": fields[5], "module_name": text(fields[7]),
            "visibility": visibility, **hierarchy, "members": members}


def launcher(recipe: dict, class_path: list[str], class_name: str, visibility: str) -> str:
    from fbv3.jvm.launch import quoted
    cp = ":".join(["/inspection/classes", *("/out/" + name for name in class_path), "/opt/jazzer/jazzer_standalone.jar"])
    lines = ["#!/bin/bash", "set -euo pipefail", "here=/out", 'export FBV3_JVM_RUNTIME="$here"']
    for name, value in sorted(recipe.get("runtime_env", {}).items()):
        lines.append("export " + name + "=" + quoted(value))
    if recipe.get("runtime_setup_sh") or recipe.get("workdir_files"):
        lines += ['work="$(mktemp -d /tmp/fbv3-jvm-inspect.XXXXXXXX)"', 'trap \'rm -rf -- "$work"\' EXIT',
                  'export FBV3_JVM_WORKDIR="$work"']
        for name in recipe.get("workdir_files", []):
            lines += ['mkdir -p -- "$work"/' + shlex.quote(name.rpartition("/")[0] or "."),
                      'cp -a -- "$here"/' + shlex.quote(name) + ' "$work"/' + shlex.quote(name)]
        lines.append('cd -- "$work"')
        if recipe.get("runtime_setup_sh"):
            lines.append('bash "$here/fbv3-jvm-setup.sh"')
        prefix = ""
    else:
        prefix = "exec "
    lines.append(prefix + "java " + " ".join(quoted(arg) for arg in recipe.get("jvm_args", []))
        + " -Xms16m -Xmx256m -XX:ActiveProcessorCount=1 -cp " + shlex.quote(cp)
        + " fbv3.inspect.Fbv3ClassInfo " + shlex.quote(class_name) + " " + shlex.quote(visibility))
    return "\n".join(lines) + "\n"


def execute(ctx: dict, class_name: str, timeout: int, *, include_private: bool = False, build: bool = False) -> dict:
    from fbv3.budget import remaining_timeout
    from fbv3.jvm.evidence import bundle_manifest, save
    from fbv3.jvm.java_tools import command
    from fbv3.jvm.launch import resolve_class_path
    from fbv3.sandbox import docker
    if (not isinstance(class_name, str) or len(class_name) > 1024
            or not re.fullmatch(r"[\w$]+(?:\.[\w$]+)*", class_name) or class_name == "fbv3.inspect.Fbv3ClassInfo"):
        raise ValueError("select a fully qualified JVM binary class name")
    deadline = time.monotonic() + timeout
    cfg, visibility = ctx["jvm_build" if build else "jvm"], "declared" if include_private else "public"
    identity_key = "build_sha256" if build else "runtime_sha256"
    output, workspace = Path(cfg["build_out"]), Path(ctx["ws_root"])
    if bundle_manifest(output) != cfg["runtime_files"]:
        raise ValueError("JVM runtime changed before class inspection")
    toolchain_mount = []
    if build and cfg.get("toolchain_dir"):
        toolchain = Path(cfg["toolchain_dir"])
        if bundle_manifest(toolchain) != cfg["toolchain_files"]:
            raise ValueError("JVM compiler API changed before class inspection")
        toolchain_mount = docker.bind_mount(toolchain, "/opt/jazzer", "ro")
    root = Path(cfg["campaign"]) / "class-inspections" / uuid.uuid4().hex
    root.mkdir(parents=True)
    (root / "classes").mkdir()
    (root / "Fbv3ClassInfo.java").write_text(SOURCE, encoding="utf-8")
    class_path = resolve_class_path(cfg["recipe"], output)
    (root / "run.sh").write_text(launcher(cfg["recipe"], class_path, class_name, visibility), encoding="utf-8")
    def run(args):
        return docker.run_container(["docker", "run", "--rm", *docker.label_args(ctx.get("run_id", ""), "jvm-class-info"),
            "--network", "none", "--user", docker.uid_gid(), "-e", "HOME=/tmp", "--entrypoint", args[0],
            *docker.resource_args(cfg["memory_mb"], cfg["cpus"]), *docker.bind_mount(output, "/out", "ro"),
            *docker.bind_mount(root, "/inspection"), *toolchain_mount, cfg["image"], *args[1:]],
            timeout=remaining_timeout(90, deadline))
    compile_args = ["-g", "-d", "/inspection/classes", "/inspection/Fbv3ClassInfo.java"]
    compiled = run(["javac", "-source", "8", "-target", "8", *compile_args] if build else
                   command(["--release", "8", *compile_args], tool="javac"))
    (root / "compile.log").write_bytes(compiled.stdout + compiled.stderr)
    if compiled.returncode:
        raise RuntimeError("JVM class inspector compilation failed: " + compiled.stderr.decode(errors="replace")[-2000:])
    result = run(["bash", "/inspection/run.sh"])
    (root / "stdout.tsv").write_bytes(result.stdout)
    (root / "stderr.log").write_bytes(result.stderr)
    info, error = {}, ""
    try:
        if result.returncode:
            raise ValueError("target JVM class inspection exited " + str(result.returncode) + ": "
                             + result.stderr.decode(errors="replace")[-3000:])
        info = parse(result.stdout, class_name, visibility)
    except (ValueError, UnicodeError) as exc:
        error = str(exc)
    if bundle_manifest(output) != cfg["runtime_files"]:
        raise ValueError("JVM runtime changed during class inspection")
    if toolchain_mount and bundle_manifest(toolchain) != cfg["toolchain_files"]:
        raise ValueError("JVM compiler API changed during class inspection")
    witness = {"format": FORMAT, identity_key: cfg[identity_key], "image": cfg["image"],
        **({"purpose": "failed-build-repair"} if build else {}),
        "class_path": class_path, "request": {"class_name": class_name, "visibility": visibility},
        "status": "available" if not error else "unavailable", "error": error, "inspection": info,
        "helper_sha256": hashlib.sha256(SOURCE.encode()).hexdigest(),
        "files": bundle_manifest(root)}
    save(root / "witness.json", witness)
    visible = "/ws/" + (root / "witness.json").relative_to(workspace).as_posix()
    members = info.get("members", [])
    return {"ok": not error, "error": error, "witness": visible,
        **{key: value for key, value in info.items() if key != "members"},
        "members": members[:80], "member_count": len(members), "members_truncated": len(members) > 80,
        "note": ("Signatures were resolved in the recorded build image; the final runtime is not established. " if build else "")
            + "Signatures were resolved without initializing the selected class. This is not an execution or security-impact witness."}
