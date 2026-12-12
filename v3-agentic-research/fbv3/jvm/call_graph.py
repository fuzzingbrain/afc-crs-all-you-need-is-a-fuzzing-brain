"""Source-located JVM call candidates from the exact compiled project classes."""
from __future__ import annotations

import base64
import json
from collections import defaultdict, deque
from pathlib import Path

from fbv3.jvm.evidence import digest

# Use the ASM shipped in our pinned JaCoCo CLI, including its support for newer
# class-file versions. No project classes are loaded or initialized.
INVENTORY_SOURCE = r'''import java.io.*;
import java.nio.file.*;
import java.util.*;
import java.util.jar.*;
import java.util.zip.*;
import org.jacoco.cli.internal.asm.*;
public class Fbv3CallGraph {
 static long bytes=0, records=0; static int classes=0; static Set<String> selected;
 static String enc(Object s) { return Base64.getEncoder().encodeToString(String.valueOf(s==null?"":s).getBytes(java.nio.charset.StandardCharsets.UTF_8)); }
 static void row(String type,Object... fields) {
  if (++records>2000000) throw new IllegalStateException("call graph record limit");
  StringJoiner out=new StringJoiner("\t"); out.add(type);
  for(Object field:fields) out.add(enc(field)); System.out.println(out);
 }
 static void read(InputStream in) throws Exception {
  byte[] data=in.readNBytes(4194305); bytes+=data.length;
  if(data.length>4194304 || bytes>536870912 || ++classes>100000) throw new IOException("class inventory size limit");
  new ClassReader(data).accept(new ClassVisitor(Opcodes.ASM9) {
   String owner;
   public void visit(int v,int access,String name,String signature,String parent,String[] interfaces) {
    owner=name; row("C",name,parent,String.join(",",interfaces));
   }
   public MethodVisitor visitMethod(int access,String name,String desc,String signature,String[] exceptions) {
    String caller=owner+"."+name+desc;
    if(!selected.contains(owner.replace('/','.')+"."+name+desc)) return null;
    return new MethodVisitor(Opcodes.ASM9) {
     int line=0,first=0,last=0;
     public void visitLineNumber(int n,Label label) { line=n; first=first==0?n:Math.min(first,n);last=Math.max(last,n); }
     public void visitMethodInsn(int opcode,String target,String name,String desc,boolean itf) {
      row("E",caller,target+"."+name+desc,line,opcode);
     }
     public void visitInvokeDynamicInsn(String name,String desc,Handle bootstrap,Object... args) {
      row("D",caller,bootstrap.getOwner()+"."+bootstrap.getName()+bootstrap.getDesc(),line);
      for(Object arg:args) if(arg instanceof Handle h && h.getTag()>=Opcodes.H_INVOKEVIRTUAL && h.getTag()<=Opcodes.H_INVOKEINTERFACE)
       row("L",caller,h.getOwner()+"."+h.getName()+h.getDesc(),line,h.getTag());
     }
     public void visitEnd() { row("M",caller,first,last,access); }
    };
   }
  },ClassReader.SKIP_FRAMES);
 }
 static void scan(Path path) throws Exception {
  if(Files.isDirectory(path)) {
   Path versioned=path.resolve("META-INF/versions");
   try(var files=Files.walk(path)) {
    for(Path file:(Iterable<Path>)files.filter(p->p.toString().endsWith(".class")&&!p.startsWith(versioned))::iterator)
     if(Files.isRegularFile(file,LinkOption.NOFOLLOW_LINKS)) try(var in=Files.newInputStream(file)){read(in);}
   }
  } else if(path.toString().endsWith(".class")) {
   try(var in=Files.newInputStream(path)){read(in);}
  } else {
   // Analysis may use a newer JDK; select the target JVM's multi-release view.
   int target=Integer.parseInt(System.getProperty("fbv3.targetJavaVersion",Integer.toString(Runtime.version().feature())));
   Runtime.Version version=Runtime.Version.parse(Integer.toString(Math.min(target,JarFile.runtimeVersion().feature())));
   try(JarFile jar=new JarFile(path.toFile(),true,ZipFile.OPEN_READ,version)) {
    for(JarEntry entry:(Iterable<JarEntry>)jar.versionedStream().filter(e->!e.isDirectory()&&e.getName().endsWith(".class")
        &&!e.getName().startsWith("META-INF/versions/"))::iterator)
     try(var in=jar.getInputStream(entry)){read(in);}
   }
  }
 }
 public static void main(String[] args) throws Exception {
  selected=new HashSet<>(Files.readAllLines(Paths.get(args[0])));
  for(int i=1;i<args.length;i++) scan(Paths.get(args[i])); row("Z",classes,bytes,records);
 }
}'''


def _method(value):
    """Convert the binary class name while preserving the JVM descriptor."""
    head, sep, desc = value.partition("(")
    return head.replace("/", ".") + sep + desc


def build_graph(text: str, measured: dict, runtime_sha256: str, project: str) -> dict:
    selected = {row["name"]: row for row in measured["methods"] if row.get("file") and row.get("line", 0) > 0}
    classes, methods, raw, dynamic = {}, {}, [], []
    complete = False
    for line in text.splitlines():
        kind, *encoded = line.split("\t")
        values = [base64.b64decode(item, validate=True).decode("utf-8") for item in encoded]
        if kind == "C" and len(values) == 3:
            name, parent, interfaces = values
            classes[name.replace("/", ".")] = [v.replace("/", ".") for v in (parent, *interfaces.split(",")) if v]
        elif kind == "M" and len(values) == 4:
            name, first, last, access = values
            name = _method(name)
            if name in selected:
                row = selected[name]
                methods[name] = {"name": name, "file": project + "/" + row["file"],
                    "line": int(first) or row["line"], "end_line": max(int(last), row["line"]),
                    "executed": bool(row["covered"]), "access": int(access)}
        elif kind in ("E", "L") and len(values) == 4:
            caller, target, line, opcode = values
            raw.append((_method(caller), _method(target), int(line), int(opcode), kind))
        elif kind == "D" and len(values) == 3:
            caller, bootstrap, line = values
            dynamic.append({"caller": _method(caller), "bootstrap": _method(bootstrap), "line": int(line)})
        elif kind == "Z" and len(values) == 3:
            complete = True
    if not complete:
        raise ValueError("JVM bytecode inventory did not finish")
    by_signature = defaultdict(list)
    for name in methods:
        owner, member = name.partition("(")[0].rsplit(".", 1)
        by_signature[member + "(" + name.partition("(")[2]].append((owner, name))
    ancestry = {}
    def bases(owner):
        if owner not in ancestry:
            seen, todo = set(), [owner]
            while todo:
                current = todo.pop()
                if current not in seen:
                    seen.add(current)
                    todo.extend(classes.get(current, ()))
            ancestry[owner] = seen
        return ancestry[owner]
    edges, seen = [], set()
    truncated = False
    for caller, target, line, opcode, kind in raw:
        if caller not in methods or line < 1:
            continue
        head, _, desc = target.partition("(")
        owner, member = head.rsplit(".", 1)
        candidates = [(target, "bytecode")] if target in methods else []
        if opcode in (182, 185) or kind == "L" and opcode in (5, 9):
            candidates.extend((name, "virtual_dispatch_candidate") for cls, name in by_signature.get(member + "(" + desc, ())
                              if owner in bases(cls) and name != target)
        elif target not in methods and member != "<init>":
            candidates.extend((name, "inherited_method_candidate") for cls, name in by_signature.get(member + "(" + desc, ())
                              if cls in bases(owner))
        if len(candidates) > 256:
            candidates = candidates[:256]
            truncated = True
        for callee, source in candidates:
            identity = (caller, callee, line, source)
            if identity not in seen:
                seen.add(identity)
                edges.append({"caller": caller, "callee": callee, "callsite": methods[caller]["file"] + ":" + str(line),
                              "source": "lambda_handle" if kind == "L" and source == "bytecode" else source})
    return {"format": "fbv3-jvm-call-graph-v1", "runtime_sha256": runtime_sha256,
            "methods": methods, "edges": edges, "class_parents": classes,
            "dynamic_calls": [row for row in dynamic if row["caller"] in methods], "truncated": truncated,
            "note": "Bytecode and hierarchy edges are candidates; reflection and runtime dispatch need execution witnesses."}


def query(graph: dict, function: str, source_file: str = "", depth: int = 2, direction: str = "callees") -> dict:
    if direction not in ("callees", "callers", "both"):
        raise ValueError("direction must be callees, callers, or both")
    methods = graph["methods"]
    requested_file = source_file.removeprefix("/src/")
    roots = [row for name, row in methods.items() if function in (name, name.partition("(")[0])
             and (not requested_file or row["file"] == requested_file or row["file"].endswith("/" + requested_file))]
    if len(roots) != 1:
        return {"ok": False, "error": "select one compiled JVM method using its descriptor and source_file", "candidates": roots[:20]}
    adjacent = defaultdict(list)
    for edge in graph["edges"]:
        if direction in ("callees", "both"):
            adjacent[edge["caller"]].append((edge, edge["callee"]))
        if direction in ("callers", "both"):
            adjacent[edge["callee"]].append((edge, edge["caller"]))
    pending, visited, nodes, edges, edge_ids = deque([(roots[0]["name"], 0)]), set(), [], [], set()
    maximum = max(0, min(4, int(depth)))
    while pending and len(nodes) < 64 and len(edges) < 128:
        name, level = pending.popleft()
        if name in visited:
            continue
        visited.add(name)
        nodes.append(methods[name])
        if level >= maximum:
            continue
        for edge, neighbor in adjacent[name]:
            identity = (edge["caller"], edge["callee"], edge["callsite"], edge["source"])
            if identity in edge_ids:
                continue
            edge_ids.add(identity)
            edges.append(edge)
            pending.append((neighbor, level + 1))
            if len(edges) == 128:
                break
    return {"ok": True, "source": "compiled_jvm_call_candidates", "runtime_sha256": graph["runtime_sha256"],
            "direction": direction, "nodes": nodes, "edges": edges, "indexed_functions": len(methods),
            "truncated": graph["truncated"] or bool(pending), "note": graph["note"]}


def query_context(server, function, source_file="", depth=2, direction="callees"):
    ctx = server.CTX["jvm"]
    path = Path(ctx.get("call_graph", ""))
    if not path.is_file() or digest(path) != ctx.get("call_graph_sha256"):
        raise ValueError("compiled JVM call graph is missing or changed")
    graph = json.loads(path.read_text())
    if graph.get("runtime_sha256") != ctx["runtime_sha256"]:
        raise ValueError("compiled JVM call graph belongs to another runtime")
    return query(graph, function, source_file, depth, direction)
