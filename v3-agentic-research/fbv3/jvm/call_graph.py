"""Source-located JVM call candidates from the exact compiled project classes."""
from __future__ import annotations

import base64
import hashlib
import json
from functools import lru_cache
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
 static long bytes=0, records=0; static int classes=0; static Set<String> selected,selectedOwners;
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
   String owner; boolean mapped; int classAccess;
   public void visit(int v,int access,String name,String signature,String parent,String[] interfaces) {
    owner=name;classAccess=access;row("C",name,parent,String.join(",",interfaces));
   }
   public void visitSource(String source,String debug) {
    mapped=debug!=null && debug.startsWith("SMAP") && selectedOwners.contains(owner);
    if(mapped) row("S",owner,source,debug);
   }
   public MethodVisitor visitMethod(int access,String name,String desc,String signature,String[] exceptions) {
    String caller=owner+"."+name+desc;
     boolean wanted=selected.contains(owner.replace('/','.')+"."+name+desc);
     if(!wanted&&!selectedOwners.contains(owner)&&(classAccess&Opcodes.ACC_SYNTHETIC)==0&&(access&(Opcodes.ACC_SYNTHETIC|Opcodes.ACC_BRIDGE))==0)return null;
    return new MethodVisitor(Opcodes.ASM9) {
     int line=0,first=0,last=0; Set<Integer> lines=wanted&&mapped?new TreeSet<>():null;
     public void visitLineNumber(int n,Label label) { line=n;if(lines!=null)lines.add(n);first=first==0?n:Math.min(first,n);last=Math.max(last,n); }
     public void visitMethodInsn(int opcode,String target,String name,String desc,boolean itf) {
      row("E",caller,target+"."+name+desc,line,opcode);
     }
     public void visitInvokeDynamicInsn(String name,String desc,Handle bootstrap,Object... args) {
      row("D",caller,bootstrap.getOwner()+"."+bootstrap.getName()+bootstrap.getDesc(),line);
      for(Object arg:args) if(arg instanceof Handle h && h.getTag()>=Opcodes.H_INVOKEVIRTUAL && h.getTag()<=Opcodes.H_INVOKEINTERFACE)
       row("L",caller,h.getOwner()+"."+h.getName()+h.getDesc(),line,h.getTag());
     }
     public void visitEnd() { if(!wanted){row("U",caller,first,last,access);return;}if(lines==null){row("M",caller,first,last,access);return;}StringJoiner values=new StringJoiner(",");for(int n:lines)values.add(Integer.toString(n));row("M",caller,first,last,access,values); }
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
  selectedOwners=new HashSet<>();for(String method:selected){int end=method.indexOf('('),dot=method.lastIndexOf('.',end);if(dot>0)selectedOwners.add(method.substring(0,dot).replace('.','/'));}
  for(int i=1;i<args.length;i++) scan(Paths.get(args[i])); row("Z",classes,bytes,records);
 }
}'''


def _method(value):
    """Convert the binary class name while preserving the JVM descriptor."""
    head, sep, desc = value.partition("(")
    return head.replace("/", ".") + sep + desc


def _bridge_targets(start, methods, transit, outgoing, resolve):
    """Keep one bounded compiled path through source-unmapped intermediates."""
    pending, visited, queued, found = deque([(start, (start,), ())]), set(), {start}, {}
    checked, truncated = 0, False
    while pending and len(visited) < 64 and checked < 256 and len(found) < 128:
        node, via, path = pending.popleft()
        if node in visited:
            continue
        visited.add(node)
        for _, target, line, opcode, kind in outgoing.get(node, ()):
            checked += 1
            if checked > 256:
                truncated = True
                break
            for callee, source in resolve(target, opcode, kind):
                step = {"caller": node, "declared_target": target, "resolved_target": callee,
                        "bytecode_line": line, "source": source}
                if callee in methods:
                    found.setdefault(callee, {"callee": callee, "via": list(via), "path": [*path, step]})
                    if len(found) >= 128:
                        truncated = True
                        break
                elif callee in transit and callee not in queued:
                    if len(via) < 4 and len(queued) < 64:
                        queued.add(callee)
                        pending.append((callee, (*via, callee), (*path, step)))
                    else:
                        truncated = True
            if len(found) >= 128:
                break
    return list(found.values()), truncated or bool(pending)


def build_graph(text: str, measured: dict, runtime_sha256: str, project: str, *, source_root: Path | None = None) -> dict:
    from fbv3.jvm.smap import kotlin_source_map
    selected = {row["name"]: row for row in measured["methods"] if row.get("file") and row.get("line", 0) > 0}
    classes, methods, definitions, transit, raw, dynamic, maps, source_debug = {}, {}, {}, {}, [], [], {}, {}
    complete = False
    for line in text.splitlines():
        kind, *encoded = line.split("\t")
        values = [base64.b64decode(item, validate=True).decode("utf-8") for item in encoded]
        if kind == "C" and len(values) == 3:
            name, parent, interfaces = values
            classes[name.replace("/", ".")] = [v.replace("/", ".") for v in (parent, *interfaces.split(",")) if v]
        elif kind == "S" and len(values) == 3:
            owner, filename, debug = values
            identity = owner.replace("/", ".")
            signature = (filename, hashlib.sha256(debug.encode()).hexdigest())
            if identity in source_debug:
                if source_debug[identity] != signature:
                    raise ValueError("conflicting JVM source-debug inventory")
                continue
            source_debug[identity] = signature
            mapped = kotlin_source_map(debug, owner, filename)
            if mapped is not None:
                maps[identity] = mapped
        elif kind == "M" and len(values) in (4, 5):
            name, first, last, access = values[:4]
            name = _method(name)
            if name in selected:
                lines = [int(n) for n in values[4].split(",") if n] if len(values) == 5 else [int(first), int(last)]
                if len(lines) > 65536 or any(n < 0 or n > 65535 for n in lines):
                    raise ValueError("invalid JVM line-number inventory")
                definitions[name] = (int(first), int(last), int(access), [n for n in lines if n])
        elif kind == "U" and len(values) == 4:
            name, first, last, access = values
            transit[_method(name)] = {"access": int(access), "bytecode_line_range": [int(first), int(last)]}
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
    root = source_root.resolve() if source_root is not None else None
    file_lines, line_cache = {}, {}
    remapped, unresolved, omitted_methods, omitted_callsites = set(), set(), 0, 0
    def line_limit(filename):
        if root is None:
            return None
        if filename not in file_lines:
            path = (root / filename).resolve()
            if not path.is_relative_to(root) or not path.is_file():
                file_lines[filename] = 0
            else:
                with path.open(encoding=measured.get("source_mapping", {}).get("source_encoding", "utf-8"), errors="replace") as stream:
                    file_lines[filename] = sum(1 for _ in stream)
        return file_lines[filename]
    def source_line(method, line):
        if line < 1:
            return None
        owner = method.partition("(")[0].rsplit(".", 1)[0]
        filename = selected[method]["file"]
        key = (owner, filename, line)
        if key not in line_cache:
            mapper = maps.get(owner)
            value = mapper.caller_line(line) if mapper is not None else line
            limit = line_limit(filename)
            if value is None or value < 1 or limit is not None and value > limit:
                value = None
                unresolved.add(key)
            elif value != line:
                remapped.add(key)
            line_cache[key] = value
        return line_cache[key]
    for name, (first, last, access, lines) in definitions.items():
        row = selected[name]
        mapped = [value for n in lines if (value := source_line(name, n)) is not None]
        if not mapped and not lines:
            fallback = source_line(name, row["line"])
            mapped = [fallback] if fallback is not None else []
        if not mapped:
            omitted_methods += 1
            continue
        methods[name] = {"name": name, "file": project + "/" + row["file"],
            "line": min(mapped), "end_line": max(mapped), "executed": bool(row["covered"]), "access": access}
        if (first or row["line"], max(last, row["line"])) != (min(mapped), max(mapped)):
            methods[name]["bytecode_line_range"] = [first, last]
    for name, (first, last, access, _) in definitions.items():
        if name not in methods:
            transit[name] = {"access": access, "bytecode_line_range": [first, last]}
    for name in methods:
        transit.pop(name, None)
    indexed = dict.fromkeys((*methods, *transit))
    by_signature = defaultdict(list)
    for name in indexed:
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
    truncated = False
    def resolve(target, opcode, kind):
        nonlocal truncated
        head, _, desc = target.partition("(")
        owner, member = head.rsplit(".", 1)
        candidates = [(target, "bytecode")] if target in indexed else []
        if opcode in (182, 185) or kind == "L" and opcode in (5, 9):
            candidates.extend((name, "virtual_dispatch_candidate") for cls, name in by_signature.get(member + "(" + desc, ())
                              if owner in bases(cls) and name != target)
        elif target not in indexed and member != "<init>":
            candidates.extend((name, "inherited_method_candidate") for cls, name in by_signature.get(member + "(" + desc, ())
                              if cls in bases(owner))
        if len(candidates) > 256:
            candidates = candidates[:256]
            truncated = True
        return candidates
    outgoing = defaultdict(list)
    for row in raw:
        if row[0] in transit:
            outgoing[row[0]].append(row)
    @lru_cache(maxsize=2048)
    def bridge(start):
        nonlocal truncated
        found, limited = _bridge_targets(start, methods, transit, outgoing, resolve)
        truncated |= limited
        return found
    edges, seen = [], set()
    collapsed = 0
    for caller, target, bytecode_line, opcode, kind in raw:
        if caller not in methods or bytecode_line < 1:
            continue
        line = source_line(caller, bytecode_line)
        if line is None:
            omitted_callsites += 1
            continue
        candidates = resolve(target, opcode, kind)
        for callee, source in candidates:
            if callee in transit:
                for result in bridge(callee):
                    identity = (caller, result["callee"], line, "compiled_bridge_candidate", tuple(result["via"]))
                    if identity in seen:
                        continue
                    seen.add(identity)
                    collapsed += 1
                    entry = {"caller": caller, "declared_target": target, "resolved_target": callee,
                             "bytecode_line": bytecode_line, "source": source}
                    edges.append({"caller": caller, "callee": result["callee"],
                        "callsite": methods[caller]["file"] + ":" + str(line), "source": "compiled_bridge_candidate",
                        "via": result["via"], "bridge_path": [entry, *result["path"]],
                        **({"bytecode_line": bytecode_line} if bytecode_line != line else {})})
                continue
            identity = (caller, callee, line, source)
            if identity not in seen:
                seen.add(identity)
                edges.append({"caller": caller, "callee": callee, "callsite": methods[caller]["file"] + ":" + str(line),
                              "source": "lambda_handle" if kind == "L" and source == "bytecode" else source,
                              **({"bytecode_line": bytecode_line} if bytecode_line != line else {})})
    located_dynamic = []
    for row in dynamic:
        if row["caller"] not in methods:
            continue
        line = source_line(row["caller"], row["line"])
        if line is None:
            omitted_callsites += 1
        else:
            located_dynamic.append({**row, "line": line,
                **({"bytecode_line": row["line"]} if row["line"] != line else {})})
    errors = [{"class": name, "error": mapper.error} for name, mapper in sorted(maps.items()) if mapper.error]
    return {"format": "fbv3-jvm-call-graph-v1", "runtime_sha256": runtime_sha256,
            "methods": methods, "edges": edges, "class_parents": classes,
            "dynamic_calls": located_dynamic, "truncated": truncated,
            "unmapped_calls": {"methods": len(transit), "collapsed_edges": collapsed,
                "limits": {"depth": 4, "methods": 64, "calls": 256, "targets": 128}},
            "source_mapping": {"format": "fbv3-jvm-call-source-v1", "source_bounds_checked": root is not None,
                "kotlin_classes": len(maps), "legacy_kotlin_classes": sum(mapper.legacy for mapper in maps.values()),
                "remapped_lines": len(remapped), "unresolved_lines": len(unresolved),
                "omitted_methods": omitted_methods, "omitted_callsites": omitted_callsites,
                "errors": errors[:10], "errors_truncated": len(errors) > 10},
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
            identity = (edge["caller"], edge["callee"], edge["callsite"], edge["source"], tuple(edge.get("via", ())))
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
