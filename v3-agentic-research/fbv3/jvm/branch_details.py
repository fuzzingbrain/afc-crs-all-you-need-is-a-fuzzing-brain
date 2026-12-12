"""Recover exact outgoing bytecode edges from pinned JaCoCo probe data."""
from __future__ import annotations

import base64
import gzip
import hashlib
import json
import re
from functools import lru_cache
from pathlib import Path

from fbv3.jvm.java_tools import command as analysis_java, jar_view_args

MAIN = "org.jacoco.cli.internal.core.internal.analysis.Fbv3BranchDetails"
SOURCE = r'''package org.jacoco.cli.internal.core.internal.analysis;
import java.io.*;
import java.lang.reflect.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.util.*;
import java.util.jar.*;
import java.util.zip.*;
import org.jacoco.cli.internal.asm.*;
import org.jacoco.cli.internal.asm.tree.*;
import org.jacoco.cli.internal.core.internal.flow.*;
import org.jacoco.cli.internal.core.internal.data.CRC64;
import org.jacoco.cli.internal.core.tools.ExecFileLoader;
import org.jacoco.cli.internal.core.data.ExecutionData;
import org.jacoco.cli.internal.core.analysis.Analyzer;
import org.jacoco.cli.internal.core.analysis.CoverageBuilder;
import org.jacoco.cli.internal.core.analysis.IClassCoverage;
import org.jacoco.cli.internal.report.*;
import org.jacoco.cli.internal.report.xml.XMLFormatter;
public final class Fbv3BranchDetails {
 static final Field COVERED, CURRENT;
 static {try {
  COVERED=Instruction.class.getDeclaredField("coveredBranches");COVERED.setAccessible(true);
  CURRENT=MethodAnalyzer.class.getDeclaredField("currentNode");CURRENT.setAccessible(true);
 } catch(ReflectiveOperationException e){throw new ExceptionInInitializerError(e);}}
 static ExecFileLoader loader=new ExecFileLoader(); static PrintWriter out;
 static PrintWriter selected;static CoverageBuilder reportCoverage;static Analyzer reportAnalyzer;
 static int reportClasses=0;static long receiptBytes=0;
 static Map<String,String> seen=new HashMap<>();
 static long bytes=0,edges=0;static Runtime.Version version;
 static String b64(String value){return Base64.getEncoder().encodeToString(value.getBytes(StandardCharsets.UTF_8));}
 static String hash(byte[] value)throws Exception{return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(value));}
 static int target(AbstractInsnNode node,Map<AbstractInsnNode,Integer> offsets){
  for(AbstractInsnNode n=node;n!=null;n=n.getNext())if(n.getOpcode()>=0)return offsets.getOrDefault(n,-1);
  return -1;
 }
 static final class Edge {
  final int number,destination;final String kind;boolean defaultCase;final List<Integer> keys=new ArrayList<>();
  Edge(int n,int d,String k){number=n;destination=d;kind=k;}
 }
 static String bounded(String text){
  text=text.replace("\\","\\\\").replace("\n","\\n").replace("\r","\\r").replace("\t","\\t").replace("\0","\\0");
  return text.length()>384?text.substring(0,381)+"...":text;
 }
 static String local(MethodNode method,int slot,int position,Map<AbstractInsnNode,Integer> offsets,int size){
  String result="slot="+slot;
  if(method.localVariables!=null)for(LocalVariableNode value:method.localVariables){
   int start=target(value.start,offsets),end=target(value.end,offsets);if(end<0)end=size;
   if(value.index==slot&&start>=0&&position>=start&&position<end)return result+" "+value.name+":"+value.desc;
  }
  return result;
 }
 static String operand(MethodNode method,AbstractInsnNode operation,Map<AbstractInsnNode,Integer> offsets,int size){
  int position=offsets.get(operation);
  if(operation instanceof VarInsnNode value)return local(method,value.var,position,offsets,size);
  if(operation instanceof IincInsnNode value)return local(method,value.var,position,offsets,size)+" increment="+value.incr;
  if(operation instanceof IntInsnNode value)return Integer.toString(value.operand);
  if(operation instanceof TypeInsnNode value)return value.desc;
  if(operation instanceof FieldInsnNode value)return value.owner+"."+value.name+":"+value.desc;
  if(operation instanceof MethodInsnNode value)return value.owner+"."+value.name+value.desc;
  if(operation instanceof InvokeDynamicInsnNode value)return value.name+value.desc;
  if(operation instanceof LdcInsnNode value)return (value.cst instanceof String?"string=":"constant=")+String.valueOf(value.cst);
  if(operation instanceof JumpInsnNode value)return "instruction="+target(value.label,offsets);
  if(operation instanceof MultiANewArrayInsnNode value)return value.desc+" dimensions="+value.dims;
  return "";
 }
 static String context(MethodNode method,AbstractInsnNode operation,Map<AbstractInsnNode,Integer> offsets,int size){
  List<AbstractInsnNode> nodes=new ArrayList<>();
  for(AbstractInsnNode n=operation;n!=null&&nodes.size()<7;n=n.getPrevious())if(n.getOpcode()>=0)nodes.add(n);
  Collections.reverse(nodes);StringJoiner result=new StringJoiner("\n");
  for(AbstractInsnNode n:nodes)result.add(offsets.get(n)+"\t"+n.getOpcode()+"\t"+b64(bounded(operand(method,n,offsets,size))));
  return result.toString();
 }
 static void emit(String owner,String method,MethodNode node,Map<AbstractInsnNode,Instruction> measured,
                  Map<AbstractInsnNode,Boolean> switches)throws Exception {
  Map<AbstractInsnNode,Integer> offsets=new IdentityHashMap<>();int next=0;
  for(AbstractInsnNode operation:node.instructions)if(operation.getOpcode()>=0)offsets.put(operation,next++);
  for(AbstractInsnNode operation:node.instructions){
   Instruction status=measured.get(operation);
   if(status==null||status.getBranchCounter().getTotalCount()<2)continue;
   int index=offsets.get(operation);List<Edge> outgoing=new ArrayList<>();
   if(operation instanceof JumpInsnNode jump){
    outgoing.add(new Edge(0,index+1,"fallthrough"));outgoing.add(new Edge(1,target(jump.label,offsets),"jump"));
   }else if(operation instanceof TableSwitchInsnNode||operation instanceof LookupSwitchInsnNode){
    boolean probed=switches.get(operation);LabelNode fallback;List<LabelNode> labels;List<Integer> keys;
    if(operation instanceof TableSwitchInsnNode table){
     fallback=table.dflt;labels=table.labels;keys=new ArrayList<>();for(int i=0;i<labels.size();i++)keys.add(table.min+i);
    }else{LookupSwitchInsnNode lookup=(LookupSwitchInsnNode)operation;fallback=lookup.dflt;labels=lookup.labels;keys=lookup.keys;}
    Map<LabelNode,Edge> selected=new LinkedHashMap<>();Edge first=new Edge(0,target(fallback,offsets),"switch");first.defaultCase=true;selected.put(fallback,first);
    for(int i=0;i<labels.size();i++){
     LabelNode label=labels.get(i);Edge edge=selected.get(label);
     if(edge==null){edge=new Edge(probed?i+1:selected.size(),target(label,offsets),"switch");selected.put(label,edge);}
     edge.keys.add(keys.get(i));
    }
    outgoing.addAll(selected.values());
   }else throw new IOException("unknown branching instruction "+operation.getOpcode());
   BitSet covered=(BitSet)COVERED.get(status);BitSet valid=new BitSet();
   if(outgoing.size()!=status.getBranchCounter().getTotalCount())throw new IOException("JaCoCo edge inventory differs");
   out.println("D\t"+b64(owner)+"\t"+b64(method)+"\t"+index+"\t"+b64(context(node,operation,offsets,next)));
   for(Edge edge:outgoing){
    valid.set(edge.number);if(edge.destination<0||++edges>500000)throw new IOException("invalid or oversized edge inventory");
    String cases=(edge.defaultCase?"default;":"")+String.join(",",edge.keys.stream().map(Object::toString).toList());
    out.println("B\t"+b64(owner)+"\t"+b64(method)+"\t"+index+"\t"+status.getLine()+"\t"+operation.getOpcode()
      +"\t"+edge.number+"\t"+edge.destination+"\t"+(covered.get(edge.number)?1:0)+"\t"+edge.kind+"\t"+b64(cases));
   }
   BitSet unexpected=(BitSet)covered.clone();unexpected.andNot(valid);
   if(!unexpected.isEmpty())throw new IOException("JaCoCo covered an unknown edge");
  }
 }
 static void analyze(InputStream input,String location)throws Exception {
  byte[] data=input.readNBytes(4194305);bytes+=data.length;
  if(data.length>4194304||bytes>536870912||seen.size()>=100000)throw new IOException("class inventory size limit");
  String sha=hash(data);
  if(reportAnalyzer!=null){
   if(++reportClasses>100000)throw new IOException("coverage class inventory size limit");
   reportAnalyzer.analyzeClass(data,location);
   String row="C\t"+b64(location)+"\t"+sha;receiptBytes+=row.length()+1;
   if(location.length()>8192||receiptBytes>67108864)throw new IOException("coverage receipt size limit");
   selected.println(row);
  }
  ClassReader reader=new ClassReader(data);if((reader.getAccess()&Opcodes.ACC_MODULE)!=0)return;
  String owner=reader.getClassName();
  String previous=seen.putIfAbsent(owner,sha);if(previous!=null){if(!previous.equals(sha))throw new IOException("duplicate class bytes: "+owner);return;}
  long id=CRC64.classId(data);ExecutionData execution=loader.getExecutionDataStore().get(id);
  if(execution==null&&loader.getExecutionDataStore().contains(owner))throw new IOException("executed class bytes differ: "+owner);
  boolean[] probes=execution==null?null:execution.getProbes();
  String[] sourceName={"",""};reader.accept(new ClassVisitor(Opcodes.ASM9){public void visitSource(String source,String debug){sourceName[0]=source==null?"":source;sourceName[1]=debug!=null&&debug.startsWith("SMAP")?debug:"";}},ClassReader.SKIP_CODE|ClassReader.SKIP_FRAMES);
  out.println("C\t"+b64(owner)+"\t"+sha+"\t"+b64(sourceName[0])+"\t"+b64(location)+"\t"+b64(sourceName[1]));
  ClassProbesVisitor visitor=new ClassProbesVisitor(){
   public void visitTotalProbeCount(int count){if(probes!=null&&probes.length!=count)throw new IllegalStateException("execution probe count differs: "+owner);}
   public MethodProbesVisitor visitMethod(int access,String name,String desc,String signature,String[] exceptions){
    InstructionsBuilder builder=new InstructionsBuilder(probes);Map<AbstractInsnNode,Boolean> switches=new IdentityHashMap<>();
    return new MethodAnalyzer(builder){
     void mark(boolean probed){try{switches.put((AbstractInsnNode)CURRENT.get(this),probed);}catch(ReflectiveOperationException e){throw new IllegalStateException(e);}}
     public void visitTableSwitchInsn(int min,int max,Label fallback,Label... labels){mark(false);super.visitTableSwitchInsn(min,max,fallback,labels);}
     public void visitLookupSwitchInsn(Label fallback,int[] keys,Label[] labels){mark(false);super.visitLookupSwitchInsn(fallback,keys,labels);}
     public void visitTableSwitchInsnWithProbes(int min,int max,Label fallback,Label[] labels,IFrame frame){mark(true);super.visitTableSwitchInsnWithProbes(min,max,fallback,labels,frame);}
     public void visitLookupSwitchInsnWithProbes(Label fallback,int[] keys,Label[] labels,IFrame frame){mark(true);super.visitLookupSwitchInsnWithProbes(fallback,keys,labels,frame);}
     public void accept(MethodNode node,MethodVisitor target){
      super.accept(node,target);
      try{emit(owner,name+desc,node,builder.getInstructions(),switches);}catch(Exception e){throw new IllegalStateException(e);}
     }
    };
   }
  };
  reader.accept(new ClassProbesAdapter(visitor,false),ClassReader.EXPAND_FRAMES);
 }
 static void scan(Path path)throws Exception{
  if(Files.isDirectory(path)){
   Path versioned=path.resolve("META-INF/versions");
   try(var entries=Files.walk(path)){
    for(Path p:(Iterable<Path>)entries.filter(p->p.toString().endsWith(".class")&&!p.startsWith(versioned))::iterator)
     if(Files.isRegularFile(p,LinkOption.NOFOLLOW_LINKS))try(var input=Files.newInputStream(p)){analyze(input,p.toString());}
   }
  }else if(path.toString().endsWith(".class")){
   try(var input=Files.newInputStream(path)){analyze(input,path.toString());}
  }else try(JarFile jar=new JarFile(path.toFile(),true,ZipFile.OPEN_READ,version)){
   for(JarEntry entry:(Iterable<JarEntry>)jar.versionedStream().filter(e->!e.isDirectory()&&e.getName().endsWith(".class")&&!e.getName().startsWith("META-INF/versions/"))::iterator)
    try(var input=jar.getInputStream(entry)){analyze(input,path+"!/"+entry.getRealName());}
  }
 }
 public static void main(String[] args)throws Exception{
  int target=Integer.parseInt(System.getProperty("fbv3.targetJavaVersion",Integer.toString(Runtime.version().feature())));
  version=Runtime.Version.parse(Integer.toString(Math.min(target,JarFile.runtimeVersion().feature())));
  loader.load(Paths.get(args[0]).toFile());
  int start=2;String xml=null;
  if(args.length>4&&"--report".equals(args[2])){
   xml=args[3];selected=new PrintWriter(Files.newBufferedWriter(Paths.get(args[4])));
   selected.println("V\t"+target+"\t"+version.feature());
   reportCoverage=new CoverageBuilder();reportAnalyzer=new Analyzer(loader.getExecutionDataStore(),reportCoverage);start=5;
  }
  try(var writer=new PrintWriter(Files.newBufferedWriter(Paths.get(args[1])));PrintWriter selectionWriter=selected){
   out=writer;out.println("V\t3\t"+target+"\t"+version.feature());
   for(int i=start;i<args.length;i++)scan(Paths.get(args[i]));
   out.println("Z\t"+seen.size()+"\t"+edges+"\t"+bytes);
   if(selected!=null)selected.println("Z\t"+reportClasses+"\t"+bytes);
  }
  if(reportCoverage!=null){
   if(!reportCoverage.getNoMatchClasses().isEmpty())throw new IOException("JaCoCo class bytes differ from the executed JVM: "+
    reportCoverage.getNoMatchClasses().stream().limit(20).map(IClassCoverage::getName).toList());
   try(var output=Files.newOutputStream(Paths.get(xml))){
    IReportVisitor visitor=new XMLFormatter().createVisitor(output);
    visitor.visitInfo(loader.getSessionInfoStore().getInfos(),loader.getExecutionDataStore().getContents());
    visitor.visitBundle(reportCoverage.getBundle("FBv3"),new MultiSourceFileLocator(4));visitor.visitEnd();
   }
  }
 }
}'''

# Keep earlier independently checked decoder sources accepted across upgrades.
VALIDATED_SOURCES = frozenset({
    "279616b3f04b5f4ed6034df854c85d06bcc46733db752a6e28c25e08d5572ebf",
    "1d2da84a041c830b834727c957ccbf33c602d0ef7c270d33bb867cf4135c302b",
    "f8afe5eadeb82bcb497915e3280670cf33488636f9a728b2e8d5f5325c00c755",
    "03fe7fba657b328626b8234e38da3d1d2065a39a32326154e6eed935918f864f",
})


def compile_command(output: Path, guest_output: str) -> list[str]:
    (output / "Fbv3BranchDetails.java").write_text(SOURCE, encoding="utf-8")
    return analysis_java(["--release", "17", "-cp", "/opt/jazzer/jacococli.jar", "-d", guest_output + "/classes",
                          guest_output + "/Fbv3BranchDetails.java"], tool="javac")


def command(recipe: dict, tools_path: str, execution: str, output: str, *, report_prefix: str = "") -> list[str]:
    return analysis_java([*jar_view_args(recipe), "-Xmx768m", "-XX:ActiveProcessorCount=1", "-cp",
        "/opt/jazzer/jacococli.jar:" + tools_path + "/classes", MAIN, execution, output,
        *(["--report", report_prefix + ".xml", report_prefix + "-classfiles.tsv"] if report_prefix else []),
        *("/out/" + path for path in recipe["project_classes"])], target_version=True)


OPCODES = dict(zip(range(153, 167), ("IFEQ", "IFNE", "IFLT", "IFGE", "IFGT", "IFLE",
    "IF_ICMPEQ", "IF_ICMPNE", "IF_ICMPLT", "IF_ICMPGE", "IF_ICMPGT", "IF_ICMPLE", "IF_ACMPEQ", "IF_ACMPNE")))
OPCODES.update({170: "TABLESWITCH", 171: "LOOKUPSWITCH", 198: "IFNULL", 199: "IFNONNULL"})


def parse(path: Path, execution: Path, methods: list[dict], *, source_root: Path | None = None,
          source_encoding: str = "utf-8") -> dict:
    """Accept only complete raw receipts; map edges to already matched sources."""
    with (gzip.open(path, "rb") if path.suffix == ".gz" else path.open("rb")) as stream:
        raw = stream.read(128 * 1024 * 1024 + 1)
    if len(raw) > 128 * 1024 * 1024:
        raise ValueError("JVM branch receipt is too large")
    lines = raw.decode("ascii").splitlines()
    if len(lines) < 2 or not re.fullmatch(r"V\t[123]\t[0-9]+\t[0-9]+", lines[0]):
        raise ValueError("JVM branch receipt has no supported header")
    footer = lines[-1].split("\t")
    if len(footer) != 4 or footer[0] != "Z" or not all(value.isdecimal() for value in footer[1:]):
        raise ValueError("JVM branch receipt is incomplete")
    version = int(lines[0].split("\t")[1])
    if version >= 3 and source_root is None:
        raise ValueError("JVM branch source mapping requires the frozen project source")
    root = source_root.resolve() if source_root is not None else None
    classes, records, identifiers, contexts, decoded_contexts = {}, [], set(), {}, {}
    selected = {row["name"]: row["file"] for row in methods if row.get("file")}
    selected_owners = {name.partition("(")[0].rsplit(".", 1)[0].replace(".", "/") for name in selected}
    maps, limits, located, remapped, unresolved = {}, {}, {}, set(), set()
    edge_count = 0
    def decoded(value, limit=65536):
        result = base64.b64decode(value, validate=True).decode("utf-8")
        if len(result) > limit or "\0" in result:
            raise ValueError("invalid JVM branch receipt text")
        return result
    @lru_cache(maxsize=2048)
    def small_symbol(value):
        return decoded(value)
    def symbol(value):
        return small_symbol(value) if len(value) <= 4096 else decoded(value)
    def prefix(sha, name):
        return json.dumps([sha, name], separators=(",", ":")).encode()[:-1] + b","
    cached_prefix = lru_cache(maxsize=1024)(prefix)
    def source_line(owner, name, line):
        filename = selected[name]
        key = (owner, filename, line)
        if key not in located:
            mapper = maps.get(owner)
            value = mapper.caller_line(line) if mapper is not None else line
            if filename not in limits:
                file = (root / filename).resolve()
                if not file.is_relative_to(root) or not file.is_file():
                    limits[filename] = 0
                else:
                    with file.open(encoding=source_encoding, errors="replace") as stream:
                        limits[filename] = sum(1 for _ in stream)
            if value is None or not 1 <= value <= limits[filename]:
                value = 0
                unresolved.add(key)
            elif value != line:
                remapped.add(key)
            located[key] = value
        return located[key]
    for line in lines[1:-1]:
        fields = line.split("\t")
        if fields[0] == "C" and len(fields) == (6 if version >= 3 else 5):
            owner, sha, source, location = symbol(fields[1]), fields[2], decoded(fields[3]), decoded(fields[4])
            if owner in classes or not owner or not re.fullmatch(r"[0-9a-f]{64}", sha) or not location:
                raise ValueError("invalid JVM branch class identity")
            classes[owner] = {"sha256": sha, "source": source}
            if version >= 3:
                from fbv3.jvm.smap import MAX_TEXT, kotlin_source_map
                debug = decoded(fields[5], MAX_TEXT)
                if owner in selected_owners and (mapper := kotlin_source_map(debug, owner, source)) is not None:
                    maps[owner] = mapper
            continue
        if fields[0] == "D" and len(fields) == 5 and version >= 2:
            owner, method, position = symbol(fields[1]), symbol(fields[2]), fields[3]
            if owner not in classes or not position.isdecimal() or (owner, method, int(position)) in contexts:
                raise ValueError("invalid JVM branch context identity")
            contexts[owner, method, int(position)] = decoded(fields[4])
            continue
        if fields[0] != "B" or len(fields) != 11:
            raise ValueError("invalid JVM branch receipt row")
        owner, method = symbol(fields[1]), symbol(fields[2])
        if owner not in classes or not re.fullmatch(r"[0-9]+", fields[3]) or not re.fullmatch(r"-?[0-9]+", fields[4]):
            raise ValueError("JVM branch has no class or instruction")
        if not all(value.isdecimal() for value in fields[5:8]) or fields[8] not in ("0", "1"):
            raise ValueError("invalid JVM branch edge counters")
        instruction, lineno, opcode, number, destination = map(int, fields[3:8])
        kind, cases = fields[9], decoded(fields[10])
        if (opcode not in OPCODES or kind not in ("jump", "fallthrough", "switch")
                or (opcode in (170, 171)) != (kind == "switch")
                or kind != "switch" and (number != int(kind == "jump") or cases)
                or "(" not in method or ")" not in method):
            raise ValueError("invalid JVM branch edge identity")
        default = cases.startswith("default;")
        values = cases.removeprefix("default;")
        if values and not re.fullmatch(r"-?[0-9]+(?:,-?[0-9]+)*", values):
            raise ValueError("invalid JVM switch values")
        name = owner.replace("/", ".") + "." + method
        encoded = (cached_prefix if len(name) <= 4096 else prefix)(classes[owner]["sha256"], name)
        identity = hashlib.sha256(encoded + str(instruction).encode() + b"," + str(number).encode() + b"]").hexdigest()
        context = None
        if version >= 2:
            from fbv3.jvm.branch_context import decode as decode_context
            context_key = (owner, method, instruction)
            if context_key not in contexts:
                raise ValueError("JVM branch has no instruction context")
            if context_key not in decoded_contexts:
                decoded_contexts[context_key] = decode_context(contexts[context_key], instruction, opcode)
            context = decoded_contexts[context_key]
            if context[-1]["opcode"] != OPCODES[opcode]:
                raise ValueError("JVM branch context opcode differs")
        if identity in identifiers:
            raise ValueError("duplicate JVM branch edge")
        identifiers.add(identity)
        edge_count += 1
        if name in selected and lineno > 0:
            original_line = lineno
            if version >= 3:
                lineno = source_line(owner, name, lineno)
            record = {"id": identity, "function": name, "file": selected[name], "line": lineno,
                "class_sha256": classes[owner]["sha256"], "instruction": instruction, "opcode": OPCODES[opcode],
                "edge": number, "destination": destination, "kind": kind, "covered": fields[8] == "1"}
            if original_line != lineno:
                record["bytecode_line"] = original_line
            if lineno == 0:
                record["source_location"] = "unresolved"
            if context is not None:
                record["bytecode_context"] = context
            if kind == "switch":
                record.update(default=default, case_values=list(map(int, values.split(","))) if values else [])
            records.append(record)
    if len(classes) != int(footer[1]) or edge_count != int(footer[2]) or set(contexts) != set(decoded_contexts):
        raise ValueError("JVM branch receipt count differs")
    with execution.open("rb") as stream:
        exec_sha = hashlib.file_digest(stream, "sha256").hexdigest()
    errors = [{"class": owner.replace("/", "."), "error": mapper.error}
              for owner, mapper in sorted(maps.items()) if mapper.error]
    return {"format": "fbv3-jvm-bytecode-edges-v1", "raw_sha256": hashlib.sha256(raw).hexdigest(),
        "exec_sha256": exec_sha, "target_java": int(lines[0].split("\t")[2]),
        "jar_version": int(lines[0].split("\t")[3]), "classes": len(classes), "raw_edges": edge_count,
        "covered_edges": sum(record["covered"] for record in records), "records": records,
        **({"source_mapping": {"format": "fbv3-jvm-branch-source-v1", "kotlin_classes": len(maps),
            "legacy_kotlin_classes": sum(mapper.legacy for mapper in maps.values()),
            "remapped_lines": len(remapped), "unresolved_lines": len(unresolved),
            "errors": errors[:10], "errors_truncated": len(errors) > 10}} if version >= 3 else {}),
        "note": "Outgoing bytecode edges from exact executed class bytes; raw edges may include compiler-generated flow filtered from source coverage. Source-level predicate polarity and call order remain unproven."}


def inventory(measured: dict) -> list[dict]:
    return sorted(({key: value for key, value in record.items() if key != "covered"}
                   for record in measured["records"]), key=lambda row: row["id"])


def inventory_bytes(records: list[dict]) -> bytes:
    return (json.dumps(records, sort_keys=True, separators=(",", ":")) + "\n").encode()


def compact(measured: dict, tool: dict) -> dict:
    return _compact(measured, tool, inventory(measured))


def _compact(measured: dict, tool: dict, records: list[dict]) -> dict:
    return {**{key: value for key, value in measured.items() if key != "records"},
        "inventory_sha256": hashlib.sha256(inventory_bytes(records)).hexdigest(),
        "covered_ids": sorted(row["id"] for row in measured["records"] if row["covered"]), "tool": tool}


def retained(directory: Path, methods: list[dict], *, source_root: Path | None = None,
             source_encoding: str = "utf-8") -> tuple[dict, list[dict]] | None:
    """Recheck the portable raw measurement before accepting its compact form."""
    metadata = directory / "branch-analysis.json"
    if not metadata.is_file():
        return None
    tool = json.loads(metadata.read_text())
    from fbv3.jvm.branch_tool import validated_engine
    if (not validated_engine(tool.get("engine_files"))
            or hashlib.sha256((directory / "branch-tool.java").read_bytes()).hexdigest() != tool.get("source_sha256")
            or tool.get("source_sha256") not in VALIDATED_SOURCES
            or not re.fullmatch(r"[0-9a-f]{64}", str(tool.get("classes_sha256", "")))):
        raise ValueError("retained JVM branch analysis tool changed")
    measured = parse(directory / "branches.tsv.gz", directory / "coverage.exec", methods,
                     source_root=source_root, source_encoding=source_encoding)
    records = inventory(measured)
    return _compact(measured, tool, records), records
