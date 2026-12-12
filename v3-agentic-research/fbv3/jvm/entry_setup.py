"""Keep the source-selected public API configuration through harness generation."""
from __future__ import annotations

import base64
import re
from pathlib import Path

from fbv3.config import ConfigError

FORMAT = "fbv3-jvm-entry-setup-v1"
EVIDENCE_FILES = ("entry-setup.json", "entry-setup.log")


def validate(value: dict, source: Path) -> dict:
    from fbv3.jvm.call_trace import _descriptor
    from fbv3.program_analysis import _citation
    if not isinstance(value, dict) or value.get("kind") not in ("default", "required", "requested", "static", "constructor"):
        raise ValueError("JVM entry setup needs kind=default, required, requested, static, or constructor")
    call = value.get("receiver_call", "")
    if value["kind"] == "static":
        if call:
            raise ValueError("static JVM entry setup has no receiver_call")
    else:
        if not isinstance(call, str) or "(" not in call or len(call) > 4096:
            raise ValueError("JVM receiver_call needs an exact constructor/factory JVM descriptor")
        name, descriptor = call.split("(", 1)
        if not re.fullmatch(r"[\w$]+(?:\.[\w$]+)*\.(?:[\w$]+|<init>)", name):
            raise ValueError("invalid JVM receiver construction symbol")
        _descriptor("(" + descriptor)
        if name.endswith(".<init>") and not descriptor.endswith(")V"):
            raise ValueError("JVM constructor descriptor must return void")
        if value["kind"] == "constructor" and not name.endswith(".<init>"):
            raise ValueError("JVM constructor entry needs its exact <init> descriptor")
        if not name.endswith(".<init>") and descriptor.split(")", 1)[1][0] not in "L[":
            raise ValueError("JVM receiver factory descriptor must return a reference")
    if not isinstance(value.get("description"), str) or not value["description"].strip():
        raise ValueError("JVM entry setup needs a source-backed description")
    citations = value.get("citations")
    if not isinstance(citations, list) or not 1 <= len(citations) <= 16:
        raise ValueError("JVM entry setup needs source citations")
    checked = [_citation(source, citation)[0] for citation in citations]
    return {"kind": value["kind"], "receiver_call": call, "description": value["description"].strip(), "citations": checked}


def requirements(analysis: dict, targets) -> list[dict]:
    result = []
    selected = [target.function for target in targets]
    for candidate in analysis.get("candidates", []):
        name = candidate["function"]
        if not candidate.get("jvm_entry_setup"):
            continue
        matches = ([name] if not selected or name in selected else
                   [entry for entry in selected if name == entry.split("(", 1)[0]])
        for entry in matches:
            result.append({"entry": entry, **candidate["jvm_entry_setup"]})
    return result


SOURCE = r'''import com.sun.source.tree.*;
import com.sun.source.util.*;
import java.nio.charset.*;
import java.nio.file.*;
import java.util.*;
import javax.lang.model.element.*;
import javax.lang.model.type.*;
import javax.lang.model.util.*;
import javax.tools.*;
public class Fbv3EntrySetup {
 static Trees trees; static Types types; static Elements elements;
 static Map<Element,List<TreePath>> definitions=new HashMap<>(),returns=new HashMap<>();
 static Set<String> entries=new HashSet<>();static int count=0;
 static String enc(String s){return Base64.getEncoder().encodeToString(s.getBytes(StandardCharsets.UTF_8));}
 static String type(TypeMirror t){
  t=types.erasure(t);
  switch(t.getKind()){
   case BOOLEAN:return "Z";case BYTE:return "B";case CHAR:return "C";case SHORT:return "S";
   case INT:return "I";case LONG:return "J";case FLOAT:return "F";case DOUBLE:return "D";case VOID:return "V";
   case ARRAY:return "["+type(((ArrayType)t).getComponentType());
   case DECLARED:return "L"+elements.getBinaryName((TypeElement)((DeclaredType)t).asElement()).toString().replace('.','/')+";";
   default:throw new IllegalArgumentException("unresolved type "+t);
  }
 }
 static String method(Element element){
  if(!(element instanceof ExecutableElement))return "";
  ExecutableElement m=(ExecutableElement)element;
  if(!(m.getEnclosingElement() instanceof TypeElement))return "";
  TypeElement owner=(TypeElement)m.getEnclosingElement();StringBuilder d=new StringBuilder("(");
  if(m.getKind()==ElementKind.CONSTRUCTOR){
   if(owner.getNestingKind()==NestingKind.LOCAL||owner.getNestingKind()==NestingKind.ANONYMOUS)return "";
   if(owner.getKind()==ElementKind.ENUM)d.append("Ljava/lang/String;I");
   else if(owner.getNestingKind()==NestingKind.MEMBER&&!owner.getModifiers().contains(Modifier.STATIC))d.append(type(owner.getEnclosingElement().asType()));
  }
  for(VariableElement p:m.getParameters())d.append(type(p.asType()));
  d.append(')').append(m.getKind()==ElementKind.CONSTRUCTOR?"V":type(m.getReturnType()));
  return elements.getBinaryName((TypeElement)m.getEnclosingElement())+"."+m.getSimpleName()+d;
 }
 static TreePath child(TreePath parent,Tree value){return value==null?null:TreePath.getPath(parent.getCompilationUnit(),value);}
 static Set<String> origins(TreePath path,Set<Tree> seen,int depth){
  Set<String> out=new TreeSet<>();if(path==null||depth>16||!seen.add(path.getLeaf())){out.add("?");return out;}
  Tree node=path.getLeaf();
  try{
   if(node instanceof NewClassTree){String m=method(trees.getElement(path));out.add(m.isEmpty()?"?":m);}
   else if(node instanceof MethodInvocationTree){
    Element e=trees.getElement(path);String m=method(e);out.add(m.isEmpty()?"?":m);
    for(TreePath value:returns.getOrDefault(e,List.of()))out.addAll(origins(value,seen,depth+1));
   }else if(node instanceof ParenthesizedTree)out.addAll(origins(child(path,((ParenthesizedTree)node).getExpression()),seen,depth+1));
   else if(node instanceof TypeCastTree)out.addAll(origins(child(path,((TypeCastTree)node).getExpression()),seen,depth+1));
   else if(node instanceof ConditionalExpressionTree){
    out.addAll(origins(child(path,((ConditionalExpressionTree)node).getTrueExpression()),seen,depth+1));
    out.addAll(origins(child(path,((ConditionalExpressionTree)node).getFalseExpression()),seen,depth+1));
   }else{
    Element e=trees.getElement(path);List<TreePath> values=definitions.getOrDefault(e,List.of());
    if(values.isEmpty())out.add("?");else for(TreePath value:values)out.addAll(origins(value,seen,depth+1));
   }
  }catch(IllegalArgumentException unresolved){out.add("?");}
  if(out.size()>32)return Set.of("?");return out;
 }
 static void define(Element e,TreePath value){if(e!=null&&value!=null)definitions.computeIfAbsent(e,k->new ArrayList<>()).add(value);}
 public static void main(String[] args)throws Exception{
  entries.addAll(Files.readAllLines(Path.of(args[0]),StandardCharsets.UTF_8));
  JavaCompiler compiler=ToolProvider.getSystemJavaCompiler();DiagnosticCollector<JavaFileObject> diagnostics=new DiagnosticCollector<>();
  try(StandardJavaFileManager files=compiler.getStandardFileManager(diagnostics,null,Charset.forName(args[2]))){
   JavacTask task=(JavacTask)compiler.getTask(null,files,diagnostics,List.of("-proc:none","-classpath",args[1]),null,
       files.getJavaFileObjectsFromStrings(Arrays.asList(args).subList(3,args.length)));
   trees=Trees.instance(task);types=task.getTypes();elements=task.getElements();
   List<CompilationUnitTree> units=new ArrayList<>();task.parse().forEach(units::add);
   if(diagnostics.getDiagnostics().stream().anyMatch(d->d.getKind()==Diagnostic.Kind.ERROR))throw new IllegalArgumentException("invalid harness syntax");
   task.analyze();
   for(CompilationUnitTree unit:units)new TreePathScanner<Void,Element>(){
    public Void visitVariable(VariableTree n,Element owner){define(trees.getElement(getCurrentPath()),child(getCurrentPath(),n.getInitializer()));return super.visitVariable(n,owner);}
    public Void visitAssignment(AssignmentTree n,Element owner){define(trees.getElement(child(getCurrentPath(),n.getVariable())),child(getCurrentPath(),n.getExpression()));return super.visitAssignment(n,owner);}
    public Void visitMethod(MethodTree n,Element owner){return super.visitMethod(n,trees.getElement(getCurrentPath()));}
    public Void visitLambdaExpression(LambdaExpressionTree n,Element owner){return super.visitLambdaExpression(n,null);}
    public Void visitReturn(ReturnTree n,Element owner){if(owner!=null&&n.getExpression()!=null)returns.computeIfAbsent(owner,k->new ArrayList<>()).add(child(getCurrentPath(),n.getExpression()));return super.visitReturn(n,owner);}
   }.scan(unit,null);
   System.out.println("H\tfbv3-jvm-entry-setup-v1");
   for(CompilationUnitTree unit:units)new TreePathScanner<Void,Void>(){
    boolean selected(String called){
     if(called.isEmpty())return false;String head=called.substring(0,called.indexOf('('));
     return entries.contains(called)||entries.contains(head)||(head.endsWith(".<init>")&&entries.stream().anyMatch(e->e.startsWith(head+"(")));
    }
    void record(Tree n,String called,Set<String> found){
     if(!selected(called))return;
     long line=unit.getLineMap().getLineNumber(trees.getSourcePositions().getStartPosition(unit,n));
     for(String origin:found){if(++count>8192)throw new IllegalStateException("entry setup output limit");
      System.out.println("C\t"+enc(unit.getSourceFile().getName())+"\t"+line+"\t"+enc(called)+"\t"+enc(origin));}
    }
    public Void visitNewClass(NewClassTree n,Void ignored){
     try{String called=method(trees.getElement(getCurrentPath()));if(!called.isEmpty())record(n,called,Set.of(called));}
     catch(IllegalArgumentException unresolved){}
     return super.visitNewClass(n,ignored);
    }
    public Void visitMemberReference(MemberReferenceTree n,Void ignored){
     try{Element e=trees.getElement(getCurrentPath());if(e!=null&&e.getKind()==ElementKind.CONSTRUCTOR){String called=method(e);record(n,called,Set.of(called));}}
     catch(IllegalArgumentException unresolved){}
     return super.visitMemberReference(n,ignored);
    }
    public Void visitMethodInvocation(MethodInvocationTree n,Void ignored){
     try{
      Element element=trees.getElement(getCurrentPath());String called=method(element);
      if(selected(called)){
       Set<String> found;
       if(element.getKind()==ElementKind.CONSTRUCTOR)found=Set.of(called);
       else if(element.getModifiers().contains(Modifier.STATIC))found=Set.of("static");
       else if(n.getMethodSelect() instanceof MemberSelectTree)found=origins(child(getCurrentPath(),((MemberSelectTree)n.getMethodSelect()).getExpression()),new HashSet<>(),0);
       else found=Set.of("?");
       record(n,called,found);
      }
     }catch(IllegalArgumentException unresolved){}
     return super.visitMethodInvocation(n,ignored);
    }
   }.scan(unit,null);
   System.out.println("Z\t"+count);
  }
 }
}'''


def inventory(output: str) -> list[dict]:
    lines = output.splitlines()
    if not lines or lines[0] != "H\t" + FORMAT or len(output) > 4 * 1024 * 1024:
        raise ConfigError("invalid JVM entry setup inventory")
    rows = []
    for line in lines[1:-1]:
        p = line.split("\t")
        if len(p) != 5 or p[0] != "C" or not p[2].isdecimal() or int(p[2]) < 1:
            raise ConfigError("invalid JVM entry setup call")
        try:
            file, method, origin = (base64.b64decode(p[i], validate=True).decode() for i in (1, 3, 4))
        except (ValueError, UnicodeError) as exc:
            raise ConfigError("invalid JVM entry setup encoding") from exc
        if not file or not method or not origin or any("\x00" in item for item in (file, method, origin)):
            raise ConfigError("invalid JVM entry setup identity")
        rows.append({"file": file, "line": int(p[2]), "entry": method, "receiver_call": origin})
    if len(rows) > 8192 or len(lines) < 2 or lines[-1] != "Z\t" + str(len(rows)):
        raise ConfigError("JVM entry setup inventory did not finish")
    return rows


def assess(requirements: list[dict], calls: list[dict]) -> list[dict]:
    result = []
    for required in requirements:
        entry, expected = required["entry"], required["receiver_call"] or "static"
        found = [row for row in calls if row["entry"] == entry or "(" not in entry and row["entry"].split("(", 1)[0] == entry]
        if not found and required.get("kind") == "constructor":
            found = [row for row in calls if row["entry"].split("(", 1)[0] == entry.split("(", 1)[0]]
        origins = {row["receiver_call"] for row in found}
        status = ("matched" if origins == {expected} else "unknown"
                  if not origins or "?" in origins or expected in origins else "mismatch")
        result.append({"requirement": required, "status": status, "observed_calls": found})
    return result
