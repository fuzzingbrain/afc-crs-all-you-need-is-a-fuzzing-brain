"""Identify Java exception contracts in public declarations, without loading code."""
from __future__ import annotations

import base64
import re
from pathlib import Path

from fbv3.config import ConfigError
from fbv3.program_analysis import _citation

SOURCE = r'''import com.sun.source.doctree.*;
import com.sun.source.tree.*;
import com.sun.source.util.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import javax.lang.model.element.Modifier;
import javax.tools.*;
public class Fbv3ExceptionContracts {
 static String decode(String value) { return new String(Base64.getDecoder().decode(value),StandardCharsets.UTF_8); }
 static String encode(String value) { return Base64.getEncoder().encodeToString(value.getBytes(StandardCharsets.UTF_8)); }
 static String simple(String value) { return value.substring(value.lastIndexOf('.')+1); }
 public static void main(String[] args) throws Exception {
  Path root=Path.of(args[0]).toRealPath();
  Map<Path,Set<String>> requested=new LinkedHashMap<>();
  for(String row:Files.readAllLines(Path.of(args[1]),StandardCharsets.UTF_8)) {
   String[] parts=row.split("\t",-1);
   if(parts.length!=2) throw new IllegalArgumentException("invalid request");
   Path file=root.resolve(decode(parts[0])).toRealPath();
   if(!file.startsWith(root)) throw new IllegalArgumentException("source path leaves snapshot");
   requested.computeIfAbsent(file,k->new HashSet<>()).add(decode(parts[1]));
  }
  JavaCompiler compiler=ToolProvider.getSystemJavaCompiler();
  DiagnosticCollector<JavaFileObject> diagnostics=new DiagnosticCollector<>();
  try(StandardJavaFileManager files=compiler.getStandardFileManager(diagnostics,null,StandardCharsets.UTF_8)) {
   JavacTask task=(JavacTask)compiler.getTask(null,files,diagnostics,List.of("-proc:none"),null,
       files.getJavaFileObjectsFromPaths(requested.keySet()));
   DocTrees trees=DocTrees.instance(task);
   for(CompilationUnitTree unit:task.parse()) {
    Path file=Path.of(unit.getSourceFile().toUri()).toRealPath();
    Set<String> wanted=requested.get(file);
    String relative=root.relativize(file).toString().replace('\\','/');
    new TreePathScanner<Void,Void>() {
     Deque<Boolean> visible=new ArrayDeque<>(), interfaces=new ArrayDeque<>();
     void emit(String kind,long start,long end,String evidence) {
      if(!wanted.contains(kind)||start<0||end<start) return;
      long first=unit.getLineMap().getLineNumber(start),last=unit.getLineMap().getLineNumber(Math.max(start,end-1));
      System.out.println("C\t"+encode(relative)+"\t"+encode(kind)+"\t"+first+"\t"+last+"\t"+evidence);
     }
     void documented(DocCommentTree doc) {
      if(doc==null) return;
      for(DocTree tag:doc.getBlockTags()) if(tag instanceof ThrowsTree thrown) {
       String name=simple(thrown.getExceptionName().getSignature());
       emit(name,trees.getSourcePositions().getStartPosition(unit,doc,thrown.getExceptionName()),
           trees.getSourcePositions().getEndPosition(unit,doc,thrown.getExceptionName()),"javadoc_throws");
      }
     }
     @Override public Void visitClass(ClassTree node,Void ignored) {
      Set<Modifier> flags=node.getModifiers().getFlags();
      boolean parent=visible.isEmpty()||visible.peek();
      boolean accessible=parent&&(flags.contains(Modifier.PUBLIC)||flags.contains(Modifier.PROTECTED)
          ||(!interfaces.isEmpty()&&interfaces.peek()&&!flags.contains(Modifier.PRIVATE)));
      visible.push(accessible);
      interfaces.push(node.getKind()==Tree.Kind.INTERFACE||node.getKind()==Tree.Kind.ANNOTATION_TYPE);
      if(accessible) {
       DocCommentTree doc=trees.getDocCommentTree(getCurrentPath());
       String name=node.getSimpleName().toString();
       if(doc!=null&&!doc.getFullBody().isEmpty()&&node.getExtendsClause()!=null
           &&simple(node.getExtendsClause().toString()).matches(".*(?:Exception|Error)"))
        emit(name,trees.getSourcePositions().getStartPosition(unit,doc,doc),
             trees.getSourcePositions().getEndPosition(unit,doc,doc),"documented_exception_type");
      }
      super.visitClass(node,ignored);interfaces.pop();visible.pop();return null;
     }
     @Override public Void visitMethod(MethodTree node,Void ignored) {
      Set<Modifier> flags=node.getModifiers().getFlags();
      boolean accessible=!visible.isEmpty()&&visible.peek()&&!flags.contains(Modifier.PRIVATE)
          &&(flags.contains(Modifier.PUBLIC)||flags.contains(Modifier.PROTECTED)||interfaces.peek());
      if(accessible) {
       for(ExpressionTree kind:node.getThrows()) emit(simple(kind.toString()),
           trees.getSourcePositions().getStartPosition(unit,kind),trees.getSourcePositions().getEndPosition(unit,kind),"throws_clause");
       documented(trees.getDocCommentTree(getCurrentPath()));
      }
      // Local/anonymous classes are not independently public APIs.
      return null;
     }
    }.scan(unit,null);
   }
  }
  for(Diagnostic<? extends JavaFileObject> diagnostic:diagnostics.getDiagnostics())
   if(diagnostic.getKind()==Diagnostic.Kind.ERROR) throw new IllegalArgumentException(diagnostic.toString());
 }
}
'''

PROOFS = {"throws_clause", "javadoc_throws", "documented_exception_type"}


def requests(recipe: dict, source: Path, project: str) -> str:
    """Normalize bounded citations before passing any paths to javac."""
    rows = set()
    declared = recipe.get("expected_exceptions") or []
    if not isinstance(declared, list) or len(declared) > 64:
        raise ConfigError("expected_exceptions must contain at most 64 contracts")
    for item in declared:
        if not isinstance(item, dict) or not isinstance(item.get("exception"), str):
            raise ConfigError("expected_exceptions needs an exception class")
        kind = item["exception"].rsplit(".", 1)[-1]
        citations = item.get("citations")
        if not re.fullmatch(r"[\w$]+", kind) or not isinstance(citations, list) or not 1 <= len(citations) <= 128:
            raise ConfigError("expected exception needs its concrete type and at most 128 contract citations")
        for citation in citations:
            name = str(citation).removeprefix("/src/").removeprefix(project + "/")
            try:
                normalized, _ = _citation(source, name)
            except ValueError as exc:
                raise ConfigError(str(exc)) from exc
            file = normalized.rsplit(":", 1)[0]
            if Path(file).suffix == ".java":
                rows.add((file, kind))
    def encoded(value):
        return base64.b64encode(value.encode()).decode()
    return "".join(encoded(file) + "\t" + encoded(kind) + "\n" for file, kind in sorted(rows))


def inventory(output: str) -> dict[tuple[str, str], list[dict]]:
    result = {}
    for line in output.splitlines():
        parts = line.split("\t")
        if len(parts) != 6 or parts[0] != "C" or parts[5] not in PROOFS:
            raise ConfigError("invalid javac exception contract inventory")
        try:
            file, kind = (base64.b64decode(value, validate=True).decode() for value in parts[1:3])
            start, end = int(parts[3]), int(parts[4])
        except (ValueError, UnicodeError) as exc:
            raise ConfigError("invalid javac exception contract record") from exc
        if start < 1 or end < start or not re.fullmatch(r"[\w$]+", kind):
            raise ConfigError("invalid javac exception contract location")
        result.setdefault((file, kind), []).append({"start": start, "end": end, "kind": parts[5]})
    return result


def matching(records: dict, normalized: str, kind: str) -> list[dict]:
    file, numbers = normalized.rsplit(":", 1)
    bounds = [int(value) for value in numbers.split("-")]
    # _citation checks a four-line neighborhood to allow multiline declarations.
    start, end = max(1, bounds[0] - 4), bounds[-1] + 4
    return [row for row in records.get((file, kind), []) if row["start"] <= end and row["end"] >= start]
