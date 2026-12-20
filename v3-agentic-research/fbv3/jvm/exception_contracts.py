"""Identify Java exception contracts in public declarations, without loading code."""
from __future__ import annotations

import base64
import re
from pathlib import Path

from fbv3.config import ConfigError
from fbv3.citations import source_citation

EVIDENCE_FILES = ("exception-contracts.json", "exception-inventory.log", "exception-contract-inventory.log",
                  "exception-types.log", "exception-contract-types.log")

SOURCE = r'''import com.sun.source.doctree.*;
import com.sun.source.tree.*;
import com.sun.source.util.*;
import java.nio.charset.StandardCharsets;
import java.nio.charset.Charset;
import java.nio.file.*;
import java.util.*;
import javax.lang.model.element.Modifier;
import javax.lang.model.element.TypeElement;
import javax.lang.model.type.*;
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
  try(StandardJavaFileManager files=compiler.getStandardFileManager(diagnostics,null,
      Charset.forName(System.getProperty("fbv3.sourceEncoding","UTF-8")))) {
   boolean resolved=args.length>2;
   List<String> options=resolved?List.of("-proc:none","-classpath",args[2]):List.of("-proc:none");
   JavacTask task=(JavacTask)compiler.getTask(null,files,diagnostics,options,null,
       files.getJavaFileObjectsFromPaths(requested.keySet()));
   DocTrees trees=DocTrees.instance(task);
   List<CompilationUnitTree> units=new ArrayList<>();task.parse().forEach(units::add);
   if(diagnostics.getDiagnostics().stream().anyMatch(d->d.getKind()==Diagnostic.Kind.ERROR))
    throw new IllegalArgumentException("invalid Java contract source syntax");
   if(resolved)task.analyze();
   for(CompilationUnitTree unit:units) {
    Path file=Path.of(unit.getSourceFile().toUri()).toRealPath();
    Set<String> wanted=requested.get(file);
    String relative=root.relativize(file).toString().replace('\\','/');
    String contents=unit.getSourceFile().getCharContent(true).toString();
    new TreePathScanner<Void,Void>() {
     Deque<Boolean> visible=new ArrayDeque<>(), interfaces=new ArrayDeque<>();
     String qualified(Tree tree) {
      if(!resolved)return "";
      TypeMirror value=trees.getTypeMirror(TreePath.getPath(unit,tree));
      return value!=null&&value.getKind()==TypeKind.DECLARED&&((DeclaredType)value).asElement() instanceof TypeElement element
          ?element.getQualifiedName().toString():"";
     }
     void emit(String kind,long start,long end,String evidence,String qualified) {
      if(!wanted.contains(kind)||start<0||end<start) return;
      long first=unit.getLineMap().getLineNumber(start),last=unit.getLineMap().getLineNumber(Math.max(start,end-1));
      System.out.println("C\t"+encode(relative)+"\t"+encode(kind)+"\t"+first+"\t"+last+"\t"+evidence
          +(resolved?"\t"+encode(qualified):""));
     }
     void documented(DocCommentTree doc) {
      if(doc==null) return;
      for(DocTree tag:doc.getBlockTags()) if(tag instanceof ThrowsTree thrown) {
       String name=simple(thrown.getExceptionName().getSignature());
       var element=resolved?trees.getElement(DocTreePath.getPath(getCurrentPath(),doc,thrown.getExceptionName())):null;
       emit(name,trees.getSourcePositions().getStartPosition(unit,doc,thrown.getExceptionName()),
           trees.getSourcePositions().getEndPosition(unit,doc,thrown.getExceptionName()),"javadoc_throws",
           element instanceof TypeElement type?type.getQualifiedName().toString():"");
      }
      // Public APIs sometimes document unchecked/sneaky throws in the body
      // instead of an @throws tag. Authenticate only an explicit throw phrase
      // surrounding a compiler-resolvable type link, never an incidental link.
      new DocTreeScanner<Void,Void>() {
       @Override public Void visitLink(LinkTree link,Void ignored) {
        long start=trees.getSourcePositions().getStartPosition(unit,doc,link);
        long end=trees.getSourcePositions().getEndPosition(unit,doc,link);
        long docStart=trees.getSourcePositions().getStartPosition(unit,doc,doc);
        long docEnd=trees.getSourcePositions().getEndPosition(unit,doc,doc);
        if(start<0||end<start||docStart<0||docEnd<end)return null;
        String before=contents.substring((int)Math.max(docStart,start-160),(int)start)
            .replaceAll("<[^>]*>"," ").replaceAll("\\s*\\*\\s*"," ");
        String after=contents.substring((int)end,(int)Math.min(docEnd,end+100))
            .replaceAll("<[^>]*>"," ").replaceAll("\\s*\\*\\s*"," ");
        boolean active=before.matches("(?is).*\\b(?:throws?|throwing|raises?)\\s+(?:(?:a|an|the)\\s+)?$")
            &&!before.matches("(?is).*\\b(?:not|never|no|without|cannot|can't|doesn't|won't|avoids?)\\s+(?:\\w+\\s+){0,2}(?:throw\\w*|rais\\w*)\\s+(?:(?:a|an|the)\\s+)?$");
        boolean passive=after.matches("(?is)^\\s+(?:is|will be|may be|can be)\\s+thrown\\b.*")
            &&!before.matches("(?is).*\\bno\\s+(?:such\\s+)?$");
        if(active||passive) {
         ReferenceTree reference=link.getReference();
         var element=resolved?trees.getElement(DocTreePath.getPath(getCurrentPath(),doc,reference)):null;
         emit(simple(reference.getSignature()),start,end,"javadoc_throw_prose",
             element instanceof TypeElement type?type.getQualifiedName().toString():"");
        }
        return null;
       }
      }.scan(doc.getFullBody(),null);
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
             trees.getSourcePositions().getEndPosition(unit,doc,doc),"documented_exception_type",qualified(node));
      }
      super.visitClass(node,ignored);interfaces.pop();visible.pop();return null;
     }
     @Override public Void visitMethod(MethodTree node,Void ignored) {
      Set<Modifier> flags=node.getModifiers().getFlags();
      boolean accessible=!visible.isEmpty()&&visible.peek()&&!flags.contains(Modifier.PRIVATE)
          &&(flags.contains(Modifier.PUBLIC)||flags.contains(Modifier.PROTECTED)||interfaces.peek());
      if(accessible) {
       for(ExpressionTree kind:node.getThrows()) emit(simple(kind.toString()),
           trees.getSourcePositions().getStartPosition(unit,kind),trees.getSourcePositions().getEndPosition(unit,kind),"throws_clause",qualified(kind));
       documented(trees.getDocCommentTree(getCurrentPath()));
      }
      // Local/anonymous classes are not independently public APIs.
      return null;
     }
    }.scan(unit,null);
   }
  }
  // Attribution may diagnose unrelated compile-only dependencies. Unresolved
  // exception symbols are emitted empty and cannot authenticate a filter.
 }
}
'''

PROOFS = {"throws_clause", "javadoc_throws", "javadoc_throw_prose", "documented_exception_type"}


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
                from fbv3.jvm.source_encoding import source as encoding
                normalized, _ = source_citation(source, name, encoding=encoding(recipe))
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
        if len(parts) not in (6, 7) or parts[0] != "C" or parts[5] not in PROOFS:
            raise ConfigError("invalid javac exception contract inventory")
        try:
            file, kind = (base64.b64decode(value, validate=True).decode() for value in parts[1:3])
            start, end = int(parts[3]), int(parts[4])
            qualified = base64.b64decode(parts[6], validate=True).decode() if len(parts) == 7 else None
        except (ValueError, UnicodeError) as exc:
            raise ConfigError("invalid javac exception contract record") from exc
        if (start < 1 or end < start or not re.fullmatch(r"[\w$]+", kind)
                or qualified and not re.fullmatch(r"[\w$]+(?:\.[\w$]+)*", qualified)):
            raise ConfigError("invalid javac exception contract location")
        result.setdefault((file, kind), []).append({"start": start, "end": end, "kind": parts[5],
                                                   **({"resolved_exception": qualified} if qualified is not None else {})})
    return result


def matching(records: dict, normalized: str, kind: str) -> list[dict]:
    file, numbers = normalized.rsplit(":", 1)
    bounds = [int(value) for value in numbers.split("-")]
    # source_citation checks a four-line neighborhood to allow multiline declarations.
    start, end = max(1, bounds[0] - 4), bounds[-1] + 4
    return [row for row in records.get((file, kind), []) if row["start"] <= end and row["end"] >= start]
