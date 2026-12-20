"""Inventory real Java catch clauses and require source-backed rejection contracts."""
from __future__ import annotations

import re
import hashlib
import json
from pathlib import Path

from fbv3.config import ConfigError
from fbv3.citations import source_citation
from fbv3.jvm.exception_flow import JAVA_MEMBERS

INVENTORY_SOURCE = r'''import com.sun.source.tree.*;
import com.sun.source.util.*;
import javax.lang.model.type.*;
import javax.lang.model.element.*;
import javax.tools.*;
import java.nio.charset.Charset;
import java.util.*;
public class Fbv3CatchInventory {
''' + JAVA_MEMBERS + r'''
  public static void main(String[] args) throws Exception {
    JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
    try (StandardJavaFileManager files = compiler.getStandardFileManager(null, null,
        Charset.forName(System.getProperty("fbv3.sourceEncoding","UTF-8")))) {
      boolean resolved=args.length>2;
      List<String> options=resolved?List.of("-proc:none","-classpath",args[2]):List.of("-proc:none");
      DiagnosticCollector<JavaFileObject> diagnostics=new DiagnosticCollector<>();
      JavacTask task = (JavacTask) compiler.getTask(null, files, diagnostics,
          options, null, files.getJavaFileObjects(args[0]));
      Trees trees = Trees.instance(task);
      List<CompilationUnitTree> units=new ArrayList<>();task.parse().forEach(units::add);
      if(diagnostics.getDiagnostics().stream().anyMatch(d->d.getKind()==Diagnostic.Kind.ERROR))
        throw new IllegalArgumentException("invalid Java harness syntax");
      if(resolved)task.analyze();
      for (CompilationUnitTree unit : units) {
        Map<String, List<MethodTree>> methods = new HashMap<>();
        Set<String> reachable = new HashSet<>();
        if (args.length > 1 && !args[1].isEmpty()) {
          reachable.add(args[1]);
          reachable.add("<init>");
          new TreeScanner<Void, Void>() {
            @Override public Void visitMethod(MethodTree node, Void ignored) {
              String name = node.getName().toString();
              methods.computeIfAbsent(name, k -> new ArrayList<>()).add(node);
              for (AnnotationTree a : node.getModifiers().getAnnotations()) {
                String annotation = a.getAnnotationType().toString();
                if (annotation.matches("(?:.*\\.)?(BeforeAll|BeforeEach|AfterAll|AfterEach|Before|After)")) reachable.add(name);
              }
              return super.visitMethod(node, ignored);
            }
          }.scan(unit, null);
          // Field initializers and static/instance initializer blocks can call
          // helpers before the selected test or a constructor executes.
          new TreeScanner<Void, Void>() {
            @Override public Void visitMethod(MethodTree node, Void ignored) { return null; }
            void called(String name) {
              reachable.add(name);
              if (Set.of("invoke", "getMethod", "getDeclaredMethod", "forName").contains(name)) reachable.addAll(methods.keySet());
            }
            @Override public Void visitMethodInvocation(MethodInvocationTree node, Void ignored) {
              String name = node.getMethodSelect().toString();
              called(name.substring(name.lastIndexOf('.') + 1));
              return super.visitMethodInvocation(node, ignored);
            }
            @Override public Void visitMemberReference(MemberReferenceTree node, Void ignored) {
              called(node.getName().toString());
              return super.visitMemberReference(node, ignored);
            }
          }.scan(unit, null);
          Set<String> visited = new HashSet<>();
          while (!visited.containsAll(reachable)) {
            for (String name : new HashSet<>(reachable)) {
              if (!visited.add(name)) continue;
              for (MethodTree method : methods.getOrDefault(name, List.of())) {
                new TreeScanner<Void, Void>() {
                  void called(String name) {
                    reachable.add(name);
                    if (Set.of("invoke", "getMethod", "getDeclaredMethod", "forName").contains(name)) reachable.addAll(methods.keySet());
                  }
                  @Override public Void visitMethodInvocation(MethodInvocationTree node, Void ignored) {
                    String name = node.getMethodSelect().toString();
                    called(name.substring(name.lastIndexOf('.') + 1));
                    return super.visitMethodInvocation(node, ignored);
                  }
                  @Override public Void visitMemberReference(MemberReferenceTree node, Void ignored) {
                    called(node.getName().toString());
                    return super.visitMemberReference(node, ignored);
                  }
                }.scan(method.getBody(), null);
              }
            }
          }
        }
        new TreeScanner<Void, Void>() {
          @Override public Void visitMethod(MethodTree node, Void ignored) {
            if (args.length > 1 && !args[1].isEmpty() && !reachable.contains(node.getName().toString())) return null;
            return super.visitMethod(node, ignored);
          }
          void emit(Tree type, long line, String propagation) {
            if (type instanceof UnionTypeTree union) {
              for (Tree alternative : union.getTypeAlternatives()) emit(alternative, line, propagation);
            } else if (type instanceof AnnotatedTypeTree annotated) {
              emit(annotated.getUnderlyingType(), line, propagation);
            } else {
              String qualified="";
              if(resolved) {
                TypeMirror value=trees.getTypeMirror(TreePath.getPath(unit,type));
                if(value!=null&&value.getKind()==TypeKind.DECLARED&&((DeclaredType)value).asElement() instanceof TypeElement element)
                  qualified=element.getQualifiedName().toString();
              }
              System.out.println(line + "\t" + type.toString()+(!propagation.isEmpty()?"\t"+qualified+"\t"+propagation:resolved?"\t"+qualified:""));
            }
          }
          @Override public Void visitCatch(CatchTree node, Void ignored) {
            String propagation=new Propagation(unit,trees,resolved).propagates(node)?(resolved?"verified":"candidate"):"";
            emit(node.getParameter().getType(), unit.getLineMap().getLineNumber(
                trees.getSourcePositions().getStartPosition(unit, node)),propagation);
            return super.visitCatch(node, ignored);
          }
        }.scan(unit, null);
      }
    }
  }
}
'''


def inventory(output: str) -> list[dict]:
    result = []
    for line in output.splitlines():
        fields = line.split("\t")
        number, kind = fields[:2] if len(fields) in (2, 3, 4) else ("", "")
        if (not number.isdecimal() or not re.fullmatch(r"[\w$]+(?:\.[\w$]+)*", kind)
                or len(fields) >= 3 and fields[2] and not re.fullmatch(r"[\w$]+(?:\.[\w$]+)*", fields[2])
                or len(fields) == 4 and fields[3] not in ("candidate", "verified")):
            raise ConfigError("invalid javac exception inventory: " + line[:200])
        result.append({"line": int(number), "exception": kind,
                       **({"resolved_exception": fields[2]} if len(fields) == 3 or len(fields) == 4 and fields[2] else {}),
                       **({"propagation": fields[3]} if len(fields) == 4 else {})})
    return result


def classpath_fingerprint(output: Path, paths: list[str]) -> str:
    """Bind javac's type proof to the actual classpath bytes in their order."""
    from fbv3.jvm.evidence import bundle_manifest, digest
    values = []
    for name in paths:
        path = output / name
        if path.is_symlink() or not path.resolve().is_relative_to(output.resolve()):
            raise ConfigError("escaping JVM exception-contract classpath: " + name)
        values.append([name, bundle_manifest(path) if path.is_dir() else digest(path)])
    return hashlib.sha256(json.dumps(values, sort_keys=True).encode()).hexdigest()


def _test_only(name: str) -> bool:
    parts = Path(name).parts
    lowered = [p.lower() for p in parts]
    return (bool(lowered) and lowered[0] in ("test", "tests", "fuzz", "fuzzers") or
            any(lowered[n:n + 2] in (["src", "test"], ["src", "testfixtures"])
                for n in range(len(lowered) - 1)))


def validate_filters(recipe: dict, catches: list[dict], source: Path, project: str,
                     *, public_inventory: dict | None = None, require_resolved: bool = False) -> list[dict]:
    """Tests describe observed behavior, but cannot authorize exception suppression."""
    declared = recipe.get("expected_exceptions") or []
    if not isinstance(declared, list):
        raise ConfigError("expected_exceptions must be a list of exception, reason, and public contract citations")
    def propagates(item):
        return item.get("propagation") == "verified" if require_resolved else item.get("propagation") in ("candidate", "verified")
    def catch_key(item):
        return item["resolved_exception"] if require_resolved else item["exception"].rsplit(".", 1)[-1]
    contracts = {}
    actual_types = {}
    if require_resolved:
        for item in catches:
            resolved = item.get("resolved_exception", "")
            if not re.fullmatch(r"[\w$]+(?:\.[\w$]+)*", resolved):
                raise ConfigError("javac could not resolve caught exception " + item["exception"] +
                                  "; preserve its real compiler dependency in the JVM runtime/build dependencies")
            actual_types.setdefault(resolved.rsplit(".", 1)[-1], set()).add(resolved)
    for item in declared:
        if not isinstance(item, dict) or not isinstance(item.get("exception"), str):
            raise ConfigError("expected_exceptions needs an exception class")
        kind = item["exception"].rsplit(".", 1)[-1]
        if not re.fullmatch(r"[\w$]+", kind) or not isinstance(item.get("reason"), str) or not item["reason"].strip():
            raise ConfigError("expected exception needs its concrete public rejection contract")
        if kind in ("Throwable", "Error", "Exception", "RuntimeException"):
            raise ConfigError("broad catch of " + kind + " can hide unrelated defects; propagate it or catch a documented specific type")
        citations = item.get("citations")
        if not isinstance(citations, list) or not citations:
            raise ConfigError(kind + " needs public API contract citations")
        checked, evidence, resolved_names = [], [], set()
        for citation in citations:
            name = str(citation).removeprefix("/src/")
            if name.startswith(project + "/"):
                name = name[len(project) + 1:]
            try:
                from fbv3.jvm.source_encoding import source as encoding
                normalized, text = source_citation(source, name, encoding=encoding(recipe))
            except ValueError as exc:
                raise ConfigError(str(exc)) from exc
            file = normalized.rsplit(":", 1)[0]
            if _test_only(file) or not re.search(r"\b" + re.escape(kind) + r"\b", text):
                continue
            if Path(file).suffix == ".java":
                from fbv3.jvm.exception_contracts import matching
                proofs = matching(public_inventory or {}, normalized, kind)
                if require_resolved:
                    wanted = {item["exception"]} if "." in item["exception"] else actual_types.get(kind, set())
                    proofs = [proof for proof in proofs if proof.get("resolved_exception") in wanted]
                if not proofs:
                    continue
            else:
                proofs = [{"kind": "source_documentation"}]
                if require_resolved:
                    wanted = {item["exception"]} if "." in item["exception"] else actual_types.get(kind, set())
                    if len(wanted) != 1:
                        continue
                    proofs = [{**proof, "resolved_exception": next(iter(wanted))} for proof in proofs]
            checked.append(project + "/" + normalized)
            evidence.extend({"citation": project + "/" + normalized, **proof} for proof in proofs)
            resolved_names.update(proof["resolved_exception"] for proof in proofs if proof.get("resolved_exception"))
        if not checked:
            raise ConfigError(kind + " is supported only by test/implementation behavior or uncited claims; "
                "cite a non-test public API contract that names this exception, or allow it to propagate")
        if require_resolved and len(resolved_names) != 1:
            raise ConfigError(kind + " has ambiguous public exception types; use its fully qualified Java class name")
        key = next(iter(resolved_names)) if require_resolved else kind
        if require_resolved and key in contracts:
            raise ConfigError("expected_exceptions repeats the resolved class " + key)
        contracts[key] = {**item, "citations": checked, "evidence": evidence,
                          **({"resolved_exception": key} if require_resolved else {})}
    actual = {catch_key(item) for item in catches if not propagates(item)}
    if missing := actual - contracts.keys():
        raise ConfigError("harness catches exceptions without a source-backed public rejection contract: " +
                          ", ".join(sorted(missing)) + ". Declare expected_exceptions or let them propagate.")
    if extra := contracts.keys() - {catch_key(item) for item in catches}:
        raise ConfigError("expected_exceptions lists classes the harness does not catch: " + ", ".join(sorted(extra)))
    return [{**item, "contract": ({"kind": "compiler_verified_propagation" if require_resolved else "propagation_candidate",
                **({"resolved_exception": item["resolved_exception"]} if require_resolved else {}),
                **({"expected_exception_contract": contracts[catch_key(item)]} if catch_key(item) in contracts else {})}
                if propagates(item) else contracts[catch_key(item)])} for item in catches]
