"""Inventory real Java catch clauses and require source-backed rejection contracts."""
from __future__ import annotations

import re
from pathlib import Path

from fbv3.config import ConfigError
from fbv3.program_analysis import _citation

INVENTORY_SOURCE = r'''import com.sun.source.tree.*;
import com.sun.source.util.*;
import javax.tools.*;
import java.util.*;
public class Fbv3CatchInventory {
  public static void main(String[] args) throws Exception {
    JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
    try (StandardJavaFileManager files = compiler.getStandardFileManager(null, null, null)) {
      JavacTask task = (JavacTask) compiler.getTask(null, files, null,
          List.of("-proc:none"), null, files.getJavaFileObjects(args[0]));
      Trees trees = Trees.instance(task);
      for (CompilationUnitTree unit : task.parse()) {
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
          void emit(Tree type, long line) {
            if (type instanceof UnionTypeTree union) {
              for (Tree alternative : union.getTypeAlternatives()) emit(alternative, line);
            } else if (type instanceof AnnotatedTypeTree annotated) {
              emit(annotated.getUnderlyingType(), line);
            } else {
              System.out.println(line + "\t" + type.toString());
            }
          }
          @Override public Void visitCatch(CatchTree node, Void ignored) {
            emit(node.getParameter().getType(), unit.getLineMap().getLineNumber(
                trees.getSourcePositions().getStartPosition(unit, node)));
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
        number, separator, kind = line.partition("\t")
        if not separator or not number.isdecimal() or not re.fullmatch(r"[\w$]+(?:\.[\w$]+)*", kind):
            raise ConfigError("invalid javac exception inventory: " + line[:200])
        result.append({"line": int(number), "exception": kind})
    return result


def _test_only(name: str) -> bool:
    parts = Path(name).parts
    lowered = [p.lower() for p in parts]
    return (bool(lowered) and lowered[0] in ("test", "tests", "fuzz", "fuzzers") or
            any(lowered[n:n + 2] in (["src", "test"], ["src", "testfixtures"])
                for n in range(len(lowered) - 1)))


def validate_filters(recipe: dict, catches: list[dict], source: Path, project: str,
                     *, public_inventory: dict | None = None) -> list[dict]:
    """Tests describe observed behavior, but cannot authorize exception suppression."""
    declared = recipe.get("expected_exceptions") or []
    if not isinstance(declared, list):
        raise ConfigError("expected_exceptions must be a list of exception, reason, and public contract citations")
    contracts = {}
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
        checked, evidence = [], []
        for citation in citations:
            name = str(citation).removeprefix("/src/")
            if name.startswith(project + "/"):
                name = name[len(project) + 1:]
            try:
                normalized, text = _citation(source, name)
            except ValueError as exc:
                raise ConfigError(str(exc)) from exc
            file = normalized.rsplit(":", 1)[0]
            if _test_only(file) or not re.search(r"\b" + re.escape(kind) + r"\b", text):
                continue
            if Path(file).suffix == ".java":
                from fbv3.jvm.exception_contracts import matching
                proofs = matching(public_inventory or {}, normalized, kind)
                if not proofs:
                    continue
            else:
                proofs = [{"kind": "source_documentation"}]
            checked.append(project + "/" + normalized)
            evidence.extend({"citation": project + "/" + normalized, **proof} for proof in proofs)
        if not checked:
            raise ConfigError(kind + " is supported only by test/implementation behavior or uncited claims; "
                "cite a non-test public API contract that names this exception, or allow it to propagate")
        contracts[kind] = {**item, "citations": checked, "evidence": evidence}
    actual = {item["exception"].rsplit(".", 1)[-1] for item in catches}
    if missing := actual - contracts.keys():
        raise ConfigError("harness catches exceptions without a source-backed public rejection contract: " +
                          ", ".join(sorted(missing)) + ". Declare expected_exceptions or let them propagate.")
    if extra := contracts.keys() - actual:
        raise ConfigError("expected_exceptions lists classes the harness does not catch: " + ", ".join(sorted(extra)))
    return [{**item, "contract": contracts[item["exception"].rsplit(".", 1)[-1]]} for item in catches]
