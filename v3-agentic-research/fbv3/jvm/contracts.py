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
        new TreeScanner<Void, Void>() {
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


def validate_filters(recipe: dict, catches: list[dict], source: Path, project: str) -> list[dict]:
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
        checked = []
        for citation in citations:
            name = str(citation).removeprefix("/src/")
            if name.startswith(project + "/"):
                name = name[len(project) + 1:]
            try:
                normalized, text = _citation(source, name)
            except ValueError as exc:
                raise ConfigError(str(exc)) from exc
            if not _test_only(normalized.rsplit(":", 1)[0]) and re.search(r"\b" + re.escape(kind) + r"\b", text):
                checked.append(project + "/" + normalized)
        if not checked:
            raise ConfigError(kind + " is supported only by test/implementation behavior or uncited claims; "
                "cite a non-test public API contract that names this exception, or allow it to propagate")
        contracts[kind] = {**item, "citations": checked}
    actual = {item["exception"].rsplit(".", 1)[-1] for item in catches}
    if missing := actual - contracts.keys():
        raise ConfigError("harness catches exceptions without a source-backed public rejection contract: " +
                          ", ".join(sorted(missing)) + ". Declare expected_exceptions or let them propagate.")
    if extra := contracts.keys() - actual:
        raise ConfigError("expected_exceptions lists classes the harness does not catch: " + ", ".join(sorted(extra)))
    return [{**item, "contract": contracts[item["exception"].rsplit(".", 1)[-1]]} for item in catches]
