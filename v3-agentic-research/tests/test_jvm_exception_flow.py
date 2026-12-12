import shutil
import subprocess

import pytest

from fbv3.config import ConfigError
from fbv3.jvm.contracts import INVENTORY_SOURCE, inventory, validate_filters


@pytest.mark.skipif(not shutil.which("java"), reason="needs a real analysis JDK")
def test_real_javac_distinguishes_propagation_from_suppression(tmp_path):
    tool = tmp_path / "Fbv3CatchInventory.java"
    tool.write_text(INVENTORY_SOURCE)
    cases = {
        "direct": "throw caught;",
        "wrapped": 'throw new java.lang.IllegalStateException("adapter", caught);',
        "unwrapped": "throw caught.getCause();",
        "typed": "Throwable cause=caught.getCause(); if(cause instanceof RuntimeException runtime) { throw runtime; } if(cause instanceof Error error) { throw error; } throw new java.lang.IllegalStateException(cause);",
        "discarded": "return;",
        "partial": "if(caught instanceof RuntimeException runtime) { throw runtime; } return;",
        "reassigned": "caught=new Exception(); throw caught;",
        "unrelated": "throw new java.lang.IllegalStateException();",
        "shadowed": "throw new IllegalStateException(caught);",
        "finally_return": "throw caught;",
    }
    source = tmp_path / "Cases.java"
    lines = ["class Cases {", "static void fail() throws Throwable { throw new Exception(); }",
             'static class IllegalStateException extends RuntimeException { IllegalStateException(Throwable lost) { super("discarded"); } }']
    numbers = {}
    for name, body in cases.items():
        numbers[name] = len(lines) + 1
        suffix = " finally { return; }" if name == "finally_return" else ""
        lines.append(f"static void {name}() throws Throwable {{ try {{ fail(); }} catch(Throwable caught) {{ {body} }}{suffix} }}")
    union_line = len(lines) + 1
    lines.append("static void union() throws Exception { try { if(System.nanoTime()==0)throw new java.io.IOException(); throw new java.sql.SQLException(); } catch(java.io.IOException|java.sql.SQLException caught) { throw caught; } }")
    source.write_text("\n".join([*lines, "}"]) + "\n")
    def inspect(resolved):
        result = subprocess.run(["java", str(tool), str(source), "", *([str(tmp_path)] if resolved else [])],
                                capture_output=True, text=True, timeout=60)
        assert result.returncode == 0, result.stderr
        return inventory(result.stdout)
    before_rows, after_rows = inspect(False), inspect(True)
    before, after = ({row["line"]: row for row in rows} for rows in (before_rows, after_rows))
    union = [row for row in after_rows if row["line"] == union_line]
    assert {row["resolved_exception"] for row in union} == {"java.io.IOException", "java.sql.SQLException"}
    assert all(row["contract"]["kind"] == "compiler_verified_propagation"
               for row in validate_filters({}, union, tmp_path, "project", require_resolved=True))
    propagated = {"direct", "wrapped", "unwrapped", "typed"}
    for name, line in numbers.items():
        assert (after[line].get("propagation") == "verified") == (name in propagated), (name, after[line])
        if name in propagated:
            assert before[line]["propagation"] == "candidate"
            assert validate_filters({}, [after[line]], tmp_path, "project", require_resolved=True)[0]["contract"]["kind"] == "compiler_verified_propagation"
        else:
            with pytest.raises(ConfigError, match="source-backed public rejection contract"):
                validate_filters({}, [after[line]], tmp_path, "project", require_resolved=True)
    assert before[numbers["shadowed"]]["propagation"] == "candidate"
    assert "propagation" not in after[numbers["shadowed"]]
    with pytest.raises(ConfigError, match="could not resolve"):
        validate_filters({}, [before[numbers["direct"]]], tmp_path, "project", require_resolved=True)


def test_legacy_catch_inventory_remains_readable():
    assert inventory("12\tException\n") == [{"line": 12, "exception": "Exception"}]
    assert inventory("12\tException\tjava.lang.Exception\n") == [{"line": 12, "exception": "Exception", "resolved_exception": "java.lang.Exception"}]
    with pytest.raises(ConfigError, match="invalid javac"):
        inventory("12\tException\tjava.lang.Exception\tassumed\n")
