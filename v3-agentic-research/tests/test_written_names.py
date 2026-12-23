"""Functions a build renamed with macros are still found under the name in the source."""
import json

import pytest

from fbv3.core.fuzz.coverage import FunctionRow
from fbv3.core.fuzz.source_calls import SourceCalls, identity
from fbv3.core.fuzz.written_names import add_written_names
from fbv3.harness.adversarial_probing.reachability import check_entry

SOURCE = """#define png_free PRE_png_free
static int before(void) { return 1; }
/* png_other(x) */
void PNGAPI
png_free(png_ptr p)
{
   helper(p);
}
PNG_FUNCTION(void, PNGAPI
png_error, (png_ptr p, const char *m), PNG_NORETURN)
{
}
int renamed(int a) { return png_free(a); }
int plain(int a) { return a; }
"""


@pytest.fixture
def rows(tmp_path):
    (tmp_path / "src/lib").mkdir(parents=True)
    (tmp_path / "src/lib/a.c").write_text(SOURCE)
    found = [FunctionRow(name, "/src/lib/a.c", line, end, 1) for name, line, end in (
        ("PRE_png_free", 6, 8), ("PRE_png_error", 11, 12), ("other_impl", 13, 13), ("plain", 14, 14))]
    found += [FunctionRow("ns::f(int)", "/src/lib/a.c", 13, 13, 1), FunctionRow("gone", "/usr/include/x.h", 3, 4, 1),
              FunctionRow("PRE_up", "/src/../../secret.c", 1, 1, 1)]
    (tmp_path.parent / "secret.c").write_text("int up(void) {}\n")
    add_written_names(found, tmp_path / "src")
    return found


def test_only_renamed_functions_get_a_written_name(rows):
    assert [row.written_name for row in rows] == ["png_free", "png_error", "renamed", "", "", "", ""]


def test_a_renamed_entry_counts_as_executed(rows):
    assert check_entry(rows, "png_free")["passed"] and check_entry(rows, "png_error")["passed"]
    assert not check_entry(rows, "free")["passed"] and not check_entry(rows, "png_other")["located"]
    rows[0].execution_count = 0
    assert check_entry(rows, "png_free")["located"] and not check_entry(rows, "png_free")["passed"]


def test_an_exact_compiled_name_wins_over_a_written_one(rows):
    rows[0].execution_count = 0
    assert check_entry([*rows, FunctionRow("png_free", "/src/lib/b.c", 1, 2, 5)], "png_free")["passed"]


def test_call_sites_in_the_source_lead_to_the_renamed_function(rows):
    graph = SourceCalls(rows, lambda name, limit: SOURCE.encode())
    caller = next(row for row in rows if row.written_name == "renamed")
    assert [target[0] for _, target in graph.neighbors(identity(caller), "callees")] == ["PRE_png_free"]


def test_agents_may_submit_the_written_name(rows, tmp_path, monkeypatch):
    from fbv3.agent.tools import server
    (tmp_path / "index.json").write_text(json.dumps([row.to_dict() for row in rows]))
    monkeypatch.setattr(server, "CTX", {"function_index": str(tmp_path / "index.json")})
    monkeypatch.setattr(server, "_out", lambda: tmp_path)
    submit = getattr(server.submit_functions, "__wrapped__", server.submit_functions)
    result = submit([{"name": "png_free"}, {"name": "plain"}])
    assert [item["name"] for item in result["accepted"]] == ["PRE_png_free", "plain"], result
