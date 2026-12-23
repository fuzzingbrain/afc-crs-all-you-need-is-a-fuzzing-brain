import pytest

from fbv3.common.citations import source_citation


def test_a_citation_names_real_lines_inside_the_snapshot(tmp_path):
    (tmp_path / "lib").mkdir()
    (tmp_path / "lib/api.c").write_text("".join(f"line {n}\n" for n in range(1, 201)))
    assert source_citation(tmp_path, "/src/lib/api.c:3")[0] == "lib/api.c:3"
    assert source_citation(tmp_path, "lib/api.c:10-20")[0] == "lib/api.c:10-20"
    for bad, reason in (("lib/api.c", "path and line"), ("lib/api.c:300", "does not exist"),
                        ("lib/api.c:1-150", "invalid range"), ("../outside.c:1", "leaves the source"),
                        ("lib/missing.c:1", "missing file")):
        with pytest.raises(ValueError, match=reason):
            source_citation(tmp_path, bad)
