import base64
import hashlib
import zipfile

import pytest

from fbv3.jvm.coverage_report import command, needs_runtime_view, selection


def test_only_versioned_class_archives_need_runtime_selection(tmp_path):
    ordinary, versioned = tmp_path / "ordinary.jar", tmp_path / "versioned.jar"
    with zipfile.ZipFile(ordinary, "w") as archive:
        archive.writestr("p/Api.class", b"class")
        archive.writestr("META-INF/versions/11/license.txt", b"notice")
    with zipfile.ZipFile(versioned, "w") as archive:
        archive.writestr("p/Api.class", b"base")
        archive.writestr("META-INF/versions/11/p/Api.class", b"new")
    assert not needs_runtime_view([ordinary])
    assert needs_runtime_view([versioned])
    assert command({"project_classes": [ordinary.name]}, tmp_path, tmp_path, "/probe", "coverage")[0] == "java"
    selected = command({"project_classes": [versioned.name]}, tmp_path, tmp_path, "/probe", "coverage")
    assert selected[0] == "bash" and "/probe/coverage-classfiles.tsv" in selected
    assert (tmp_path / "Fbv3CoverageReport.java").is_file()


def test_class_selection_receipt_is_complete_and_hash_bound(tmp_path):
    path = tmp_path / "coverage-classfiles.tsv"
    location = base64.b64encode(b"/out/project.jar!/META-INF/versions/11/p/Api.class").decode()
    path.write_text("V\t11\t11\nC\t" + location + "\t" + "a" * 64 + "\nZ\t1\t7\n")
    result = selection(path)
    assert result["target_java"] == 11 and result["classes"] == 1
    assert result["sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
    path.write_text(path.read_text().replace("Z\t1\t7", "Z\t2\t7"))
    with pytest.raises(ValueError, match="count differs"):
        selection(path)
    path.write_text("V\t11\t11\nC\tinvalid\t" + "a" * 64 + "\n")
    with pytest.raises(ValueError, match="incomplete"):
        selection(path)
