import base64
import hashlib
import zipfile
import subprocess

import pytest

from fbv3.core.jvm.coverage_report import command, needs_runtime_view, selection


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


def test_failed_combined_analysis_preserves_partial_files_before_ordinary_report(tmp_path, monkeypatch):
    from fbv3.core.jvm import branch_tool, probe
    from fbv3.core.jvm.branch_details import MAIN
    source = tmp_path / "source/p/Parser.java"
    source.parent.mkdir(parents=True)
    source.write_text("package p; class Parser { void run() {} }\n")
    build = tmp_path / "build"
    (build / "project").mkdir(parents=True)
    campaign = tmp_path / "shared/fuzz/1"
    for name in ("corpus", "crashes"):
        (campaign / name).mkdir(parents=True)
    input_file = tmp_path / "input"
    input_file.write_bytes(b"sample")
    monkeypatch.setattr(branch_tool, "ensure", lambda *args: (tmp_path / "tools", {}))
    calls = []
    def run(argv, **kwargs):
        root = next((campaign / "probes").iterdir())
        calls.append(argv)
        if "/out/fuzz_parse" in argv:
            (root / "coverage.exec").write_bytes(b"execution")
        elif MAIN in argv:
            for name in ("coverage.xml", "coverage-classfiles.tsv", "branches.tsv"):
                (root / name).write_text("partial")
            return subprocess.CompletedProcess(argv, 1, b"", b"decoder failed")
        else:
            assert not (root / "coverage-classfiles.tsv").exists()
            assert (root / "branch-analysis-failed/branches.tsv").read_text() == "partial"
            (root / "coverage.xml").write_text('<report><package name="p"><class name="p/Parser" sourcefilename="Parser.java">'
                '<method name="run" desc="()V" line="1"><counter type="METHOD" covered="1" missed="0"/></method>'
                '<counter type="METHOD" covered="1" missed="0"/></class></package></report>')
        return subprocess.CompletedProcess(argv, 0, b"", b"")
    monkeypatch.setattr(probe.docker, "run_container", run)
    ctx = {"ws_root": str(tmp_path / "shared"), "jvm": {"context_guidance": True,
        "binary": "fuzz_parse", "recipe": {"target_class": "Harness", "project_classes": ["project"], "source_languages": ["java"]}, "campaign": str(campaign),
        "build_out": str(build), "source": str(tmp_path / "source"), "image": "sha256:" + "a" * 64,
        "runtime_sha256": "b" * 64, "memory_mb": 1024, "cpus": 1}}
    result = probe.execute(ctx, input_file, 30)
    assert len(calls) == 3 and result["coverage"]["covered_methods"] == ["p.Parser.run()V"]
    assert "decoder failed" in result["branch_analysis_error"]["reason"]
    assert "bytecode_branches" not in result["coverage"] and "classfile_selection" not in result["coverage"]
