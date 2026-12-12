import base64
import hashlib
import gzip
import json
import subprocess
import time

import pytest

from fbv3.jvm.branch_details import parse


def test_branch_receipt_binds_original_bytes_and_rejects_partial_or_duplicate_edges(tmp_path):
    encode = lambda value: base64.b64encode(value.encode()).decode()
    owner, method = encode("p/Parser"), encode("read(I)I")
    receipt = ("V\t1\t8\t8\nC\t" + owner + "\t" + "a" * 64 + "\t" + encode("Parser.java") + "\t" + encode("/out/project/p/Parser.class") + "\n"
        + "B\t" + owner + "\t" + method + "\t3\t7\t153\t0\t4\t1\tfallthrough\t\n"
        + "B\t" + owner + "\t" + method + "\t3\t7\t153\t1\t8\t0\tjump\t\nZ\t1\t2\t100\n")
    path, execution = tmp_path / "branches.tsv", tmp_path / "coverage.exec"
    path.write_text(receipt)
    execution.write_bytes(b"original execution data")
    methods = [{"name": "p.Parser.read(I)I", "file": "src/main/java/p/Parser.java"}]
    result = parse(path, execution, methods)
    assert result["exec_sha256"] == hashlib.sha256(execution.read_bytes()).hexdigest()
    assert result["raw_sha256"] == hashlib.sha256(receipt.encode()).hexdigest()
    assert result["covered_edges"] == 1 and len({row["id"] for row in result["records"]}) == 2
    assert result["records"][0]["opcode"] == "IFEQ"
    assert result["records"][1]["destination"] == 8
    for changed in (receipt.replace("Z\t1\t2", "Z\t1\t3"), receipt.replace("\t0\t4\t1\t", "\t0\t4\t2\t"),
                    receipt.replace("Z\t1\t2\t100\n", ""), receipt.replace("\t1\t8\t0\tjump", "\t0\t8\t0\tfallthrough")):
        path.write_text(changed)
        with pytest.raises(ValueError):
            parse(path, execution, methods)


def test_instruction_context_preserves_edge_ids_and_requires_a_bound_complete_window(tmp_path):
    encode = lambda value: base64.b64encode(value.encode()).decode()
    owner, method = encode("p/Parser"), encode("read(I)I")
    prefix = "C\t" + owner + "\t" + "a" * 64 + "\t" + encode("Parser.java") + "\t" + encode("/out/Parser.class") + "\n"
    branch = "B\t" + owner + "\t" + method + "\t2\t7\t162\t1\t5\t0\tjump\t\n"
    window = "0\t21\t" + encode("slot=0 value:I") + "\n1\t16\t" + encode("7") + "\n2\t162\t" + encode("instruction=5")
    detail = "D\t" + owner + "\t" + method + "\t2\t" + encode(window) + "\n"
    path, execution = tmp_path / "branches.tsv", tmp_path / "coverage.exec"
    execution.write_bytes(b"execution")
    methods = [{"name": "p.Parser.read(I)I", "file": "Parser.java"}]
    path.write_text("V\t1\t8\t8\n" + prefix + branch + "Z\t1\t1\t100\n")
    legacy = parse(path, execution, methods)["records"][0]
    receipt = "V\t2\t8\t8\n" + prefix + detail + branch + "Z\t1\t1\t100\n"
    path.write_text(receipt)
    current = parse(path, execution, methods)["records"][0]
    assert current["id"] == legacy["id"]
    assert {key: value for key, value in current.items() if key != "bytecode_context"} == legacy
    assert current["bytecode_context"][0] == {"instruction": 0, "opcode": "ILOAD", "operand": "slot=0 value:I"}
    for changed in (receipt.replace(detail, ""), receipt.replace(detail, detail + detail),
                    receipt.replace(encode(window), encode(window.replace("1\t16", "3\t16"))),
                    receipt.replace(encode(window), encode(window.replace("2\t162", "2\t161"))),
                    receipt.replace(encode(window), encode(window + "\n3\t0\t"))):
        path.write_text(changed)
        with pytest.raises(ValueError):
            parse(path, execution, methods)


def test_compact_branch_inventory_is_shared_across_measurements_and_retained_receipts_are_checked(tmp_path):
    from fbv3.jvm.branch_details import SOURCE, compact, inventory, inventory_bytes, retained
    from fbv3.jvm.branch_tool import VALIDATED_FILES
    encode = lambda value: base64.b64encode(value.encode()).decode()
    owner, method = encode("p/Parser"), encode("read(I)I")
    receipt = ("V\t1\t8\t8\nC\t" + owner + "\t" + "a" * 64 + "\t" + encode("Parser.java") + "\t" + encode("/out/p/Parser.class") + "\n"
        + "B\t" + owner + "\t" + method + "\t3\t7\t153\t0\t4\t1\tfallthrough\t\nZ\t1\t1\t100\n")
    raw, execution = tmp_path / "branches.tsv.gz", tmp_path / "coverage.exec"
    raw.write_bytes(gzip.compress(receipt.encode(), mtime=0))
    execution.write_bytes(b"execution")
    methods = [{"name": "p.Parser.read(I)I", "file": "Parser.java"}]
    measured = parse(raw, execution, methods)
    tool = {"source_sha256": hashlib.sha256(SOURCE.encode()).hexdigest(), "engine_files": VALIDATED_FILES,
            "classes_sha256": "b" * 64}
    (tmp_path / "branch-tool.java").write_text(SOURCE)
    metadata = tmp_path / "branch-analysis.json"
    metadata.write_text(json.dumps(tool))
    saved, records = retained(tmp_path, methods)
    assert saved == compact(measured, tool) and records == inventory(measured)
    assert saved["inventory_sha256"] == hashlib.sha256(inventory_bytes(records)).hexdigest()
    measured["records"][0]["covered"] = False
    changed = compact(measured, tool)
    assert changed["inventory_sha256"] == saved["inventory_sha256"] and changed["covered_ids"] == []
    metadata.write_text(json.dumps({**tool, "engine_files": {}}))
    with pytest.raises(ValueError, match="tool changed"):
        retained(tmp_path, methods)
    metadata.write_text(json.dumps(tool))
    (tmp_path / "branch-tool.java").write_text("altered helper")
    with pytest.raises(ValueError, match="tool changed"):
        retained(tmp_path, methods)


def test_branch_tool_cache_verifies_runtime_and_compiled_files(tmp_path):
    from fbv3.jvm.branch_tool import VALIDATED_FILES, ensure
    calls = []
    def run(argv, mounts=()):
        calls.append(argv)
        if argv[0] == "sha256sum":
            output = "".join(sha + "  " + path + "\n" for path, sha in VALIDATED_FILES.items()).encode()
        else:
            root = mounts[0][0] / "classes"
            root.mkdir()
            (root / "helper.class").write_bytes(b"compiled tool")
            output = b""
        return subprocess.CompletedProcess(argv, 0, output, b"")
    cfg = {"image": "sha256:" + "a" * 64, "source": str(tmp_path / "source")}
    path, manifest = ensure(cfg, run, time.monotonic() + 60)
    assert manifest["status"] == "available" and len(calls) == 2
    assert ensure(cfg, run, time.monotonic() + 60) == (path, manifest) and len(calls) == 2
    (path / "classes/helper.class").write_bytes(b"changed")
    assert ensure(cfg, run, time.monotonic() + 60)[1] == manifest and len(calls) == 4
    assert (path / "classes/helper.class").read_bytes() == b"compiled tool"
    assert len(list(path.parent.glob(path.name + ".replaced-*"))) == 1
    old = {**cfg, "image": "sha256:" + "b" * 64}
    legacy = lambda argv: subprocess.CompletedProcess(argv, 0, b"", b"")
    assert ensure(old, legacy, time.monotonic() + 60)[1]["status"] == "unavailable"
    assert ensure({**cfg, "image": "mutable-tag"}, run, time.monotonic() + 60)[0] is None
