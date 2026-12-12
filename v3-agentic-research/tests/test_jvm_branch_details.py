import base64
import hashlib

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
