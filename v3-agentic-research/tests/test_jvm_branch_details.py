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


def test_edge_identity_keeps_canonical_unicode_method_encoding(tmp_path):
    encode = lambda value: base64.b64encode(value.encode()).decode()
    owner, method = "p/É", "read$µ([Ljava/lang/String;)I"
    name = owner.replace("/", ".") + "." + method
    receipt = ("V\t1\t8\t8\nC\t" + encode(owner) + "\t" + "a" * 64 + "\t" + encode("É.java")
        + "\t" + encode("/out/p/É.class") + "\nB\t" + encode(owner) + "\t" + encode(method)
        + "\t1234\t7\t153\t0\t1235\t1\tfallthrough\t\nZ\t1\t1\t100\n")
    path, execution = tmp_path / "branches.tsv", tmp_path / "coverage.exec"
    path.write_text(receipt)
    execution.write_bytes(b"execution")
    record = parse(path, execution, [{"name": name, "file": "É.java"}])["records"][0]
    assert record["id"] == hashlib.sha256(json.dumps(["a" * 64, name, 1234, 0],
        separators=(",", ":")).encode()).hexdigest()


def test_branch_inventory_accepts_canonical_and_reformatted_saved_json(tmp_path):
    from fbv3.jvm.branch_details import inventory_bytes
    from fbv3.jvm.guidance import Ledger
    records = [{"id": "a" * 64, "line": 7, "file": "É.java"}]
    raw = inventory_bytes(records)
    identity = hashlib.sha256(raw).hexdigest()
    ledger = Ledger.__new__(Ledger)
    ledger.root = tmp_path
    path = tmp_path / "branches" / (identity + ".json")
    path.parent.mkdir()
    coverage = {"bytecode_branches": {"inventory_sha256": identity}}
    for contents in (raw, json.dumps(records, indent=2, ensure_ascii=False).encode()):
        path.write_bytes(contents)
        assert ledger.branch_inventory(coverage) == records
        assert ledger.verify_branch_inventory(coverage) is None
    path.write_text(json.dumps([{**records[0], "line": 8}]))
    with pytest.raises(ValueError, match="inventory changed"):
        ledger.branch_inventory(coverage)
    with pytest.raises(ValueError, match="inventory changed"):
        ledger.verify_branch_inventory(coverage)


def test_branch_record_cache_rechecks_inventory_and_is_bounded(tmp_path, monkeypatch):
    from fbv3.jvm import guidance
    from fbv3.jvm.branch_details import inventory_bytes
    rows = [{"id": "a" * 64, "line": 7, "file": "Parser.java"},
            {"id": "b" * 64, "line": 8, "file": "Parser.java"}]
    raw = inventory_bytes(rows)
    identity = hashlib.sha256(raw).hexdigest()
    ledger = guidance.Ledger.__new__(guidance.Ledger)
    ledger.root, ledger._branch_edge_cache = tmp_path, None
    path = tmp_path / "branches" / (identity + ".json")
    path.parent.mkdir()
    path.write_bytes(raw)
    coverage = {"bytecode_branches": {"inventory_sha256": identity}}
    original, calls = ledger.branch_inventory, []
    def inventory(value):
        calls.append(True)
        return original(value)
    monkeypatch.setattr(ledger, "branch_inventory", inventory)
    result = ledger._branch_record(coverage, rows[0]["id"])
    result["line"] = 99
    assert ledger._branch_record(coverage, rows[0]["id"]) == rows[0] and len(calls) == 1
    assert ledger._branch_record(coverage, rows[1]["id"]) == rows[1] and len(calls) == 2
    path.write_text(json.dumps(rows, indent=2))
    assert ledger._branch_record(coverage, rows[1]["id"]) == rows[1] and len(calls) == 3
    path.write_text(json.dumps([{**rows[0], "line": 9}, rows[1]]))
    with pytest.raises(ValueError, match="inventory changed"):
        ledger._branch_record(coverage, rows[1]["id"])
    path.write_bytes(raw)
    ledger._branch_edge_cache = None
    monkeypatch.setattr(guidance, "MAX_CACHED_EDGE_BYTES", 1)
    assert ledger._branch_record(coverage, rows[0]["id"]) == rows[0]
    assert ledger._branch_edge_cache is None
    def changing_inventory(value):
        result = original(value)
        path.write_text(json.dumps(rows, indent=2))
        return result
    monkeypatch.setattr(ledger, "branch_inventory", changing_inventory)
    with pytest.raises(ValueError, match="changed during lookup"):
        ledger._branch_record(coverage, rows[0]["id"])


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


def test_source_mapped_branch_receipts_keep_edge_identity_and_unresolved_evidence(tmp_path):
    encode = lambda value: base64.b64encode(value.encode()).decode()
    (tmp_path / "A.kt").write_text("// source\n" * 10)
    owner, method = encode("p/A"), encode("run(I)I")
    prefix = "C\t" + owner + "\t" + "a" * 64 + "\t" + encode("A.kt") + "\t" + encode("/out/A.class")
    window = encode("3\t153\t" + encode("instruction=5"))
    detail = "D\t" + owner + "\t" + method + "\t3\t" + window + "\n"
    branch = "B\t" + owner + "\t" + method + "\t3\t11\t153\t0\t4\t1\tfallthrough\t\n"
    tail = detail + branch + "Z\t1\t1\t100\n"
    path, execution = tmp_path / "branches.tsv", tmp_path / "coverage.exec"
    execution.write_bytes(b"execution")
    methods = [{"name": "p.A.run(I)I", "file": "A.kt"}]
    path.write_text("V\t2\t8\t8\n" + prefix + "\n" + tail)
    old = parse(path, execution, methods)["records"][0]
    smap = "SMAP\nA.kt\nKotlin\n*S Kotlin\n*F\n+ 1 A.kt\np/A\n*L\n1#1,10:1\n*S KotlinDebug\n*F\n+ 1 A.kt\np/A\n*L\n7#1:11\n*E\n"
    receipt = "V\t3\t8\t8\n" + prefix + "\t" + encode(smap) + "\n" + tail
    path.write_text(receipt)
    with pytest.raises(ValueError, match="frozen project source"):
        parse(path, execution, methods)
    current = parse(path, execution, methods, source_root=tmp_path)
    record = current["records"][0]
    assert {**record, "line": 11} == {**old, "bytecode_line": 11}
    assert record["line"] == 7 and current["source_mapping"]["remapped_lines"] == 1
    path.write_text(receipt.replace(encode(smap), encode(smap.replace("7#1:11", "70#1:11"))))
    unknown = parse(path, execution, methods, source_root=tmp_path)
    assert unknown["covered_edges"] == 1
    assert unknown["records"][0]["id"] == old["id"]
    assert unknown["records"][0]["line"] == 0
    assert unknown["records"][0]["bytecode_line"] == 11
    assert unknown["records"][0]["source_location"] == "unresolved"
    assert unknown["source_mapping"]["unresolved_lines"] == 1
    path.write_text(receipt.replace(encode(smap), encode(smap.replace("7#1:11", "7#1:11\n8#1:11"))))
    assert parse(path, execution, methods, source_root=tmp_path)["source_mapping"]["errors"]


def test_condition_transitions_use_the_original_source_association_and_stable_edge_identity():
    from fbv3.jvm.guidance import Ledger, condition_observation, mutation_observation
    edge = {"id": "a" * 64, "function": "p.A.run(I)I", "file": "A.kt", "line": 11,
        "class_sha256": "b" * 64, "instruction": 3, "opcode": "IFEQ", "edge": 0,
        "destination": 4, "kind": "fallthrough"}
    rows = {"old": edge, "parent": {**edge, "line": 7, "bytecode_line": 11},
            "child": {**edge, "line": 7, "bytecode_line": 11}}
    ledger = Ledger.__new__(Ledger)
    ledger.get = lambda table, seed: {"coverage": {"name": seed,
        "bytecode_branches": {"covered_ids": [edge["id"]] if seed == "child" else []}}}
    ledger._branch_record = lambda coverage, edge_id: rows[coverage["name"]]
    context = {"seed_sha256": "old", "location": {"file": "A.kt", "line": 11},
        "branch_goal": {"kind": "jvm_bytecode", "edge_id": edge["id"]}}
    assert condition_observation(ledger, context, "child")["transition"]
    assert mutation_observation(ledger, context, "parent", "child")["transition"]
    with pytest.raises(ValueError, match="target source location"):
        condition_observation(ledger, {**context, "location": {"file": "A.kt", "line": 7}}, "child")
    rows["child"] = {**rows["child"], "class_sha256": "c" * 64}
    with pytest.raises(ValueError, match="compiled edge identity"):
        condition_observation(ledger, context, "child")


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


def test_newly_validated_engine_rechecks_its_previous_unavailable_cache(tmp_path, monkeypatch):
    from fbv3.jvm import branch_tool
    engines = branch_tool.VALIDATED_ENGINES
    checked = engines[-1]
    assert branch_tool.validated_engine(checked)
    assert not branch_tool.validated_engine({**checked, "/opt/jazzer/jazzer": "0" * 64})
    def run(argv, mounts=()):
        if argv[0] == "sha256sum":
            output = "".join(sha + "  " + path + "\n" for path, sha in checked.items()).encode()
        else:
            root = mounts[0][0] / "classes"
            root.mkdir()
            (root / "helper.class").write_bytes(b"compiled tool")
            output = b""
        return subprocess.CompletedProcess(argv, 0, output, b"")
    cfg = {"image": "sha256:" + "c" * 64, "source": str(tmp_path / "source")}
    monkeypatch.setattr(branch_tool, "VALIDATED_ENGINES", engines[:1])
    assert branch_tool.ensure(cfg, run, time.monotonic() + 60)[1]["status"] == "unavailable"
    monkeypatch.setattr(branch_tool, "VALIDATED_ENGINES", engines)
    path, manifest = branch_tool.ensure(cfg, run, time.monotonic() + 60)
    assert path and manifest["status"] == "available" and manifest["engine_files"] == checked
