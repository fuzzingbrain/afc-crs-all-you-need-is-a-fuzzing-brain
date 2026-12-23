import base64
import gzip
import hashlib
import json
import shutil
import sqlite3
from pathlib import Path
from types import SimpleNamespace

import pytest

from fbv3.core.jvm import guidance
from fbv3.core.jvm.evidence import bundle_manifest, digest, input_coverage, save
from fbv3.common.provenance import source_fingerprint


def measured_ledger(tmp_path):
    source, build, workspace = tmp_path / "source", tmp_path / "runtime", tmp_path / "shared"
    source.mkdir()
    build.mkdir()
    (source / "Parser.java").write_text("class Parser { int read(int n) { return n; } }\n")
    (build / "fuzz_parse").write_bytes(b"pinned launcher")
    runtime = {"source_sha256": source_fingerprint(source), "recipe": {"source_languages": ["java"]}, "image": "sha256:image",
               "files": bundle_manifest(build)}
    identity = hashlib.sha256(json.dumps(runtime, sort_keys=True).encode()).hexdigest()
    ctx = {"ws_root": str(workspace), "jvm": {"runtime_sha256": identity, "source": str(source),
        "recipe": runtime["recipe"], "build_out": str(build), "runtime_files": runtime["files"],
        "campaign": str(workspace / "fuzz/1")}}
    Path(ctx["jvm"]["campaign"]).mkdir(parents=True)
    ledger = guidance.Ledger(ctx)
    ledger.initialize(runtime)
    (workspace / "coverage").mkdir()
    probe = workspace / "probes/original"
    probe.mkdir(parents=True)
    (probe / "input").write_bytes(b"original")
    (probe / "execution.log").write_bytes(b"ordinary exit\n")
    (probe / "coverage.xml").write_text('<report><package name=""><class name="Parser" sourcefilename="Parser.java">'
        '<method name="read" desc="(I)I" line="1"><counter type="METHOD" covered="1" missed="0"/></method>'
        '<counter type="METHOD" covered="1" missed="0"/></class>'
        '<sourcefile name="Parser.java"><line nr="1" ci="2" mi="0" cb="0" mb="0"/></sourcefile>'
        '</package></report>')
    measured = guidance.coverage_xml(probe / "coverage.xml", source)
    value = {"runtime_sha256": identity, "input_sha256": digest(probe / "input"), "exit_code": 0,
             "fault": None, "log_sha256": digest(probe / "execution.log"), "coverage": input_coverage(measured)}
    save(probe / "coverage.json", measured)
    save(probe / "witness.json", value)
    seed, _ = ledger.measured({**value, "witness": "/ws/probes/original/witness.json"})
    return ledger, seed


def precise_witness(ledger, seed, changed=""):
    from fbv3.core.jvm import branch_details, branch_tool
    from fbv3.core.jvm.evidence import fault
    directory = ledger.workspace / "probes/precise"
    shutil.copytree(ledger.root / "evidence" / seed["sha256"], directory)
    xml = directory / "coverage.xml"
    if changed == "coverage":
        xml.write_text(xml.read_text().replace('ci="2"', 'ci="3"'))
    def encode(value):
        return base64.b64encode(value.encode()).decode()
    raw = ("V\t3\t21\t21\nC\t" + encode("Parser") + "\t" + "a" * 64 + "\t" + encode("Parser.java")
        + "\t" + encode("/out/Parser.class") + "\t\nD\t" + encode("Parser") + "\t" + encode("read(I)I") + "\t3\t"
        + encode("3\t153\t" + encode("instruction=4")) + "\nB\t" + encode("Parser") + "\t" + encode("read(I)I")
        + "\t3\t1\t153\t0\t4\t1\tfallthrough\t\nZ\t1\t1\t100\n")
    (directory / "branches.tsv.gz").write_bytes(gzip.compress(raw.encode(), mtime=0))
    (directory / "coverage.exec").write_bytes(b"independent precise execution")
    (directory / "branch-tool.java").write_text(branch_details.SOURCE)
    save(directory / "branch-analysis.json", {"engine_files": branch_tool.VALIDATED_FILES,
        "source_sha256": hashlib.sha256(branch_details.SOURCE.encode()).hexdigest(), "classes_sha256": "b" * 64})
    measured = guidance.coverage_xml(xml, Path(ledger.ctx["jvm"]["source"]))
    measured["bytecode_branches"] = branch_details.retained(directory, measured["methods"],
        source_root=Path(ledger.ctx["jvm"]["source"]))[0]
    value = json.loads((directory / "witness.json").read_text())
    if changed == "exit":
        value["exit_code"] = 1
    if changed == "fault":
        output = "== Java Exception: library.ParseException\n\tat Parser.read(Parser.java:1)\n"
        (directory / "execution.log").write_text(output)
        value.update(exit_code=77, fault=fault(output), log_sha256=digest(directory / "execution.log"))
    value["coverage"] = input_coverage(measured)
    save(directory / "coverage.json", measured)
    save(directory / "witness.json", value)
    return {**value, "witness": "/ws/probes/precise/witness.json"}


@pytest.mark.parametrize("changed", ["", "coverage", "exit", "fault"])
def test_new_precise_measurement_preserves_the_first_ordinary_observation(tmp_path, changed):
    ledger, first = measured_ledger(tmp_path)
    original = ledger.root / "evidence" / first["sha256"] / "witness.json"
    original_bytes = original.read_bytes()
    witness = precise_witness(ledger, first, changed)
    accepted, added = ledger.measured(witness)
    assert original.read_bytes() == original_bytes
    if changed:
        assert accepted == first and added == 0
        assert ledger.get("seeds", first["sha256"]) == first
    else:
        assert added == 1 and accepted["witness"] != first["witness"]
        assert accepted["branch_upgrade"] == {"witness": first["witness"], "sha256": digest(original)}
        assert ledger.get("seeds", first["sha256"]) == accepted
        assert ledger.measured(witness) == (accepted, 0)
        ledger.rebuild_features()
        original.write_bytes(original_bytes + b" ")
        with pytest.raises(ValueError, match="branch-upgrade witness changed"):
            ledger.get("seeds", first["sha256"])


def test_known_mutation_output_reuses_only_validated_measurement(tmp_path, monkeypatch):
    ledger, seed = measured_ledger(tmp_path)
    context = ledger.put("contexts", {"seed_sha256": seed["sha256"], "location": {"file": "Parser.java", "line": 1}})
    identifier = ledger.put("mutators", {"context_id": context, "code": "def mutate(seed):\n    return seed\n"})
    mutator = ledger.get("mutators", identifier)
    def command(argv, timeout):
        (ledger.workspace / argv[-1].removeprefix("/ws/")).write_bytes(b"original")
        return {"exit_code": 0, "stdout": '{"ok":true}', "stderr": ""}
    monkeypatch.setattr(guidance, "execute", lambda *args, **kwargs: pytest.fail("known input was executed again"))
    trial = guidance.run_mutation(ledger.ctx, ledger, mutator, seed["sha256"], command, 60)
    assert trial["status"] == "measured" and trial["measurement_reused"] is True
    assert trial["output_sha256"] == seed["sha256"] and trial["new_features"] == 0
    assert (Path(ledger.ctx["jvm"]["campaign"]) / "corpus" / seed["sha256"]).read_bytes() == b"original"
    assert ledger.find_seed("f" * 64) is None
    (Path(ledger.ctx["jvm"]["build_out"]) / "fuzz_parse").write_bytes(b"changed")
    with pytest.raises(ValueError, match="runtime changed"):
        ledger.find_seed(seed["sha256"])


@pytest.mark.parametrize("changed", ["", "output", "witness"])
def test_failed_measurement_recovers_once_from_checked_existing_output(tmp_path, monkeypatch, changed):
    from fbv3.core.jvm.worker import mutation_pair
    ledger, seed = measured_ledger(tmp_path)
    context = ledger.put("contexts", {"seed_sha256": seed["sha256"], "location": {"file": "Parser.java", "line": 1}})
    identifier = ledger.put("mutators", {"context_id": context, "code": "def mutate(seed):\n    return seed\n"})
    mutator = ledger.get("mutators", identifier)
    original = {"mutator_id": identifier, "parent_sha256": seed["sha256"], "output_sha256": seed["sha256"],
        "status": "failed", "failure_stage": "measurement", "error": "JVM probe has no intact JaCoCo coverage",
        "new_features": 0, "witness": "/ws/first-attempt/witness.json"}
    with sqlite3.connect(ledger.path) as db:
        db.execute("INSERT INTO trials VALUES (?,?,?)", (identifier, seed["sha256"], json.dumps(original)))
    assert mutation_pair(ledger) == (mutator, seed["sha256"])
    calls = []
    def command(argv, timeout):
        calls.append(argv)
        (ledger.workspace / argv[-1].removeprefix("/ws/")).write_bytes(b"different" if changed == "output" else b"original")
        return {"exit_code": 0, "stdout": '{"ok":true}', "stderr": ""}
    monkeypatch.setattr(guidance, "execute", lambda *a, **kw: pytest.fail("recovery must not execute Jazzer"))
    if changed == "witness":
        (ledger.root / "evidence" / seed["sha256"] / "execution.log").write_bytes(b"changed")
        with pytest.raises(ValueError, match="witness changed"):
            guidance.run_mutation(ledger.ctx, ledger, mutator, seed["sha256"], command, 60)
        assert ledger.records("trials") == [original] and not calls
        return
    recovered = guidance.run_mutation(ledger.ctx, ledger, mutator, seed["sha256"], command, 60)
    assert recovered["measurement_recovery"] == {"previous_trial": original, "previous_trial_sha256": guidance.key(original)}
    assert recovered["status"] == ("failed" if changed else "measured")
    assert recovered["new_features"] == 0
    assert guidance.run_mutation(ledger.ctx, ledger, mutator, seed["sha256"], command, 60) == recovered
    assert len(calls) == 1
    if not changed:
        assert recovered["measurement_reused"] is True
        assert ledger.summary()["recovered_measurements"] == 1
        ledger.rebuild_features()
        recovered["measurement_recovery"]["previous_trial"]["error"] = "changed"
        with sqlite3.connect(ledger.path) as db:
            db.execute("UPDATE trials SET body=?", (json.dumps(recovered),))
        with pytest.raises(ValueError, match="recovery changed"):
            ledger.rebuild_features()


def test_known_coverage_read_rechecks_the_saved_bytes(tmp_path, monkeypatch):
    ledger, seed = measured_ledger(tmp_path)
    server = SimpleNamespace(CTX=ledger.ctx, _to_host=lambda value: ledger.workspace / value.removeprefix("/ws/"),
        _to_container=lambda path: "/ws/" + path.relative_to(ledger.workspace).as_posix(), _tool_timeout=lambda value: value)
    path = "/ws/probes/original/input"
    monkeypatch.setattr(guidance, "execute", lambda *args, **kwargs: pytest.fail("known input was executed again"))
    result = guidance.read_seed_cov(server, input_path=path)
    assert result["seeds"][0]["sha256"] == seed["sha256"]
    evidence = ledger.root / "evidence" / seed["sha256"] / "execution.log"
    evidence.write_bytes(b"changed retained execution")
    with pytest.raises(ValueError, match="witness changed"):
        guidance.read_seed_cov(server, input_path=path)


def test_reused_measurement_does_not_trust_a_changed_cached_fault(tmp_path):
    ledger, seed = measured_ledger(tmp_path)
    changed = {**seed, "fault": {"class": "invented", "signature": "invented"}}
    with sqlite3.connect(ledger.path) as db:
        db.execute("UPDATE seeds SET body=? WHERE hash=?", (json.dumps(changed), seed["sha256"]))
    with pytest.raises(ValueError, match="execution observation changed"):
        ledger.find_seed(seed["sha256"])


def test_stackless_measurement_is_redecoded_and_preserved(tmp_path, monkeypatch):
    ledger, seed = measured_ledger(tmp_path)
    retained = ledger.root / "evidence" / seed["sha256"]
    output = b"== Java Exception: library.StacklessException\n\tat library.Parser.parse(Unknown Source)\n"
    (retained / "execution.log").write_bytes(output)
    witness = json.loads((retained / "witness.json").read_text())
    save(retained / "witness.json", {**witness, "exit_code": 77, "log_sha256": digest(retained / "execution.log")})
    with sqlite3.connect(ledger.path) as db:
        db.execute("UPDATE seeds SET body=? WHERE hash=?", (json.dumps({**seed, "exit_code": 77}), seed["sha256"]))
    result = ledger.find_seed(seed["sha256"])
    assert result["fault"] is None and result["unclassified_exception"]["class"] == "library.StacklessException"
    server = SimpleNamespace(CTX=ledger.ctx, _to_host=lambda value: ledger.workspace / value.removeprefix("/ws/"),
        _to_container=lambda path: "/ws/" + path.relative_to(ledger.workspace).as_posix(), _tool_timeout=lambda value: value)
    monkeypatch.setattr(guidance, "execute", lambda *args: pytest.fail("intact retained input was executed again"))
    response = guidance.read_seed_cov(server, input_path=seed["witness"].rsplit("/", 1)[0] + "/input")
    assert response["seeds"][0]["unclassified_exception"] == result["unclassified_exception"]
    assert digest(Path(ledger.ctx["jvm"]["campaign"]) / "crashes" / ("crash-" + seed["sha256"])) == seed["sha256"]
    with sqlite3.connect(ledger.path) as db:
        db.execute("UPDATE seeds SET body=? WHERE hash=?", (json.dumps({**result,
            "unclassified_exception": {"class": "invented"}}), seed["sha256"]))
    with pytest.raises(ValueError, match="witness changed"):
        ledger.find_seed(seed["sha256"])


@pytest.mark.parametrize("script_seconds,expected_probe_timeout", [(0.75, 14), (11.25, 3), (15.0, None)])
def test_mutation_gives_measurement_the_actual_remaining_budget(tmp_path, monkeypatch, script_seconds, expected_probe_timeout):
    ledger, seed = measured_ledger(tmp_path)
    context = ledger.put("contexts", {"seed_sha256": seed["sha256"], "location": {"file": "Parser.java", "line": 1}})
    identifier = ledger.put("mutators", {"context_id": context, "code": "def mutate(seed):\n    return seed + b'new'\n"})
    mutator = ledger.get("mutators", identifier)
    now, measured = [100.0], []
    monkeypatch.setattr(guidance.time, "monotonic", lambda: now[0])
    def command(argv, timeout):
        assert timeout == 12
        now[0] += script_seconds
        (ledger.workspace / argv[-1].removeprefix("/ws/")).write_bytes(b"new")
        return {"exit_code": 0, "stdout": '{"ok":true}', "stderr": ""}
    def execute(ctx, path, timeout):
        measured.append(timeout)
        return {"sha256": hashlib.sha256(path.read_bytes()).hexdigest(), "witness": "measured", "fault": None}
    monkeypatch.setattr(guidance, "execute", execute)
    monkeypatch.setattr(ledger, "measured", lambda witness: (witness, 1))
    trial = guidance.run_mutation(ledger.ctx, ledger, mutator, seed["sha256"], command, 15)
    assert measured == ([] if expected_probe_timeout is None else [expected_probe_timeout])
    if expected_probe_timeout is None:
        assert trial["status"] == "failed" and trial["error"] == "JVM mutation deadline exhausted"
        assert trial["failure_stage"] == "measurement"
        assert trial["output_sha256"] == hashlib.sha256(b"new").hexdigest()
    else:
        assert trial["status"] == "measured" and trial["new_features"] == 1


def test_missing_coverage_preserves_the_execution_and_does_not_blame_the_script(tmp_path, monkeypatch):
    from fbv3.core.jvm.mutation_policy import states
    ledger, seed = measured_ledger(tmp_path)
    context = ledger.put("contexts", {"seed_sha256": seed["sha256"], "location": {"file": "Parser.java", "line": 1}})
    identifier = ledger.put("mutators", {"context_id": context, "code": "def mutate(seed):\n    return b'new'\n"})
    mutator = ledger.get("mutators", identifier)
    def command(argv, timeout):
        (ledger.workspace / argv[-1].removeprefix("/ws/")).write_bytes(b"new")
        return {"exit_code": 0, "stdout": '{"ok":true}', "stderr": ""}
    monkeypatch.setattr(guidance, "execute", lambda *args: {"witness": "/ws/actual-probe/witness.json"})
    def missing(witness):
        raise ValueError("JVM probe has no intact JaCoCo coverage")
    monkeypatch.setattr(ledger, "measured", missing)
    trial = guidance.run_mutation(ledger.ctx, ledger, mutator, seed["sha256"], command, 15)
    assert trial["failure_stage"] == "measurement" and trial["status"] == "failed"
    assert trial["witness"] == "/ws/actual-probe/witness.json"
    assert trial["output_sha256"] == hashlib.sha256(b"new").hexdigest()
    old = {k: v for k, v in trial.items() if k != "failure_stage"}
    records = [{"mutator_id": identifier, "status": "measured", "new_features": 1}, old, trial, trial]
    state = states([mutator], records)[identifier]
    assert state["status"] == "active" and state["failures"] == 0 and state["measurement_failures"] == 3
    assert ledger.summary()["mutation_measurement_errors"] == 1
    assert ledger.summary()["mutation_errors"] == 0
    # Repeated infrastructure trouble still reaches the bounded work limit.
    assert states([mutator], [trial] * 16)[identifier]["status"] == "paused"
    assert states([mutator], [{**trial, "failure_stage": "mutation", "error": "bad script"}] * 3)[identifier]["failures"] == 3


@pytest.mark.parametrize("stdout", ["", "invalid JSON", "[]"])
def test_invalid_mutator_runner_result_keeps_the_execution_diagnostic(tmp_path, monkeypatch, stdout):
    ledger, seed = measured_ledger(tmp_path)
    context = ledger.put("contexts", {"seed_sha256": seed["sha256"], "location": {"file": "Parser.java", "line": 1}})
    identifier = ledger.put("mutators", {"context_id": context, "code": "def mutate(seed):\n    return seed\n"})
    monkeypatch.setattr(guidance, "execute", lambda *args: pytest.fail("invalid runner output was measured"))
    diagnostic = "python3: can't open file '/opt/fbv3/mutator_runner.py': [Errno 2]"
    trial = guidance.run_mutation(ledger.ctx, ledger, ledger.get("mutators", identifier), seed["sha256"],
        lambda *args: {"exit_code": 2, "stdout": stdout, "stderr": diagnostic}, 15)
    assert trial["status"] == "failed" and trial["failure_stage"] == "mutation"
    assert "exit 2" in trial["error"] and diagnostic in trial["error"]
