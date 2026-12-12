import base64
import gzip
import hashlib
import json
import os
import shutil
import sqlite3
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from fbv3.jvm import guidance
from fbv3.jvm.evidence import bundle_manifest, digest, input_coverage, save
from fbv3.provenance import source_fingerprint


def measured_ledger(tmp_path):
    source, build, workspace = tmp_path / "source", tmp_path / "runtime", tmp_path / "shared"
    source.mkdir(); build.mkdir()
    (source / "Parser.java").write_text("class Parser { int read(int n) { return n; } }\n")
    (build / "fbv3-jvm").write_bytes(b"pinned launcher")
    runtime = {"source_sha256": source_fingerprint(source), "recipe": {}, "image": "sha256:image",
               "files": bundle_manifest(build)}
    identity = hashlib.sha256(json.dumps(runtime, sort_keys=True).encode()).hexdigest()
    ctx = {"ws_root": str(workspace), "jvm": {"runtime_sha256": identity, "source": str(source),
        "recipe": {}, "project": "project", "build_out": str(build), "runtime_files": runtime["files"],
        "campaign": str(workspace / "fuzz/jvm/1")}}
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
    from fbv3.jvm import branch_details, branch_tool
    from fbv3.jvm.evidence import fault
    directory = ledger.workspace / "probes/precise"
    shutil.copytree(ledger.root / "evidence" / seed["sha256"], directory)
    xml = directory / "coverage.xml"
    if changed == "coverage":
        xml.write_text(xml.read_text().replace('ci="2"', 'ci="3"'))
    encode = lambda value: base64.b64encode(value.encode()).decode()
    raw = ("V\t1\t21\t21\nC\t" + encode("Parser") + "\t" + "a" * 64 + "\t" + encode("Parser.java")
        + "\t" + encode("/out/Parser.class") + "\nB\t" + encode("Parser") + "\t" + encode("read(I)I")
        + "\t3\t1\t153\t0\t4\t1\tfallthrough\t\nZ\t1\t1\t100\n")
    (directory / "branches.tsv.gz").write_bytes(gzip.compress(raw.encode(), mtime=0))
    (directory / "coverage.exec").write_bytes(b"independent precise execution")
    (directory / "branch-tool.java").write_text(branch_details.SOURCE)
    save(directory / "branch-analysis.json", {"engine_files": branch_tool.VALIDATED_FILES,
        "source_sha256": hashlib.sha256(branch_details.SOURCE.encode()).hexdigest(), "classes_sha256": "b" * 64})
    measured = guidance.coverage_xml(xml, Path(ledger.ctx["jvm"]["source"]))
    measured["bytecode_branches"] = branch_details.retained(directory, measured["methods"])[0]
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
    (Path(ledger.ctx["jvm"]["build_out"]) / "fbv3-jvm").write_bytes(b"changed")
    with pytest.raises(ValueError, match="runtime changed"):
        ledger.find_seed(seed["sha256"])


@pytest.mark.parametrize("changed", ["", "output", "witness"])
def test_failed_measurement_recovers_once_from_checked_existing_output(tmp_path, monkeypatch, changed):
    from fbv3.jvm.worker import mutation_pair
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


def test_newly_validated_engine_is_reported_without_automatically_reexecuting(tmp_path, monkeypatch):
    from fbv3.jvm.branch_tool import VALIDATED_FILES
    ledger, seed = measured_ledger(tmp_path)
    path = ledger.root / "evidence" / seed["sha256"] / "witness.json"
    unavailable = {"status": "unavailable", "engine_files": VALIDATED_FILES,
                   "reason": "runtime coverage engine has no matching independent integrity validation"}
    save(path, {**json.loads(path.read_text()), "branch_analysis_error": unavailable})
    with sqlite3.connect(ledger.path) as db:
        db.execute("UPDATE seeds SET body=? WHERE hash=?", (json.dumps({**seed, "branch_analysis_error": unavailable}), seed["sha256"]))
    server = SimpleNamespace(CTX=ledger.ctx, _to_host=lambda value: ledger.workspace / value.removeprefix("/ws/"),
        _to_container=lambda path: "/ws/" + path.relative_to(ledger.workspace).as_posix(), _tool_timeout=lambda value: value)
    monkeypatch.setattr(guidance, "execute", lambda *args: pytest.fail("historical input was reexecuted implicitly"))
    value = guidance.read_seed_cov(server, input_path="/ws/probes/original/input")
    assert value["seeds"][0]["branch_upgrade_available"] is True


def test_reused_measurement_does_not_trust_a_changed_cached_fault(tmp_path):
    ledger, seed = measured_ledger(tmp_path)
    changed = {**seed, "fault": {"class": "invented", "signature": "invented"}}
    with sqlite3.connect(ledger.path) as db:
        db.execute("UPDATE seeds SET body=? WHERE hash=?", (json.dumps(changed), seed["sha256"]))
    with pytest.raises(ValueError, match="execution observation changed"):
        ledger.find_seed(seed["sha256"])


def test_legacy_stackless_measurement_is_redecoded_and_preserved(tmp_path, monkeypatch):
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
    from fbv3.jvm.mutation_policy import states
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


@pytest.mark.docker
def test_real_netty_line_only_measurement_can_gain_checked_precise_edges(tmp_path):
    selected = os.environ.get("FBV3_TEST_JVM_BRANCH_UPGRADE_RUN")
    if not selected:
        pytest.skip("set the retained Netty run whose engine was subsequently validated")
    from fbv3.jvm.recovery import accepted_campaign
    previous = Path(selected).resolve()
    _, runtime, identity = accepted_campaign(previous)
    metadata = json.loads((previous / "results/source.json").read_text())
    assert metadata["source_commit"] == "6416031822ea659beb0a684b16f15680b9282c78" and not metadata["source_dirty"]
    sha = hashlib.sha256(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n").hexdigest()
    database = previous / "shared/state/jvm-context" / identity / "evidence.sqlite3"
    with sqlite3.connect(database.as_uri() + "?mode=ro", uri=True) as db:
        original = json.loads(db.execute("SELECT body FROM seeds WHERE hash=?", (sha,)).fetchone()[0])
    assert "bytecode_branches" not in original["coverage"]
    source = tmp_path / "source"
    source.symlink_to(previous / "source", target_is_directory=True)
    workspace = tmp_path / "shared"
    campaign = workspace / "fuzz/jvm/1"
    campaign.mkdir(parents=True)
    ctx = {"ws_root": str(workspace), "jvm": {"recipe": runtime["recipe"], "image": runtime["image"],
        "runtime_sha256": identity, "runtime_files": runtime["files"], "context_guidance": True,
        "build_out": str(previous / "lg/jvm/out/address"), "source": str(source),
        "campaign": str(campaign), "memory_mb": 2048, "cpus": 1}}
    ledger = guidance.Ledger(ctx)
    ledger.initialize(runtime)
    old_path = previous / "shared" / original["witness"].removeprefix("/ws/")
    imported = workspace / "imported"
    shutil.copytree(old_path.parent, imported)
    old_witness = json.loads((imported / "witness.json").read_text())
    old, _ = ledger.measured({**old_witness, "witness": "/ws/imported/witness.json"})
    retained = workspace / old["witness"].removeprefix("/ws/")
    old_sha = digest(retained)
    value = guidance.execute(ctx, imported / "input", 180)
    current, added = ledger.measured(value)
    assert current["branch_upgrade"] == {"witness": old["witness"], "sha256": old_sha}
    assert current["coverage"]["bytecode_branches"]["covered_ids"] and added > 0
    assert guidance.ordinary_coverage(current["coverage"]) == guidance.ordinary_coverage(old["coverage"])
    assert digest(retained) == old_sha and ledger.find_seed(sha) == current
    ledger.rebuild_features()
    save(tmp_path / "control.json", {"source": metadata, "runtime_sha256": identity, "input_sha256": sha,
        "original_witness_sha256": old_sha, "upgrade": current["branch_upgrade"],
        "ordinary_coverage": current["coverage"]["counters"],
        "covered_edges": len(current["coverage"]["bytecode_branches"]["covered_ids"]),
        "new_features": added, "inventory_sha256": current["coverage"]["bytecode_branches"]["inventory_sha256"]})


@pytest.mark.docker
def test_real_netty_coverage_failures_keep_a_productive_mutator_available(tmp_path):
    selected = os.environ.get("FBV3_TEST_JVM_MUTATION_POLICY_RUN")
    if not selected:
        pytest.skip("set the retained Netty run with coverage-report timeouts")
    from fbv3.jvm.mutation_policy import states
    previous = Path(selected).resolve()
    database = previous / "results/context/jvm/evidence.sqlite3"
    with sqlite3.connect(database.as_uri() + "?mode=ro", uri=True) as db:
        mutators = [json.loads(row[0]) for row in db.execute("SELECT body FROM mutators")]
        trials = [json.loads(row[0]) for row in db.execute("SELECT body FROM trials ORDER BY rowid")]
    before = {item["id"]: sum(row.get("status") == "failed" for row in trials
                              if row["mutator_id"] == item["id"]) for item in mutators}
    after = states(mutators, trials)
    restored = [identifier for identifier, count in before.items() if count >= 3
                and after[identifier]["status"] == "active" and after[identifier]["gains"] > 0]
    assert restored and all(after[identifier]["failures"] == 0 for identifier in restored)
    assert sum(row["measurement_failures"] for row in after.values()) == 5
    probes = []
    for path in (previous / "shared/fuzz/jvm/1/probes").glob("*/witness.json"):
        value = json.loads(path.read_text())
        if value.get("coverage_error", {}).get("exit_code") == 124:
            assert value["input_sha256"] == digest(path.parent / "input")
            assert value["log_sha256"] == digest(path.parent / "execution.log")
            probes.append({"input_sha256": value["input_sha256"], "witness_sha256": digest(path),
                           "exit_code": value["exit_code"], "coverage_error": value["coverage_error"]})
    assert probes
    save(tmp_path / "control.json", {"source": json.loads((previous / "results/source.json").read_text()),
        "database_sha256": digest(database), "previous_failure_counts": before,
        "scheduling": after, "restored_mutators": restored, "timed_out_measurements": probes})


@pytest.mark.docker
def test_real_commons_mutator_reuses_its_original_identical_output(tmp_path, monkeypatch):
    selected = os.environ.get("FBV3_TEST_JVM_DUPLICATE_MEASUREMENT_RUN")
    if not selected:
        pytest.skip("set the retained Commons Compress run with repeated identical mutation output")
    from fbv3.sandbox import docker
    from fbv3.sandbox.workspace import TOOLS_DIR, CONTAINER_TOOLS
    previous = Path(selected).resolve()
    database = next((previous / "shared/state/jvm-context").glob("*/evidence.sqlite3"))
    runtime = json.loads((database.parent / "manifest.json").read_text())
    assert bundle_manifest(previous / "lg/jvm/out/address") == runtime["files"]
    workspace = tmp_path / "shared"
    cfg = {"recipe": runtime["recipe"], "image": runtime["image"], "runtime_sha256": database.parent.name,
           "runtime_files": runtime["files"], "build_out": str(previous / "lg/jvm/out/address"),
           "source": str(previous / "source"), "project": "commons-compress",
           "campaign": str(workspace / "fuzz/jvm/1")}
    Path(cfg["campaign"]).mkdir(parents=True)
    ledger = guidance.Ledger({"ws_root": str(workspace), "jvm": cfg})
    shutil.copytree(database.parent, ledger.root, ignore=shutil.ignore_patterns("evidence.sqlite3", "evidence.sqlite3-*"))
    with sqlite3.connect(database.as_uri() + "?mode=ro", uri=True) as original, sqlite3.connect(ledger.path) as copied:
        original.backup(copied)
    ledger.require()
    (workspace / "coverage").mkdir()
    original = next(row for row in ledger.records("trials") if row.get("status") == "measured"
                    and row.get("output_sha256") != row["parent_sha256"])
    mutator = ledger.get("mutators", original["mutator_id"])
    with sqlite3.connect(ledger.path) as db:
        db.execute("DELETE FROM trials WHERE mutator=? AND parent=?", (mutator["id"], original["parent_sha256"]))
    calls = []
    def command(argv, timeout):
        calls.append(argv)
        proc = docker.run_container(["docker", "run", "--rm", "--network", "none",
            *docker.resource_args(512, 1, 128), "--user", docker.uid_gid(), "-e", "PYTHONHASHSEED=0",
            "-w", "/ws", "--entrypoint", argv[0], *docker.bind_mount(workspace, "/ws"),
            *docker.bind_mount(TOOLS_DIR, CONTAINER_TOOLS, "ro"),
            runtime["image"], *argv[1:]], timeout=timeout)
        return {"exit_code": proc.returncode, "stdout": proc.stdout.decode(), "stderr": proc.stderr.decode()}
    monkeypatch.setattr(guidance, "execute", lambda *args, **kwargs: pytest.fail("identical measured output launched Jazzer again"))
    started = time.monotonic()
    trial = guidance.run_mutation(ledger.ctx, ledger, mutator, original["parent_sha256"], command, 120)
    assert trial["status"] == "measured" and trial["measurement_reused"] is True and len(calls) == 1, trial
    assert trial["output_sha256"] == original["output_sha256"] and trial["new_features"] == 0
    assert trial.get("target_branch") == original.get("target_branch")
    save(tmp_path / "control.json", {"source": json.loads((previous / "results/source.json").read_text()),
        "runtime_sha256": database.parent.name, "mutator_id": mutator["id"],
        "original_trial": original, "continued_trial": trial, "seconds": time.monotonic() - started})


@pytest.mark.docker
def test_real_netty_failed_measurement_recovers_from_later_retained_coverage(tmp_path, monkeypatch):
    selected = os.environ.get("FBV3_TEST_JVM_MEASUREMENT_RECOVERY_RUN")
    if not selected:
        pytest.skip("set the retained Netty run with an actual failed-then-measured mutation output")
    from fbv3.jvm.mutation_policy import recoverable_measurement
    from fbv3.jvm.worker import mutation_pair
    from fbv3.sandbox import docker
    from fbv3.sandbox.workspace import TOOLS_DIR, CONTAINER_TOOLS
    previous = Path(selected).resolve()
    database = previous / "results/context/jvm/evidence.sqlite3"
    database_sha = digest(database)
    runtime = json.loads((database.parent / "manifest.json").read_text())
    identity = hashlib.sha256(json.dumps(runtime, sort_keys=True).encode()).hexdigest()
    workspace = tmp_path / "shared"
    cfg = {"recipe": runtime["recipe"], "image": runtime["image"], "runtime_sha256": identity,
        "runtime_files": runtime["files"], "build_out": str(previous / "lg/jvm/out/address"),
        "source": str(previous / "source"), "project": "netty", "campaign": str(workspace / "fuzz/jvm/1")}
    Path(cfg["campaign"]).mkdir(parents=True)
    (workspace / "coverage").mkdir()
    ledger = guidance.Ledger({"ws_root": str(workspace), "jvm": cfg})
    ledger.initialize(runtime, previous=previous)
    original = next(row for row in ledger.records("trials") if recoverable_measurement(row, ledger.seed_hashes()))
    mutator = ledger.get("mutators", original["mutator_id"])
    assert mutation_pair(ledger) == (mutator, original["parent_sha256"])
    calls = []
    def command(argv, timeout):
        calls.append(argv)
        proc = docker.run_container(["docker", "run", "--rm", "--network", "none",
            *docker.resource_args(512, 1, 128), "--user", docker.uid_gid(), "-e", "PYTHONHASHSEED=0",
            "-w", "/ws", "--entrypoint", argv[0], *docker.bind_mount(workspace, "/ws"),
            *docker.bind_mount(TOOLS_DIR, CONTAINER_TOOLS, "ro"), runtime["image"], *argv[1:]], timeout=timeout)
        return {"exit_code": proc.returncode, "stdout": proc.stdout.decode(), "stderr": proc.stderr.decode()}
    monkeypatch.setattr(guidance, "execute", lambda *a, **kw: pytest.fail("retained measurement launched Jazzer again"))
    started = time.monotonic()
    trial = guidance.run_mutation(ledger.ctx, ledger, mutator, original["parent_sha256"], command, 120)
    assert trial["status"] == "measured" and trial["measurement_reused"] is True and len(calls) == 1, trial
    assert trial["output_sha256"] == original["output_sha256"] and trial["new_features"] == 0
    assert trial["measurement_recovery"] == {"previous_trial": original, "previous_trial_sha256": guidance.key(original)}
    assert digest(database) == database_sha
    ledger.rebuild_features()
    save(tmp_path / "control.json", {"source": json.loads((previous / "results/source.json").read_text()),
        "database_sha256": database_sha, "runtime_sha256": identity, "mutator_id": mutator["id"],
        "original_trial": original, "recovered_trial": trial, "seconds": time.monotonic() - started,
        "original_run_unchanged": digest(database) == database_sha})
