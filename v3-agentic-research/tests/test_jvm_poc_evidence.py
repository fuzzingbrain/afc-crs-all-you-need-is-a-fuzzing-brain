import hashlib
import json
import subprocess
import time
from threading import Event
from types import SimpleNamespace

from fbv3.jvm.evidence import digest, fault, save
from fbv3.jvm.poc_evidence import PROBE_FORMAT, checked_probe


def probe(root, cfg, vid, session_id, kind="java.lang.ClassCastException", expected=""):
    root.mkdir(parents=True)
    (root / "input").write_bytes((kind + session_id).encode())
    output = f"== Java Exception: {kind}: observed\n\tat library.Parser.parse(Parser.java:20)\n"
    (root / "execution.log").write_text(output)
    value = {"format": PROBE_FORMAT, "vh_id": vid, "session_id": session_id, "role": "poc",
             "expected_signature": expected, "runtime_sha256": cfg["runtime_sha256"], "image": cfg["image"],
             "input_sha256": digest(root / "input"), "log_sha256": digest(root / "execution.log"),
             "execution_complete": True, "exit_code": 77, "fault": fault(output, cfg["recipe"]["target_class"])}
    save(root / "witness.json", value)
    return root / "witness.json", value


def test_probe_match_requires_intended_fault_and_intact_session_evidence(tmp_path):
    cfg = {"recipe": {"target_class": "fuzz.Target"}, "runtime_sha256": "a" * 64, "image": "sha256:image"}
    path, value = probe(tmp_path / "probe", cfg, "b" * 12, "c" * 32)
    assert checked_probe(path, cfg) is None
    expected = value["fault"]["signature_short"]
    assert checked_probe(path, cfg, session_id="c" * 32, expected_signature=expected) == value
    assert checked_probe(path, cfg, session_id="d" * 32, expected_signature=expected) is None
    assert checked_probe(path, {**cfg, "image": "different"}, expected_signature=expected) is None
    (path.parent / "execution.log").write_text("changed\n")
    assert checked_probe(path, cfg, expected_signature=expected) is None


def test_old_verifier_fault_cannot_cancel_poc_repair_attempts(tmp_path):
    from fbv3.config import Task
    from fbv3.jvm.runner import Campaign
    from fbv3.store import Store
    task = Task.from_dict({"name": "test", "project": "test", "language": "jvm", "stages": [],
                           "directed": {"max_poc_attempts": 3}})
    cfg = {"campaign": str(tmp_path / "campaign"), "recipe": {"target_class": "fuzz.Target"},
           "runtime_sha256": "a" * 64, "image": "sha256:image"}
    subject = Campaign.__new__(Campaign)
    subject.task, subject.jvm_ctx = task, {"jvm": cfg}
    subject.pool, subject.store = SimpleNamespace(stopped=Event()), Store(tmp_path)
    try:
        subject.store.start_run("test", task.to_dict())
        vid = subject.store.create_vh("jvm", function_name="library.Parser.parse", finder_score=.9)
        calls = []
        def session(role, prompt, tools, name, **kwargs):
            calls.append(role)
            sid = f"{len(calls):032x}"
            out = tmp_path / "sessions" / sid / "out"
            out.mkdir(parents=True)
            save(out.parent / "ctx.json", {"session_id": sid})
            if role == "verifier":
                probe(tmp_path / "campaign/probes/old", cfg, vid, sid)
                save(out / "verdict.json", {"score": .9, "poc_signature": ""})
            else:
                kind = ("java.lang.ClassCastException" if calls.count("poc") == 1
                        else "com.code_intelligence.jazzer.api.FuzzerSecurityIssueHigh")
                probe(tmp_path / "campaign/probes" / sid, cfg, vid, sid, kind)
                save(out / "report.json", {"observed": kind})
            return out
        subject.session = session
        subject.verify_hypothesis(vid, {"finder_score": .9}, {}, time.monotonic() + 300)
        assert calls == ["verifier", "poc", "poc"]
        receipts = [json.loads(p.read_text()) for p in (tmp_path / "campaign/poc-attempts" / vid).glob("*.json")]
        assert sum(bool(value["matching_probes"]) for value in receipts) == 1
        assert subject.store.get_vh(vid)["status"] == "poc_failed"
    finally:
        subject.store.close()


def test_stable_replay_registers_unrelated_crash_without_promoting_hypothesis(tmp_path):
    from fbv3.jvm.replay import replay
    from fbv3.store import Store
    recipe = {"target_class": "fuzz.Target"}
    runtime = {"recipe": recipe, "image": "sha256:image"}
    cfg = {**runtime, "runtime_sha256": hashlib.sha256(json.dumps(runtime, sort_keys=True).encode()).hexdigest()}
    save(tmp_path / "lg/jvm/jvm-runtime.json", runtime)
    campaign = tmp_path / "campaign"
    (campaign / "crashes").mkdir(parents=True)
    store = Store(tmp_path)
    try:
        store.start_run("test", {})
        vid = store.create_vh("jvm", function_name="library.Parser.parse", finder_score=.9)
        path, value = probe(campaign / "probes/ordinary", cfg, vid, "a" * 32)
        (campaign / "crashes/crash-input").write_bytes((path.parent / "input").read_bytes())
        def execute(args, name, timeout):
            output = (path.parent / "execution.log").read_bytes()
            (campaign / name).write_bytes(output)
            return subprocess.CompletedProcess(args, 77, output, b"")
        replay(tmp_path, campaign, recipe, store, execute, attempts=2, timeout_s=5)
        assert len(store.crashes()) == 1 and not store.crashes()[0]["vh_id"]
        assert store.get_vh(vid)["status"] == "pending_verify"
        save(campaign / "hypotheses" / vid / "verification.json", {"vh_id": vid,
             "runtime_sha256": cfg["runtime_sha256"], "poc_signature": value["fault"]["signature_short"]})
        replay(tmp_path, campaign, recipe, store, execute, attempts=2, timeout_s=5)
        assert store.get_vh(vid)["status"] == "poc_generated"
    finally:
        store.close()
