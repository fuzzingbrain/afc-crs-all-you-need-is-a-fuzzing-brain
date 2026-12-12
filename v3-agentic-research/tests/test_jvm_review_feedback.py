import hashlib
import json
import os
import shutil
import sqlite3
from pathlib import Path
from types import SimpleNamespace

import pytest

from fbv3.config import Task
from fbv3.jvm import review_feedback
from fbv3.jvm.evidence import build_script, bundle_manifest, digest, fault, fault_format, save
from fbv3.provenance import source_fingerprint
from fbv3.store import Store


@pytest.fixture
def rejected(tmp_path):
    root = tmp_path / "prior"
    source, build = root / "source", root / "builds/1"
    source.mkdir(parents=True)
    (source / "Parser.java").write_text("class Parser {\n void parse() {}\n}\n")
    recipe = {"target_class": "fuzz.Target", "harness_path": "fuzz/Target.java",
              "harness_code": "class Target {}\n", "build_sh": "true"}
    for name, content in (("harness/fuzz/Target.java", recipe["harness_code"]),
                          ("build.sh", build_script(recipe)), ("out/library.txt", "retained runtime")):
        path = build / name; path.parent.mkdir(parents=True, exist_ok=True); path.write_text(content)
    runtime = {"recipe": recipe, "image": "sha256:retained", "files": bundle_manifest(build / "out")}
    source_sha = source_fingerprint(source)
    identity = hashlib.sha256(json.dumps({**runtime, "source_sha256": source_sha}, sort_keys=True).encode()).hexdigest()
    save(build / "runtime.json", runtime)
    task = Task(name="prior", project="library", language="jvm")
    store = Store(root); run_id = store.start_run(task.name, task.to_dict())
    sid = "b" * 32
    session = root / "shared/sessions" / ("reviewer-" + sid[:12])
    cfg = {"recipe": recipe, "image": runtime["image"], "runtime_files": runtime["files"],
           "runtime_sha256": identity, "build_out": str(build / "out")}
    save(session / "ctx.json", {"run_id": run_id, "session_id": sid, "role": "reviewer", "language": "jvm", "jvm": cfg})
    save(session / "result.json", {"session_id": sid, "role": "reviewer", "status": "completed"})
    review = {"approved": False, "evidence": "Recheck the ordinary parse rejection.", "citations": ["library/Parser.java:2"]}
    save(session / "out/jvm-review.json", review); save(build / "review.json", review)
    store.record_session(SimpleNamespace(session_id=sid, role="reviewer", backend="local", status="completed",
        turns=1, duration_s=1, error="", usage={}, session_dir=str(session)), "jvm", "harness-review")
    store.end_run("incomplete", "repair interrupted"); store.close()
    probe = root / "shared/fuzz/jvm/1/probes/retained"
    probe.mkdir(parents=True)
    (probe / "input").write_bytes(b"retained input")
    log = "== Java Exception: library.ParseException\n\tat library.Parser.parse(Parser.java:2)\n"
    (probe / "execution.log").write_text(log)
    save(probe / "witness.json", {"format": "fbv3-jvm-input-probe-v2", "session_id": sid, "role": "reviewer",
        "image": runtime["image"], "runtime_sha256": identity, "execution_complete": True, "exit_code": 77,
        "input_sha256": digest(probe / "input"), "log_sha256": digest(probe / "execution.log"),
        "fault": fault(log, recipe["target_class"], format=fault_format(recipe))})
    return root, run_id, source_sha, tmp_path / "next/shared", build, session, probe


def test_rejected_build_feedback_copies_exact_harness_review_and_failed_input(rejected):
    root, run_id, source_sha, workspace, build, session, probe = rejected
    item, = review_feedback.previous(root, run_id, source_sha, workspace)["reviews"]
    assert item["review_sha256"] == digest(session / "out/jvm-review.json")
    assert item["citations"] == ["/src/library/Parser.java:2"]
    assert (workspace / item["prior_harness_root"].removeprefix("/ws/") / "fuzz/Target.java").read_bytes() == (build / "harness/fuzz/Target.java").read_bytes()
    retained, = item["failed_probes"]
    assert digest(workspace / retained["input_path"].removeprefix("/ws/")) == digest(probe / "input")
    assert retained["fault"]["class"] == "library.ParseException"
    assert not review_feedback.previous(root, "changed", source_sha, workspace)["reviews"]


@pytest.mark.parametrize("approved", [False, True])
@pytest.mark.parametrize("name", ["source", "harness", "runtime", "review", "session"])
def test_changed_reviewed_build_evidence_is_not_reused(rejected, name, approved):
    root, run_id, source_sha, workspace, build, session, probe = rejected
    if approved:
        review = json.loads((build / "review.json").read_text())
        review["approved"] = True
        save(session / "out/jvm-review.json", review); save(build / "review.json", review)
    path = {"source": root / "source/Parser.java", "harness": build / "harness/fuzz/Target.java",
            "runtime": build / "out/library.txt", "review": build / "review.json", "session": session / "result.json"}[name]
    path.write_text("changed")
    assert not review_feedback.previous(root, run_id, source_sha, workspace, approved=approved)["reviews"]


def test_prior_approval_is_separate_context_and_never_becomes_current_approval(rejected):
    root, run_id, source_sha, workspace, build, session, probe = rejected
    review = json.loads((build / "review.json").read_text())
    review.update(approved=True, evidence="Approved with an unsupported public output invariant still recorded.")
    save(session / "out/jvm-review.json", review); save(build / "review.json", review)
    assert not review_feedback.previous(root, run_id, source_sha, workspace)["reviews"]
    result = review_feedback.previous(root, run_id, source_sha, workspace, approved=True)
    item, = result["reviews"]
    assert result["format"] == "fbv3-jvm-accepted-review-feedback-v1"
    assert item["review_sha256"] == digest(session / "out/jvm-review.json")
    assert "unsupported public output invariant" in item["evidence"]
    assert "does not approve this build" in item["note"]
    assert (workspace / "state/prior-accepted-reviews.json").is_file()
    assert not item.get("new_property_checks")


def test_changed_probe_is_omitted_without_losing_the_independent_rejection(rejected):
    root, run_id, source_sha, workspace, build, session, probe = rejected
    (probe / "execution.log").write_text("changed")
    item, = review_feedback.previous(root, run_id, source_sha, workspace)["reviews"]
    assert item["failed_probes"] == []


def test_rejected_review_harness_citations_refer_to_the_original_copied_harness(rejected):
    root, run_id, source_sha, workspace, build, session, probe = rejected
    review = json.loads((build / "review.json").read_text())
    review["citations"].append("/ws/harness/fuzz/Target.java:1")
    save(session / "out/jvm-review.json", review); save(build / "review.json", review)
    item, = review_feedback.previous(root, run_id, source_sha, workspace)["reviews"]
    assert item["citations"] == ["/src/library/Parser.java:2", item["prior_harness_root"] + "/fuzz/Target.java:1"]


def test_saved_unregistered_api_capabilities_and_citations_survive_review_recovery(rejected):
    from fbv3.jvm.review_citations import retain_property_api
    root, run_id, source_sha, workspace, build, session, probe = rejected
    runtime = json.loads((build / 'runtime.json').read_text())
    retain_property_api(build, runtime['recipe'], '5d5f46cfd918788e6458b2cb5a24df0123a9ffc0f2be282d74952ff158e8215a')
    review = json.loads((build / 'review.json').read_text())
    review['approved'] = True
    review['citations'].append('/ws/harness/fbv3-property-api/PropertyChecks.java:9')
    save(session / 'out/jvm-review.json', review); save(build / 'review.json', review)
    item, = review_feedback.previous(root, run_id, source_sha, workspace, approved=True)['reviews']
    assert item['previous_property_checks'] == ['forbidden_bytes']
    assert set(item['new_property_checks']) == {'integer_range', 'allowed_integers'}
    cited = item['prior_harness_root'] + '/fbv3-property-api/PropertyChecks.java:9'
    assert cited in item['citations']
    copied = workspace / cited.removeprefix('/ws/').rsplit(':', 1)[0]
    assert copied.read_bytes() == (build / 'review-property-api/PropertyChecks.java').read_bytes()


def test_rejected_review_survives_an_interrupted_descendant_and_stops_cycles(rejected):
    root, run_id, source_sha, workspace, *_ = rejected
    child = root.parent / "interrupted"
    shutil.copytree(root / "source", child / "source")
    task = Task(name="child", project="library", language="jvm", parent_run_id=run_id, parent_run_dir=str(root))
    store = Store(child); child_id = store.start_run(task.name, task.to_dict())
    store.end_run("incomplete", "power loss"); store.close()
    with sqlite3.connect(root / "fbv3.sqlite") as db:
        task = json.loads(db.execute("SELECT task FROM runs").fetchone()[0])
        task.update(parent_run_id=child_id, parent_run_dir=str(child))
        db.execute("UPDATE runs SET task=?", (json.dumps(task),))
    item, = review_feedback.previous(child, child_id, source_sha, workspace)["reviews"]
    assert item["origin_run_id"] == run_id


def test_long_review_history_keeps_original_receipt_and_honors_limit(rejected):
    origin, run_id, source_sha, workspace, *_ = rejected
    parent, parent_id = origin, run_id
    for index in range(9):
        child = origin.parent / ("continuation-" + str(index))
        shutil.copytree(origin / "source", child / "source")
        task = Task(name="child", project="library", language="jvm",
                    parent_run_id=parent_id, parent_run_dir=str(parent))
        store = Store(child)
        parent_id = store.start_run(task.name, task.to_dict())
        store.end_run("completed", "")
        store.close()
        parent = child
    assert not review_feedback.previous(parent, parent_id, source_sha, workspace, history_limit=8)["reviews"]
    item, = review_feedback.previous(parent, parent_id, source_sha, workspace)["reviews"]
    assert item["origin_run_id"] == run_id
    (origin / "source/Parser.java").write_text("changed source")
    assert not review_feedback.previous(parent, parent_id, source_sha, workspace)["reviews"]


@pytest.mark.docker
def test_real_netty_rejected_review_recovers_its_stackless_failure(tmp_path):
    selected = os.environ.get("FBV3_TEST_JVM_REJECTED_REVIEW_RUN")
    if not selected:
        pytest.skip("set the genuine incomplete Netty rebuild with an independent rejected review")
    root = Path(selected).resolve()
    source = json.loads((root / "results/source.json").read_text())
    assert source["source_commit"] == "6416031822ea659beb0a684b16f15680b9282c78" and not source["source_dirty"]
    with sqlite3.connect((root / "fbv3.sqlite").as_uri() + "?mode=ro", uri=True) as db:
        run_id = db.execute("SELECT id FROM runs ORDER BY started_at DESC LIMIT 1").fetchone()[0]
    workspace = tmp_path / "shared"
    result = review_feedback.previous(root, run_id, source_fingerprint(root / "source"), workspace)
    item = next(row for row in result["reviews"] if row["origin_run_id"] == run_id)
    probe = next(row for row in item["failed_probes"] if
        (row.get("unclassified_exception") or {}).get("class") == "io.netty.channel.StacklessClosedChannelException")
    assert probe["exit_code"] == 77
    assert digest(workspace / probe["input_path"].removeprefix("/ws/")) == probe["input_sha256"]
    save(tmp_path / "control.json", {"source": source, "feedback": result})


@pytest.mark.docker
def test_real_netty_accepted_review_recovers_newly_expressible_properties(tmp_path):
    selected = os.environ.get("FBV3_TEST_JVM_ACCEPTED_REVIEW_RUN")
    if not selected:
        pytest.skip("set the genuine completed Netty rebuild with a legacy property-API review")
    root = Path(selected).resolve()
    source = json.loads((root / "results/source.json").read_text())
    assert source["source_commit"] == "6416031822ea659beb0a684b16f15680b9282c78" and not source["source_dirty"]
    with sqlite3.connect((root / "fbv3.sqlite").as_uri() + "?mode=ro", uri=True) as db:
        run_id, status = db.execute("SELECT id,status FROM runs ORDER BY started_at DESC LIMIT 1").fetchone()
    assert status == "completed"
    result = review_feedback.previous(root, run_id, source_fingerprint(root / "source"), tmp_path / "shared", approved=True)
    item, = result["reviews"]
    assert item["origin_run_id"] == run_id
    assert item["review_sha256"] == "579d121d577918f3ca72af3238327918a0436d14846458d6a91c1de3b5f77968"
    assert item["previous_property_checks"] == ["forbidden_bytes"]
    assert set(item["new_property_checks"]) == {"integer_range", "allowed_integers"}
    assert "100/413/417" in item["evidence"] and "maxContentLength" in item["evidence"]
    save(tmp_path / "control.json", {"source": source, "feedback": result})
