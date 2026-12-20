import hashlib
import json
import shutil
from types import SimpleNamespace

import pytest

from fbv3.config import AgentsConfig, Task, Target
from fbv3.jvm import review_feedback, review_reuse
from fbv3.jvm.evidence import bundle_manifest, build_script, digest, save
from fbv3.provenance import runtime_info, source_fingerprint
from fbv3.store import Store


def contract(analysis=None, targets=None, chain=None, issues=None, rejected=None, agents=None):
    return review_reuse.contract(analysis or {}, targets or [Target(function="p.Api.parse()V")],
        chain or {"required_processing_chain": [], "processing_chain_resolution": []},
        {"issues": issues or []}, {"reviews": rejected or []}, agents or AgentsConfig())


def test_review_contract_changes_for_each_material_obligation():
    original = contract()
    issue = {"origin_run_id": "origin", "runtime_sha256": "runtime", "finding_id": "finding",
        "input_sha256": "input", "audit_sha256": "audit", "triage_sha256": "triage"}
    assert contract(analysis={"new": "requirement"}) != original
    assert contract(targets=[Target(function="p.Api.other()V")]) != original
    assert contract(chain={"required_processing_chain": [{"method": "p.Next.run()V"}],
                           "processing_chain_resolution": []}) != original
    assert contract(issues=[issue]) != original
    assert contract(rejected=[{"origin_run_id": "origin", "runtime_sha256": "runtime", "review_sha256": "review"}]) != original
    assert contract(issues=[issue, {**issue, "finding_id": "another"}]) == contract(issues=[{**issue, "finding_id": "another"}, issue])
    agents = AgentsConfig()
    agents.roles["reviewer"].backend = "local"
    assert contract(agents=agents) != original
    local = contract(agents=agents)
    agents.local.model = "another-model"
    assert contract(agents=agents) != local
    agents.fallback = False
    assert contract(agents=agents) != local


@pytest.fixture
def approved(tmp_path):
    root = tmp_path / "prior"
    source, build = root / "source", root / "builds/1"
    source.mkdir(parents=True)
    (source / "Api.java").write_text("package p; public class Api { public void parse() {} }\n")
    recipe = {"target_class": "fuzz.Target", "harness_path": "fuzz/Target.java", "harness_code": "class Target {}\n", "build_sh": "true"}
    for name, raw in (("harness/fuzz/Target.java", recipe["harness_code"]), ("build.sh", build_script(recipe)),
                      ("out/project.jar", "retained compiled runtime")):
        path = build / name; path.parent.mkdir(parents=True, exist_ok=True); path.write_text(raw)
    runtime = {"image": "sha256:retained", "recipe": recipe, "files": bundle_manifest(build / "out")}
    source_sha = source_fingerprint(source)
    runtime_sha = hashlib.sha256(json.dumps({**runtime, "source_sha256": source_sha}, sort_keys=True).encode()).hexdigest()
    save(build / "runtime.json", runtime)
    task = Task(name="prior", project="library", language="jvm", lgs=[{"name": "parse", "entry_functions": ["p.Api.parse()V"], "core_functions": [], "description": "", "related_file_paths": {}}])
    store = Store(root); run_id = store.start_run(task.name, task.to_dict())
    sid = "b" * 32; session = root / "shared/sessions" / ("reviewer-" + sid[:12])
    identity = {"code_sha256": runtime_info()["code_sha256"], "contract_sha256": contract()}
    save(root / "results/tool.json", {"code_sha256": identity["code_sha256"]})
    save(session / "ctx.json", {"run_id": run_id, "session_id": sid, "role": "reviewer", "language": "jvm",
        "jvm_review_contract": identity, "jvm": {"recipe": recipe, "image": runtime["image"],
            "runtime_files": runtime["files"], "runtime_sha256": runtime_sha, "build_out": str(build / "out")}})
    save(session / "result.json", {"session_id": sid, "role": "reviewer", "status": "completed"})
    review = {"approved": True, "evidence": "Checked exact public entry and input processing.",
        "citations": ["library/Api.java:1"], "entry_setup_preserved": True, "processing_chain_preserved": True}
    save(session / "out/jvm-review.json", review); save(build / "review.json", review)
    assert review_reuse.record(build, session / "out/jvm-review.json", identity, runtime_sha)
    store.record_session(SimpleNamespace(session_id=sid, role="reviewer", backend="local", status="completed",
        turns=1, duration_s=1, error="", usage={}, session_dir=str(session)), "jvm", "harness-review")
    store.end_run("completed", ""); store.close()
    return root, run_id, source_sha, build, session, identity, runtime_sha


def test_intact_independent_approval_is_reused_with_explicit_origin(approved, tmp_path):
    root, run_id, source_sha, build, session, identity, runtime_sha = approved
    workspace, next_build = tmp_path / "next/shared", tmp_path / "next/builds/1"
    feedback = review_feedback.previous(root, run_id, source_sha, workspace, approved=True)
    item, = feedback["reviews"]
    assert item["reuse_receipt"]["review_session_id"] == "b" * 32
    value = review_reuse.restore(feedback, workspace, next_build, identity, runtime_sha,
                                entry_required=True, chain_required=True)
    assert value["origin_run_id"] == run_id and value["review_sha256"] == digest(build / "review.json")
    assert (next_build / "review.json").read_bytes() == (build / "review.json").read_bytes()
    for name, sha in value["origin_files"].items():
        assert digest(next_build / name) == sha
    assert not (next_build / "review-policy.json").exists()
    for changed, runtime in (({**identity, "code_sha256": "c" * 64}, runtime_sha),
                             ({**identity, "contract_sha256": "d" * 64}, runtime_sha), (identity, "e" * 64)):
        assert not review_reuse.restore(feedback, workspace, tmp_path / "rejected", changed, runtime,
                                       entry_required=True, chain_required=True)


@pytest.mark.parametrize("name", review_reuse.ORIGIN_FILES)
def test_changed_transported_reviewer_receipt_prevents_reuse(approved, tmp_path, name):
    root, run_id, source_sha, build, session, identity, runtime_sha = approved
    workspace = tmp_path / "next/shared"
    feedback = review_feedback.previous(root, run_id, source_sha, workspace, approved=True)
    item, = feedback["reviews"]
    origin = workspace / item["reuse_origin"]["path"].removeprefix("/ws/")
    (origin / name).write_text("changed")
    assert not review_reuse.restore(feedback, workspace, tmp_path / "next/builds/1", identity, runtime_sha,
                                    entry_required=True, chain_required=True)


@pytest.mark.parametrize("name", ["policy", "tool", "context", "review", "runtime", "source"])
def test_changed_origin_never_carries_reusable_approval(approved, tmp_path, name):
    root, run_id, source_sha, build, session, identity, runtime_sha = approved
    path = {"policy": build / "review-policy.json", "tool": root / "results/tool.json", "context": session / "ctx.json",
            "review": build / "review.json", "runtime": build / "out/project.jar", "source": root / "source/Api.java"}[name]
    path.write_text("changed")
    feedback = review_feedback.previous(root, run_id, source_sha, tmp_path / "next/shared", approved=True)
    assert not any(item.get("reuse_receipt") for item in feedback["reviews"])


def test_campaign_reuses_only_the_checked_existing_runtime(approved, tmp_path):
    from fbv3.jvm.runner import Campaign
    root, run_id, source_sha, build, session, identity, runtime_sha = approved
    current = tmp_path / "next"
    workspace, next_build = current / "shared", current / "builds/1"
    shutil.copytree(build, next_build)
    feedback = review_feedback.previous(root, run_id, source_sha, workspace, approved=True)
    runner = Campaign.__new__(Campaign)
    runner.root, runner.source, runner.image, runner.deadline = current, root / "source", "sha256:retained", None
    runner.targets = [Target(function="p.Api.parse()V")]
    runner.task = Task(name="next", project="library", language="jvm", lgs=[{"name": "parse", "entry_functions": ["p.Api.parse()V"], "core_functions": [], "description": "", "related_file_paths": {}}])
    runner.task.jvm.initial_runtime = str(root / "lg/jvm")
    runner.task.parent_run_id = run_id
    runner.analysis, runner.harness_feedback, runner.rejected_review_feedback = {}, {}, {}
    runner.accepted_review_feedback = feedback
    runner.ws = SimpleNamespace(path=lambda name: workspace / name)
    events = []
    runner.store = SimpleNamespace(emit=lambda *args, **kwargs: events.append((args, kwargs)))
    def unexpected(*args, **kwargs):
        raise AssertionError("unchanged approved runtime should not start another reviewer")
    runner.session = unexpected
    runner.review(json.loads((build / "runtime.json").read_text())["recipe"], next_build, workspace / "campaign", {})
    assert json.loads((next_build / "review-reuse.json").read_text())["runtime_sha256"] == runtime_sha
    assert events[0][0] == ("jvm_harness_review_continued",)
