import hashlib
import json
import time
from types import SimpleNamespace

from fbv3.jvm.detectors import guidance, observe


def test_detector_receipt_uses_only_positive_loaded_hooks_and_exact_log():
    output = (b"INFO: Loaded 48 hooks from com.code_intelligence.jazzer.sanitizers.ReflectiveCall\n"
              b"INFO: Loaded 0 hooks from com.code_intelligence.jazzer.sanitizers.Deserialization\n"
              b"INFO: Loaded 3 hooks from com.code_intelligence.jazzer.sanitizers.ServerSideRequestForgery\n"
              b"INFO: Loaded 2 hooks from example.CustomHooks\n"
              b"Disabled com.code_intelligence.jazzer.sanitizers.SqlInjection\n")
    receipt = observe(output, image="sha256:image", runtime_sha256="a" * 64)
    assert receipt["log_sha256"] == hashlib.sha256(output).hexdigest()
    assert receipt["security_detectors"] == ["ReflectiveCall", "ServerSideRequestForgery"]
    assert receipt["loaded_hooks"][-1] == {"class": "example.CustomHooks", "count": 2}
    prompt = guidance(receipt)
    assert "jaz.Zer" in prompt and "production confirmation" in prompt
    assert "Deserialization" not in prompt and "SqlInjection" not in prompt
    assert guidance(observe(b"startup failed", image="sha256:image")) == ""


def test_model_response_keeps_detector_identity_without_repeating_hook_inventory():
    from fbv3.jvm.probe import response
    receipt = observe(b"INFO: Loaded 48 hooks from com.code_intelligence.jazzer.sanitizers.ReflectiveCall\n", image="sha256:image")
    full = {"detectors": receipt, "witness": "/ws/probe/witness.json", "fault": None}
    compact = response(full)
    assert compact["detectors"]["security_detectors"] == ["ReflectiveCall"]
    assert compact["detectors"]["loaded_hook_class_count"] == 1
    assert "loaded_hooks" not in compact["detectors"] and receipt["loaded_hooks"]
    assert compact["detectors"]["log_sha256"] == receipt["log_sha256"]


def test_harness_review_receives_detectors_before_exploration_exists(tmp_path):
    from fbv3.config import Task
    from fbv3.jvm.runner import Campaign
    source, build, workspace = tmp_path / "source", tmp_path / "build", tmp_path / "workspace"
    for path in (source, build / "out", build / "harness", workspace):
        path.mkdir(parents=True)
    (source / "Library.java").write_text("class Library {}\n")
    (build / "out/runtime-file").write_bytes(b"retained runtime")
    (build / "harness/Target.java").write_text("class Target {}\n")
    receipt = observe(b"INFO: Loaded 48 hooks from com.code_intelligence.jazzer.sanitizers.ReflectiveCall\n",
                      image="sha256:image")
    campaign = Campaign.__new__(Campaign)
    campaign.root, campaign.source, campaign.image = tmp_path, source, "sha256:image"
    campaign.deadline, campaign.analysis, campaign.jvm_ctx = time.monotonic() + 30, {}, {}
    campaign.task = Task.from_dict({"name": "review", "project": "project", "language": "jvm",
                                   "source_dir": str(source), "stages": ["integrate"]})
    campaign.ws = SimpleNamespace(path=lambda name: workspace / name)
    captured = []
    def session(role, prompt, tools, subject, **kwargs):
        captured.append(kwargs["ctx"])
        result = workspace / "review-result"
        result.mkdir()
        (result / "jvm-review.json").write_text(json.dumps({"approved": True}))
        return result
    campaign.session = session
    campaign.review({"target_class": "Target"}, build, tmp_path / "campaign", {"detectors": receipt})
    actual = captured[0]["jvm"]
    assert actual["detectors"]["runtime_sha256"] == actual["runtime_sha256"]
    assert actual["detectors"]["log_sha256"] == receipt["log_sha256"]
    assert campaign.jvm_ctx == {} and json.loads((build / "review.json").read_text())["approved"]
