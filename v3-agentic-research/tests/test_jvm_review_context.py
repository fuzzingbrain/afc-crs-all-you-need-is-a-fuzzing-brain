import hashlib
import json
import os
from pathlib import Path

import pytest

from fbv3.jvm.review_context import coverage, publish


def test_review_summary_keeps_complete_measurement_and_exact_requested_methods(tmp_path):
    methods = [{"name": f"p.Api.m{i}()V", "file": "Api.java", "line": i + 1, "covered": i % 2 == 0}
               for i in range(100)]
    measured = {"format": "jacoco-xml", "xml_sha256": "b" * 64, "methods": methods,
        "classes": ["p/Api"], "lines": {"Api.java": {"1": {"covered": True}}},
        "counters": {"METHOD": {"covered": 50, "missed": 50}}, "future_evidence": {"kept": True},
        "detectors": {"log_sha256": "c" * 64, "loaded_hooks": [{"class": "real.Hook", "count": 1}]}}
    requested = [methods[1]["name"], "p.Missing.m()V", *[item["name"] for item in methods]]
    summary = coverage(tmp_path, measured, "a" * 64, requested)
    raw = (tmp_path / summary["coverage_json"].removeprefix("/ws/")).read_bytes()
    assert json.loads(raw) == measured and hashlib.sha256(raw).hexdigest() == summary["coverage_json_sha256"]
    assert len(raw) == summary["coverage_json_bytes"]
    assert summary["requested_methods"][0] == methods[1] and summary["requested_methods"][0]["covered"] is False
    assert summary["requested_methods"][1] == {"name": "p.Missing.m()V", "status": "not_in_inventory"}
    assert len(summary["requested_methods"]) == 64 and summary["requested_method_count"] == 101
    assert summary["requested_methods_truncated"] is True
    assert summary["detectors"]["loaded_hook_class_count"] == 1 and "loaded_hooks" not in summary["detectors"]
    assert summary["method_count"] == 100 and "methods" not in summary and "lines" not in summary
    changed = coverage(tmp_path, {**measured, "future_evidence": {"kept": False}}, "a" * 64, requested)
    assert changed["coverage_json"] != summary["coverage_json"]
    assert (tmp_path / summary["coverage_json"].removeprefix("/ws/")).read_bytes() == raw
    with pytest.raises(ValueError, match="pinned runtime"):
        coverage(tmp_path, measured, "../escape", [])


@pytest.mark.docker
def test_real_netty_review_coverage_is_compact_and_lossless(tmp_path):
    selected = os.environ.get("FBV3_TEST_JVM_REVIEW_CONTEXT_RUN")
    if not selected:
        pytest.skip("set a retained completed real Netty review")
    root = Path(selected).resolve()
    source = json.loads((root / "results/source.json").read_text())
    assert source["source_commit"] == "6416031822ea659beb0a684b16f15680b9282c78" and not source["source_dirty"]
    original = (root / "shared/jvm-review.json").read_bytes()
    context = json.loads(original)
    runtime = hashlib.sha256(json.dumps(context["runtime"], sort_keys=True).encode()).hexdigest()
    requested = [row["function"] for row in context["requested_entries"]]
    requested.extend(row["method"] for row in context["required_processing_chain"])
    summary = coverage(tmp_path, context["coverage"], runtime, requested)
    retained = tmp_path / summary["coverage_json"].removeprefix("/ws/")
    assert json.loads(retained.read_text()) == context["coverage"]
    assert hashlib.sha256(retained.read_bytes()).hexdigest() == summary["coverage_json_sha256"]
    assert summary["counters"] == context["coverage"]["counters"]
    assert not summary["requested_methods_truncated"]
    assert all(row.get("covered") is True for row in summary["requested_methods"])
    assert {row["name"] for row in summary["requested_methods"]} == set(requested)
    compact = json.dumps({**context, "coverage": summary}, indent=2, ensure_ascii=False).encode()
    assert len(compact) < len(original) / 50
    details = {**context, "coverage": summary}
    start = publish(tmp_path, details, runtime)
    index_bytes = json.dumps(start, indent=2, ensure_ascii=False).encode()
    assert len(index_bytes) < 20000
    assert json.loads((tmp_path / "jvm-review.json").read_text()) == start
    reconstructed = {}
    for key, receipt in start["detail_files"].items():
        raw = (tmp_path / receipt["path"].removeprefix("/ws/")).read_bytes()
        assert len(raw) == receipt["bytes"] and hashlib.sha256(raw).hexdigest() == receipt["sha256"]
        reconstructed[key] = json.loads(raw)
    assert reconstructed == details
    later = publish(tmp_path, {**details, "build_log": "later review"}, runtime)
    assert later["details_path"] != start["details_path"]
    assert json.loads((tmp_path / start["detail_files"]["build_log"]["path"].removeprefix("/ws/")).read_text()) == details["build_log"]
    assert start["processing_chain"]["complete"] is True and start["processing_chain"]["not_observed"] == []
    assert start["coverage"]["coverage_json_sha256"] == summary["coverage_json_sha256"]
    assert len(start["prior_rejected_reviews"]) == len(context["prior_rejected_reviews"]["reviews"])
    assert all(row["review_path"] for row in start["prior_rejected_reviews"])
    from fbv3.jvm.evidence import save
    save(tmp_path / "control.json", {"source": source, "run": str(root), "runtime_sha256": runtime,
        "original_review_bytes": len(original), "compact_review_bytes": len(compact), "index_bytes": len(index_bytes),
        "original_review_sha256": hashlib.sha256(original).hexdigest(),
        "coverage": summary, "index": start, "full_measurement_equal": True})
