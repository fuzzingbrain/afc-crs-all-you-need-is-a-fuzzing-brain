"""Triage verifies evidence independently and preserves incomplete findings too."""

import json
import subprocess
import tarfile
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

from fbv3 import report, triage
from fbv3.config import Task
from fbv3.directed.loop import LogicGroup
from fbv3.fuzz.signature import compute_signature, recursion_cycle, replay_identity
from fbv3.store import Store
from report_contract import security_review

_REAL_ISSUE_LOOKUP = triage.upstream.find_existing_issues

TRACE = """ERROR: AddressSanitizer: heap-buffer-overflow
    #0 0x123 in parse_record /src/project/parse.c:42:3
    #1 0x456 in LLVMFuzzerTestOneInput /src/fuzz.c:10:2
SUMMARY: AddressSanitizer: heap-buffer-overflow /src/project/parse.c:42:3
"""


@pytest.fixture(autouse=True)
def offline_issue_lookup(monkeypatch):
    monkeypatch.setattr(triage.upstream, "find_existing_issues", lambda proxy, repository, crash, **kwargs:
        {"repository": repository, "queries": [], "candidates": [], "error": "", "disabled": True})


def crash_fields():
    sig = compute_signature(TRACE)
    return {"signature": sig.key, "signature_short": sig.short,
            "crash_class": sig.crash_class, "top_frames": list(sig.frames)}


def path_audit(verdict="pass"):
    return {"principles": {key: {"verdict": verdict, "evidence": "checked source",
            "citations": ["/src/parse.c:1"]} for key in ("P1", "P2", "P3", "P4")},
            "call_path": "parse", "entry_point": "parse"}


def current_evidence():
    return {"policy_version": 1,
            "verification_version": 5, "basic_verified": True, "input_sha256": "b" * 64,
            "production_verified": True, "path_audit": path_audit(),
            "production_review": {**production_review(), "bundle_sha256": "a" * 64},
            "security_impact": {**security_review(), "bundle_sha256": "a" * 64, "input_sha256": "b" * 64},
            "stable_replay": {"passed": True}, "security_gate": {"decision": "in_scope"},
            "upstream_lookup": {"disabled": True}}


def production_review(verdict="pass"):
    return {"checks": {key: {"verdict": verdict, "evidence": "checked original source and app",
            "citations": ["/src/parse.c:1", "/ws/state/reproducer/reproduce.sh:1"]}
            for key in ("public_entry", "api_contract", "unchanged_target", "authentic_fault")}, "entry_point": "parse"}


def test_production_reproduction_must_match_the_original_fault():
    expected = crash_fields()
    assert triage.same_fault(expected, TRACE.replace("/src/", "/source/"), 1)
    assert not triage.same_fault(expected, TRACE.replace("parse_record", "unrelated"), 1)
    assert not triage.same_fault(expected, TRACE.replace(":42:3", ":43:3"), 1)
    assert not triage.same_fault(expected, "compiler failed", 1)
    assert not triage.same_fault(expected, "ERROR: libFuzzer: timeout", 134)
    unlocated = {**expected, "top_frames": []}
    assert triage.same_fault(unlocated, TRACE, 1, allow_unlocated=True)
    assert not triage.same_fault(unlocated, TRACE, 1)


def stack_bounds_trace(kind="overflow", base=224, root="/src"):
    return (f"ERROR: AddressSanitizer: stack-buffer-{kind}\n"
            "READ of size 1 at 0x1234 thread T0\n"
            f"    #0 0x123 in parse_record {root}/parser/parse.c:42:3\n"
            f"    [{base}, {base + 16}) 'chunk' (line 23) <== Memory access at offset {base - 1} underflows this variable\n"
            f"SUMMARY: AddressSanitizer: stack-buffer-{kind} {root}/parser/parse.c:42:3\n")


def test_same_stack_underread_can_have_a_different_asan_redzone_label(tmp_path):
    from fbv3 import replay
    original, production = stack_bounds_trace(), stack_bounds_trace("underflow", 48, "/source")
    sig = compute_signature(original)
    expected = {"crash_class": sig.crash_class, "top_frames": list(sig.frames), "output_tail": original}
    assert triage.same_fault(expected, production, 1)
    reverse = {"crash_class": "stack-buffer-underflow", "top_frames": list(compute_signature(production).frames),
               "output_tail": production}
    assert triage.same_fault(reverse, original, 1)
    # Old recipient bundles retain the complete diagnostic outside crash.json.
    (tmp_path / "crash.json").write_text(json.dumps({k: v for k, v in expected.items() if k != "output_tail"}))
    (tmp_path / "sanitizer.log").write_text(original)
    assert triage.same_fault(replay.saved_fault(tmp_path), production, 1)
    assert not triage.same_fault({k: v for k, v in expected.items() if k != "output_tail"}, production, 1)
    assert not triage.same_fault({**expected, "top_frames": []}, production, 1, allow_unlocated=True)


@pytest.mark.parametrize("before,after", [
    ("READ of size 1", "WRITE of size 1"), ("READ of size 1", "READ of size 2"),
    ("'chunk'", "'other'"), ("line 23", "line 24"), ("[48, 64)", "[48, 80)"),
    ("offset 47", "offset 46"), ("offset 47 underflows", "offset 64 overflows"),
    ("parser/parse.c", "another/parse.c"), (":42:3", ":43:3"),
    ("stack-buffer-underflow", "heap-buffer-overflow"),
    (" <== Memory access", " Memory access"),
])
def test_stack_label_equivalence_requires_the_same_located_access(before, after):
    original = stack_bounds_trace()
    sig = compute_signature(original)
    expected = {"crash_class": sig.crash_class, "top_frames": list(sig.frames), "output_tail": original}
    assert not triage.same_fault(expected, stack_bounds_trace("underflow", 48, "/source").replace(before, after), 1)


@pytest.mark.parametrize("field,value", [("crash_class", []), ("crash_class", {}),
    ("output_tail", {}), ("top_frames", "parse.c"), ("top_frames", [["parse_record", "parse.c", None]]),
    ("top_frames", [["parse_record", "parse.c", "42"]])])
def test_incomplete_stack_fault_records_do_not_gain_label_equivalence(field, value):
    original = stack_bounds_trace()
    sig = compute_signature(original)
    expected = {"crash_class": sig.crash_class, "top_frames": list(sig.frames), "output_tail": original, field: value}
    assert not triage.same_fault(expected, stack_bounds_trace("underflow", 48, "/source"), 1)


def recursive_trace(rotation=0, line=10, file="tree.c", functions=("walk", "visit")):
    frames = [functions[(i + rotation) % len(functions)] for i in range(8)]
    return "ERROR: AddressSanitizer: stack-overflow\n" + "".join(
        f"    #{i} 0x123 in {name} /src/{file}:{line + i}:1\n" for i, name in enumerate(frames))


def test_recursive_fault_matches_a_located_cycle_despite_stack_rotation():
    original = recursive_trace()
    sig = compute_signature(original)
    expected = {"crash_class": sig.crash_class, "top_frames": list(sig.frames),
                "cycle": recursion_cycle(original)}
    rotated = recursive_trace(rotation=1, line=40)
    assert triage.same_fault(expected, rotated, 1)
    assert replay_identity(original) == replay_identity(rotated)
    assert not triage.same_fault(expected, recursive_trace(file="unrelated.c"), 1)
    assert not triage.same_fault(expected, recursive_trace(functions=("other",)), 1)
    assert not triage.same_fault(expected, original.replace("stack-overflow", "heap-buffer-overflow"), 1)
    single = "ERROR: AddressSanitizer: stack-overflow\n    #0 0x123 in walk /src/tree.c:10:1\n"
    assert not triage.same_fault(expected, single, 1)
    assert replay_identity(original) != replay_identity(recursive_trace(functions=("walk", "another")))


def test_recursive_fault_can_exhaust_the_stack_in_different_nonrecursive_helpers(tmp_path):
    from fbv3 import replay
    def helpers(name):
        return "".join(f"    #{i} 0x123 in {name}{i} /src/helpers.c:{20+i}:1\n" for i in range(3))
    original = recursive_trace(file="parsers/a/tree.c").replace("\n", "\n" + helpers("first"), 1)
    rotated = recursive_trace(rotation=1, file="parsers/a/tree.c").replace("\n", "\n" + helpers("later"), 1)
    sig = compute_signature(original)
    expected = {"crash_class": sig.crash_class, "top_frames": list(sig.frames),
                "cycle": recursion_cycle(original), "output_tail": original}
    assert not any(frame[0] in expected["cycle"] for frame in expected["top_frames"])
    assert triage.same_fault(expected, rotated, 1)
    assert not triage.same_fault(expected, rotated.replace("parsers/a/tree.c", "parsers/b/tree.c"), 1)
    assert not triage.same_fault(expected, recursive_trace(functions=("unrelated",)), 1)
    # An older recipient bundle has the complete diagnostic but only short
    # top frames in crash.json. It must remain independently replayable.
    (tmp_path / "crash.json").write_text(json.dumps({key: value for key, value in expected.items() if key != "output_tail"}))
    (tmp_path / "sanitizer.log").write_text(original)
    assert triage.same_fault(replay.saved_fault(tmp_path), rotated, 1)


def test_large_replay_logs_remain_available_outside_the_model_prompt(tmp_path):
    from types import SimpleNamespace
    from fbv3.triage import _model_evidence
    ws = SimpleNamespace(path=lambda name: tmp_path / name,
                         to_container=lambda path: "/ws/" + str(path.relative_to(tmp_path)))
    trace = "FIRST FAULT\n" + "recursive frame\n" * 2000 + "FINAL SUMMARY\n"
    original = {"replay_output": trace, "crash": {"top_frames": [["parse", "parser.c", 12]]}}
    shown = _model_evidence(ws, "finding", "audit", original)
    assert len(shown["replay_output"]) < 4200
    assert "FIRST FAULT" in shown["replay_output"] and "FINAL SUMMARY" in shown["replay_output"]
    saved = tmp_path / shown["complete_evidence_path"].removeprefix("/ws/")
    assert json.loads(saved.read_text()) == original


def test_recursive_triage_reaches_production_review_with_rotated_frames(tmp_path, monkeypatch):
    records, summary = exercise_triage(tmp_path, monkeypatch, "library_bug", True, "needs_review",
        original_trace=recursive_trace(), replay_traces=[recursive_trace(rotation=i % 2, line=20 + i)
                                                       for i in range(4)])
    assert records[0]["stable_replay"]["passed"]
    assert len(records[0]["stable_replay"]["attempts"]) == 3
    assert records[0]["production_verified"]
    assert records[0]["security_gate"]["decision"] == "needs_review"
    assert summary["reportable_bugs"] == 0


def test_feasible_production_availability_impact_can_make_a_recursive_fault_reportable(tmp_path, monkeypatch):
    impact = security_review()
    impact.update(impact_types=["denial_of_service"],
        observed_effect="The supported request-processing process exits on the retained input.",
        limitations="No memory corruption or code execution was demonstrated.")
    records, summary = exercise_triage(tmp_path, monkeypatch, "library_bug", True, "confirmed",
        original_trace=recursive_trace(), replay_traces=[recursive_trace(rotation=i % 2, line=20 + i)
        for i in range(4)], impact_review=impact)
    assert records[0]["security_impact"]["impact_types"] == ["denial_of_service"]
    assert records[0]["security_gate"]["decision"] == "in_scope"
    assert summary["reportable_bugs"] == 1


def test_verified_memory_fault_with_unknown_attacker_control_stays_reviewable(tmp_path, monkeypatch):
    impact = security_review()
    impact["decision"] = "needs_review"
    impact["checks"]["attacker_control"].update(verdict="unknown", evidence="The caller's trust boundary is not established.")
    records, summary = exercise_triage(tmp_path, monkeypatch, "library_bug", True, "needs_review", impact_review=impact)
    assert records[0]["production_verified"] and records[0]["basic_verified"]
    assert "security-impact" in records[0]["reason"] and summary["reportable_bugs"] == 0


def test_independently_reviewed_nonsecurity_event_is_resolved(tmp_path, monkeypatch):
    impact = security_review()
    impact.update(decision="not_security", impact_types=[],
        observed_effect="The disposable local process exits without a supported-production consequence.")
    impact["checks"]["security_consequence"].update(verdict="fail",
        evidence="The documented production caller enforces a finite nesting limit.")
    records, summary = exercise_triage(tmp_path, monkeypatch, "library_bug", True, "out_of_scope",
        original_trace=recursive_trace(), replay_traces=[recursive_trace(rotation=i % 2, line=20 + i)
        for i in range(4)], impact_review=impact)
    assert records[0]["production_verified"] and records[0]["basic_verified"]
    assert records[0]["security_gate"]["decision"] == "out_of_scope"
    assert summary["reportable_bugs"] == 0


def test_dedup_ignores_outer_callers_but_keeps_distinct_fault_lines():
    assert triage.fault_locations(["overflow|parse@p.c:12|caller_a@p.c"]) == \
        triage.fault_locations(["overflow|parse@p.c:12|caller_b@p.c"])
    assert triage.fault_locations(["overflow|parse@p.c:13"]) != \
        triage.fault_locations(["overflow|parse@p.c:12"])
    assert triage.fault_locations(["segv", "segv|parse@p.c"]) == set()


def test_unlocated_signal_does_not_merge_later_distinct_production_faults():
    first = {"signatures": ["segv", "segv|parse@p.c:12|caller_a@p.c"]}
    other = {"signatures": ["segv", "segv|parse@p.c:13|caller_b@p.c"]}
    same = {"signatures": ["segv|parse@p.c:12|caller_b@p.c"]}
    assert not triage.same_defect(first, other)
    assert not triage.same_defect({"signatures": ["segv"]}, {"signatures": ["segv"]})
    assert triage.same_defect(first, same)


def test_existing_confirmed_reports_are_reconciled_without_losing_inputs(tmp_path):
    store = Store(tmp_path)
    store.start_run("test", {})
    for name, signature in (("a", "overflow|parse@p.c:12|caller_a@p.c"),
                            ("b", "overflow|parse@p.c:12|caller_b@p.c")):
        dest = tmp_path / "results/findings" / name
        dest.mkdir(parents=True)
        (dest / "crash_input.bin").write_bytes(name.encode())
        cid, _ = store.add_crash(name, signature, name, crash_class="overflow", artifact=str(dest / "crash_input.bin"))
        rec = {"id": name, "lg": name, "project": "p", "status": "confirmed", "crash_ids": [cid],
               "signatures": [signature], "basic_verified": True, "production_verified": True,
               "report": f"results/findings/{name}/report.md"}
        store.set_triage(name, name, "confirmed", rec)
    triage.reconcile_duplicates(store, tmp_path)
    a, b = store.triages()
    assert a["status"] == "confirmed" and b["status"] == "duplicate" and b["duplicate_of"] == "a"
    assert (tmp_path / "results/findings/b/crash_input.bin").read_bytes() == b"b"
    assert "**duplicate**" in (tmp_path / "results/findings/b/report.md").read_text()
    store.close()


def test_current_policy_evidence_wins_over_legacy_canonical_report(tmp_path):
    store = Store(tmp_path)
    store.start_run("test", {})
    signature = "overflow|parse@p.c:12"
    for name in ("legacy", "current", "previous-duplicate"):
        dest = tmp_path / "results/findings" / name
        dest.mkdir(parents=True)
        cid, _ = store.add_crash(name, signature, name, crash_class="overflow")
        status = "duplicate" if name == "previous-duplicate" else "confirmed"
        rec = {"id": name, "lg": name, "project": "p", "status": status, "crash_ids": [cid],
               "signatures": [signature], "basic_verified": True, "production_verified": True,
               "report": f"results/findings/{name}/report.md"}
        if name == "current":
            rec.update(current_evidence())
        if status == "duplicate":
            rec["duplicate_of"] = "legacy"
        store.set_triage(name, name, status, rec)
    triage.reconcile_duplicates(store, tmp_path)
    records = {r["id"]: r for r in store.triages()}
    assert records["current"]["status"] == "confirmed"
    assert records["legacy"]["duplicate_of"] == "current"
    assert records["previous-duplicate"]["duplicate_of"] == "current"
    assert report.summarize(store)["reportable_bugs"] == 1
    store.close()


def test_reproducer_snapshot_rejects_external_symlinks(tmp_path):
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    (bundle / "reproduce.sh").write_text("exit 0\n")
    outside = tmp_path / "outside"
    outside.write_text("private")
    (bundle / "escape").symlink_to(outside)
    with pytest.raises(ValueError, match="leaves bundle"):
        triage.snapshot_bundle(bundle, tmp_path / "copy")
    assert not (tmp_path / "copy").exists()


def test_split_reproducer_regenerates_exact_input_before_build_and_run(tmp_path):
    import os
    source = tmp_path / "bundle"
    source.mkdir()
    (source / "build.sh").write_text('printf built > "$FBV3_OUTPUT/order"\n')
    (source / "run.sh").write_text('test "$(cat "$FBV3_OUTPUT/order")" = built\ncmp "$FBV3_INPUT" "$FBV3_BUNDLE/poc.bin"\n')
    artifact = tmp_path / "original.bin"
    artifact.write_bytes(bytes(range(256)))
    copied = tmp_path / "snapshot"
    triage.snapshot_bundle(source, copied)
    assert triage.prepare_reproducer_bundle(copied, artifact)
    output = tmp_path / "output"
    output.mkdir()
    env = {**os.environ, "FBV3_SOURCE": str(tmp_path), "FBV3_INPUT": str(artifact),
           "FBV3_BUNDLE": str(copied), "FBV3_OUTPUT": str(output)}
    run = subprocess.run(["bash", str(copied / "reproduce.sh")], env=env, capture_output=True)
    assert run.returncode == 0, run.stderr.decode()
    assert (output / "input.bin").read_bytes() == artifact.read_bytes()
    assert (output / ".fbv3-phase").read_text().strip() == "run"
    (copied / "generate_poc.py").write_text("import pathlib,sys; pathlib.Path(sys.argv[1]).write_bytes(b'wrong')\n")
    (output / "order").unlink()
    run = subprocess.run(["bash", str(copied / "reproduce.sh")], env=env, capture_output=True)
    assert run.returncode != 0 and not (output / "order").exists()
    assert (output / ".fbv3-phase").read_text().strip() == "input"


def test_default_reproducer_runs_without_python_but_custom_generator_is_required(tmp_path):
    import os
    import shutil
    bundle, output, programs = tmp_path / "bundle", tmp_path / "output", tmp_path / "bin"
    output.mkdir()
    programs.mkdir()
    for command in ("bash", "cp", "cmp"):
        (programs / command).symlink_to(shutil.which(command))
    artifact = tmp_path / "original"
    artifact.write_bytes(bytes(range(256)))
    triage.write_reproducer_sources(bundle, 'printf built > "$FBV3_OUTPUT/built"',
                                    'cmp -- "$FBV3_INPUT" "$FBV3_BUNDLE/poc.bin"')
    assert triage.prepare_reproducer_bundle(bundle, artifact)
    env = {**os.environ, "PATH": str(programs), "FBV3_SOURCE": str(tmp_path), "FBV3_INPUT": str(artifact),
           "FBV3_BUNDLE": str(bundle), "FBV3_OUTPUT": str(output)}
    def execute():
        return subprocess.run([str(programs / "bash"), str(bundle / "reproduce.sh")], env=env, capture_output=True)
    assert execute().returncode == 0
    assert (output / "input.bin").read_bytes() == artifact.read_bytes()
    (output / "built").unlink()
    (bundle / "poc.bin").write_bytes(b"changed")
    assert execute().returncode != 0 and not (output / "built").exists()
    (bundle / "poc.bin").write_bytes(artifact.read_bytes())
    (bundle / "generate_poc.py").write_text("raise SystemExit('custom generator')\n")
    failed = execute()
    assert failed.returncode == 127 and b"Custom PoC generator requires python3" in failed.stderr
    assert not (output / "built").exists()


@pytest.mark.parametrize("phase,trace,code,matched,incomplete", [
    ("build", TRACE, 1, False, True), ("input", "", 1, False, True),
    ("run", TRACE, 1, True, False), ("run", "", 137, False, True),
    ("run", "normal completion", 0, False, False),
    (None, "Cannot connect to the Docker daemon", 1, False, True),
    ("missing", "normal completion", 0, False, True),
    ("legacy", TRACE, 1, True, False),
])
def test_reproducer_distinguishes_unfinished_build_from_negative_result(
        tmp_path, monkeypatch, phase, trace, code, matched, incomplete):
    source, bundle, out = tmp_path / "source", tmp_path / "bundle", tmp_path / "attempt"
    source.mkdir()
    bundle.mkdir()
    if phase in ("missing", "legacy"):
        (bundle / "build.sh").write_text("exit 0\n")
        (bundle / "run.sh").write_text("exit 0\n")
    if phase == "missing":
        triage._json(bundle / ".fbv3-reproducer.json", {"format": "fbv3-reproducer-v1", "phase_tracking": True})
    artifact = tmp_path / "input"
    artifact.write_bytes(b"input")
    (out / "build").mkdir(parents=True)
    marker = out / "build/.fbv3-phase"
    marker.write_text("build\n")

    def run(argv, **kwargs):
        assert not marker.exists(), "a prior attempt must not determine this result"
        if phase not in (None, "missing", "legacy"):
            marker.write_text(phase + "\n")
        return subprocess.CompletedProcess(argv, code, b"", trace.encode())

    monkeypatch.setattr(triage.docker, "run_container", run)
    result = triage.run_reproducer(image="toolchain", source=source, artifact=artifact,
        bundle=bundle, out=out, expected=crash_fields())
    assert result["matched"] is matched
    assert bool(result["incomplete_reason"]) is incomplete


def test_saved_image_resolution_requires_exact_content_or_explicit_change(monkeypatch):
    saved = {"id": "old-id", "reference": "repo@old", "requested": "repo:tag", "content_sha256": "content"}
    installed = {"repo:tag": {"id": "new-id", "reference": "repo@new", "content_sha256": "content"}}
    monkeypatch.setattr(triage, "_image_ref", lambda ref: installed.get(ref, {"requested": ref}))
    resolved = triage.resolve_image(saved, "repo:tag")
    assert resolved["reference"] == "repo@new" and not resolved["changed"]
    installed["repo:tag"]["content_sha256"] = "different"
    with pytest.raises(triage.ConfigError, match="allow_image_change"):
        triage.resolve_image(saved, "repo:tag")
    assert triage.resolve_image(saved, "repo:tag", allow_change=True)["changed"]
    installed["old-id"] = {"id": "old-id", "reference": "old-id"}
    assert triage.resolve_image(saved, "repo:tag")["reference"] == "old-id"


def test_mutable_saved_tag_cannot_silently_change_the_toolchain(monkeypatch):
    saved = {"id": "old-id", "reference": "repo:tag", "requested": "repo:tag", "content_sha256": "original"}
    replacement = {"id": "new-id", "reference": "repo:tag", "content_sha256": "replacement"}
    monkeypatch.setattr(triage, "_image_ref", lambda ref: replacement if ref == "repo:tag" else {})
    with pytest.raises(triage.ConfigError, match="saved image is unavailable"):
        triage.resolve_image(saved, "repo:tag")
    assert triage.resolve_image(saved, "repo:tag", allow_change=True)["changed"]


def test_image_identity_normalizes_classic_and_containerd_metadata(monkeypatch):
    base = {"Architecture": "amd64", "Os": "linux", "RootFS": {"Layers": ["sha256:layer"]},
            "Config": {"Env": ["PATH=/bin"], "Cmd": ["bash"]}}
    classic = {**base, "Id": "config-id", "Config": {**base["Config"], "Image": "parent-id",
                "User": "", "AttachStdin": False, "Hostname": ""}}
    containerd = {**base, "Id": "manifest-id"}
    monkeypatch.setattr(triage.docker, "run", lambda argv, **kw:
        subprocess.CompletedProcess(argv, 0, json.dumps(classic if argv[-1] == "classic" else containerd).encode(), b""))
    assert triage._image_ref("classic")["content_sha256"] == triage._image_ref("containerd")["content_sha256"]
    containerd["Config"]["Env"] = ["PATH=/different"]
    assert triage._image_ref("classic")["content_sha256"] != triage._image_ref("containerd")["content_sha256"]


def test_reproducer_keeps_full_logs_and_uses_a_clean_bounded_container(tmp_path, monkeypatch):
    source, bundle = tmp_path / "src", tmp_path / "bundle"
    source.mkdir()
    bundle.mkdir()
    artifact = tmp_path / "input.bin"
    artifact.write_bytes(b"input")
    calls = []
    output = "x" * 25000 + TRACE

    def run(argv, **kwargs):
        calls.append((argv, kwargs))
        return subprocess.CompletedProcess(argv, 1, b"", output.encode())

    monkeypatch.setattr(triage.docker, "run_container", run)
    result = triage.run_reproducer(image="toolchain", source=source, artifact=artifact,
        bundle=bundle, out=tmp_path / "attempt", expected=crash_fields(), timeout_s=17)
    assert result["matched"]
    assert (tmp_path / "attempt/output.log").read_text() == output
    argv, kw = calls[0]
    assert kw["timeout"] == 17
    assert "none" == argv[argv.index("--network") + 1]
    assert any(a.startswith("--memory=") for a in argv)
    assert triage.docker.bind_mount(source, "/source", "ro")[1] in argv
    assert not any("target=/out" in a for a in argv)


@pytest.mark.parametrize("verdict,production,expected", [
    ("library_bug", True, "confirmed"), ("library_bug", False, "needs_review"),
    ("harness_issue", True, "harness_issue"), ("needs_review", False, "needs_review"),
    ("library_bug", True, "duplicate"),
])
def test_report_status_depends_on_independent_verification(tmp_path, monkeypatch, verdict, production, expected):
    exercise_triage(tmp_path, monkeypatch, verdict, production, expected)


@pytest.mark.parametrize("audit,flaky,feedback_response,expected", [
    ("fail", False, None, "harness_issue"), ("unknown", False, None, "needs_review"),
    ("pass", True, None, "unstable"), ("pass", False, "", "needs_review"),
    ("pass", False, "The public API path and validation are documented.", "confirmed"),
])
def test_policy_gates_and_maintainer_requests(tmp_path, monkeypatch, audit, flaky, feedback_response, expected):
    exercise_triage(tmp_path, monkeypatch, "library_bug", True, expected,
                    audit=audit, flaky=flaky, feedback_response=feedback_response)


@pytest.mark.parametrize("review,mutate", [("fail", False), ("unknown", False), ("pass", True)])
def test_invalid_or_changed_production_bundle_cannot_confirm(tmp_path, monkeypatch, review, mutate):
    exercise_triage(tmp_path, monkeypatch, "library_bug", True, "needs_review",
                    production_verdict=review, mutate_bundle=mutate)


@pytest.mark.parametrize("same_defect,expected,reportable", [(True, "confirmed", 0),
    (False, "confirmed", 1), (None, "needs_review", 0)])
def test_existing_upstream_reports_are_compared_before_reporting(tmp_path, monkeypatch, same_defect, expected, reportable):
    candidate = {"url": "https://github.com/o/p/issues/12", "title": "Parser fault",
                 "body_sha256": "abc", "body": "The faulty parser reads past a record."}
    monkeypatch.setattr(triage.upstream, "find_existing_issues", lambda *a, **k:
                        {"repository": "o/p", "queries": ["repo:o/p is:issue parse_record", "repo:o/p is:pr parse_record"],
                         "candidates": [candidate], "error": ""})
    records, summary = exercise_triage(tmp_path, monkeypatch, "library_bug", True, expected,
        existing_issues=[{"url": candidate["url"], "same_defect": same_defect, "evidence": "Compared the root cause."}])
    assert summary["reportable_bugs"] == reportable
    assert (records[0].get("upstream_status") == "known_issue") == (same_defect is True)


def test_failed_upstream_lookup_never_claims_a_new_reportable_issue(tmp_path, monkeypatch):
    monkeypatch.setattr(triage.upstream, "find_existing_issues", lambda *a, **k:
                        {"queries": ["repo:o/p is:issue parse_record"], "candidates": [], "error": "rate limit"})
    records, summary = exercise_triage(tmp_path, monkeypatch, "library_bug", True, "needs_review")
    assert records[0]["existing_issue_gate"]["lookup_error"] == "rate limit"
    assert summary["reportable_bugs"] == 0


def test_unidentified_upstream_keeps_a_reproduced_bug_pending_review(tmp_path, monkeypatch):
    monkeypatch.setattr(triage.upstream, "find_existing_issues", _REAL_ISSUE_LOOKUP)
    records, summary = exercise_triage(tmp_path, monkeypatch, "library_bug", True, "needs_review")
    assert records[0]["production_verified"]
    assert "cannot be searched" in records[0]["upstream_lookup"]["error"]
    assert summary["reportable_bugs"] == 0


def test_interrupted_triage_keeps_an_established_upstream_issue_link(tmp_path, monkeypatch):
    candidate = {"url": "https://github.com/o/p/issues/12", "title": "Parser fault", "body_sha256": "abc"}
    monkeypatch.setattr(triage.upstream, "find_existing_issues", lambda *a, **k:
                        {"queries": ["repo:o/p parse_record"], "candidates": [candidate]})
    records, summary = exercise_triage(tmp_path, monkeypatch, "library_bug", False, "needs_review",
        stop_after_submission=True, existing_issues=[{"url": candidate["url"], "same_defect": True,
                                                      "evidence": "Same source location and input contract."}])
    assert records[0]["upstream_status"] == "known_issue"
    assert report.upstream_links(records[0])[0]["url"] == candidate["url"]
    assert not records[0]["production_verified"] and summary["reportable_bugs"] == 0


def test_stopping_during_stability_replays_retains_the_incomplete_report(tmp_path, monkeypatch):
    records, summary = exercise_triage(tmp_path, monkeypatch, "library_bug", True, "needs_review", stop_after_replay=2)
    assert "wall-clock budget" in records[0]["reason"]
    assert records[0]["triage_state"] == "interrupted"
    assert not records[0]["production_verified"] and summary["reportable_bugs"] == 0
    replays = tmp_path / "run/results/findings" / records[0]["id"] / "replays"
    assert sorted(p.name for p in replays.iterdir()) == ["1.log"]


def test_triage_container_timeout_uses_the_remaining_wall_clock(monkeypatch, tmp_path):
    monkeypatch.setattr(triage.time, "monotonic", lambda: 100.25)
    pool = SimpleNamespace(stopped=threading.Event(), deadline=105.5)
    stage = triage.TriageStage(None, None, pool, run_id="r", run_dir=tmp_path, source=tmp_path)
    assert stage._timeout(600) == 5
    assert stage._timeout(2) == 2
    local = triage.TriageStage(None, None, pool, run_id="r", run_dir=tmp_path, source=tmp_path, deadline=102.5)
    assert local._timeout(600) == 2
    later = triage.TriageStage(None, None, pool, run_id="r", run_dir=tmp_path, source=tmp_path, deadline=200.0)
    assert later._timeout(600) == 5
    pool.stopped.set()
    with pytest.raises(triage._BudgetExpired):
        stage._timeout(600)


def test_retry_queue_finishes_new_evidence_before_revisiting_policy_gates(tmp_path):
    store = Store(tmp_path)
    store.start_run("test", {})
    cases = [
        ("policy", {"basic_verified": True, "production_verified": True}),
        ("fresh", {}),
        ("partial", {"basic_verified": True}),
        ("feedback", {"feedback_pending": True, "production_verified": True}),
        ("resolved", {"status": "harness_only"}),
        ("clean_replay", {"status": "not_reproduced"}),
    ]
    for short, fields in cases:
        store.add_crash("fuzz", short, short, artifact="missing")
        if fields:
            record = {"id": "fuzz-" + short, "status": "needs_review", **fields}
            store.set_triage(record["id"], "fuzz", record["status"], record)
    def names(**kwargs):
        return [group[0]["signature_short"] for group in triage.finding_queue(store, "fuzz", **kwargs)]
    assert names() == ["feedback", "fresh", "partial", "policy", "resolved", "clean_replay"]
    assert names(skip_ids={"fuzz-feedback", "fuzz-fresh"}) == ["partial", "policy", "resolved", "clean_replay"]
    assert names(only_id="fuzz-policy") == ["policy"]
    store.close()


def test_report_queue_prioritizes_maintainers_and_new_security_impact(tmp_path):
    store = Store(tmp_path)
    store.start_run("test", {})
    cases = [
        ("resource", "stack-overflow", {}),
        ("known", "heap-use-after-free", {"upstream_status": "known_issue", "basic_verified": True}),
        ("memory", "heap-buffer-overflow", {"basic_verified": True}),
        ("other", "undefined-behavior", {}),
        ("feedback", "stack-overflow", {"feedback_pending": True}),
    ]
    try:
        for short, crash_class, fields in cases:
            store.add_crash("fuzz", short, short, artifact="missing", crash_class=crash_class)
            if fields:
                record = {"id": "fuzz-" + short, "status": "needs_review", **fields}
                store.set_triage(record["id"], "fuzz", record["status"], record)
        order = [group[0]["signature_short"] for group in triage.finding_queue(store, "fuzz")]
        assert order == ["feedback", "memory", "other", "resource", "known"]
        # A reviewed attacker-controlled denial of service remains valuable;
        # the crash class alone must never silently discard it.
        from report_contract import security_review
        record = {"status": "needs_review", "security_impact": {**security_review(), "impact_types": ["denial_of_service"]}}
        assert triage.finding_priority(record, [{"crash_class": "stack-overflow"}]) < \
               triage.finding_priority({}, [{"crash_class": "undefined-behavior"}])
    finally:
        store.close()


def test_report_queue_prioritizes_bound_jvm_properties_and_security_sanitizers():
    import hashlib
    from fbv3.jvm.properties import API_DIR, api_source, binding
    from fbv3.jvm.evidence import fault
    item = {"id": "html_embedding", "description": "Public output excludes script end tags",
        "citations": ["p/Parser.java:4"], "check": {"kind": "forbidden_bytes",
        "value_base64": "PC9zY3JpcHQ=", "ascii_case_insensitive": True}}
    recipe = {"semantic_properties": [item]}
    found = fault("== Java Exception: fbv3.api.PropertyChecks$Violation: FBV3_PROPERTY:html_embedding\n"
                  "\tat fbv3.api.PropertyChecks.check(PropertyChecks.java:40)\n", "fuzz.Target")
    files = {API_DIR + "/PropertyChecks.java": hashlib.sha256(api_source(recipe).encode()).hexdigest(),
             API_DIR + "/fbv3/api/PropertyChecks.class": "a" * 64}
    prop = {"crash_class": found["class"], "semantic_property": binding(recipe, found, files)}
    ordinary = [{"crash_class": "java.lang.ArrayIndexOutOfBoundsException"}]
    assert triage.finding_priority({}, [prop]) < triage.finding_priority({}, ordinary)
    assert triage.finding_priority({}, [{"crash_class": "com.code_intelligence.jazzer.api.FuzzerSecurityIssueCritical"}]) < \
           triage.finding_priority({}, ordinary)
    assert triage.finding_priority({}, [{"crash_class": prop["crash_class"]}]) == triage.finding_priority({}, ordinary)
    assert triage.finding_priority({}, [{**prop, "semantic_property": {}}]) == triage.finding_priority({}, ordinary)
    assert triage.finding_priority({"upstream_status": "known_issue"}, [prop]) > triage.finding_priority({}, ordinary)
    assert triage.finding_priority({}, [{"crash_class": "heap-use-after-free"}]) < triage.finding_priority({}, [prop])


def test_report_queue_prioritizes_jvm_resource_errors_without_confirming_them():
    ordinary = [{"crash_class": "java.lang.NumberFormatException"}]
    critical = [{"crash_class": "com.code_intelligence.jazzer.api.FuzzerSecurityIssueCritical"}]
    for kind in ("java.lang.OutOfMemoryError", "java.lang.StackOverflowError"):
        resource = [{"crash_class": kind}]
        assert triage.finding_priority({}, critical) < triage.finding_priority({}, resource)
        assert triage.finding_priority({}, resource) < triage.finding_priority({}, ordinary)
        assert triage.finding_priority({"upstream_status": "known_issue"}, resource) > triage.finding_priority({}, ordinary)
        assert triage.finding_priority({"feedback_pending": True}, ordinary) < triage.finding_priority({}, resource)


def test_previous_triage_work_is_finding_specific_and_stays_inside_its_workspace(tmp_path):
    from fbv3.sandbox.workspace import Workspace
    root = tmp_path / "run"
    store = Store(root)
    store.start_run("test", {})
    ws = Workspace(root / "triage/fuzz").layout()
    for sid, subject, directory in (("good", "fuzz-a", ws.path("sessions/good")),
            ("other", "fuzz-b", ws.path("sessions/other")),
            ("outside", "fuzz-a", tmp_path / "outside")):
        triage._json(directory / "out/triage.json", {"title": sid})
        store.start_session(sid, "triager", "codex", "triage", subject, str(directory))
    saved = triage.previous_triage_sessions(store, ws, "fuzz-a")
    assert saved == [{"id": "good", "status": "running", "directory": "/ws/sessions/good",
                      "submission": {"title": "good"}}]
    store.close()


def test_previous_triage_submission_cannot_follow_an_external_link(tmp_path):
    from fbv3.sandbox.workspace import Workspace
    root = tmp_path / "run"
    store = Store(root)
    store.start_run("test", {})
    ws = Workspace(root / "triage/fuzz").layout()
    directory = ws.path("sessions/prior")
    (directory / "out").mkdir(parents=True)
    external = tmp_path / "external.json"
    external.write_text('{"title": "outside data"}')
    (directory / "out/triage.json").symlink_to(external)
    store.start_session("prior", "triager", "codex", "triage", "fuzz-a", str(directory))
    assert triage.previous_triage_sessions(store, ws, "fuzz-a")[0]["submission"] == {}
    store.close()


@pytest.mark.parametrize("interrupted_copy", [False, True])
def test_untriaged_crashes_get_complete_replayable_pending_packages(tmp_path, monkeypatch, interrupted_copy):
    from fbv3.build import evidence as build_evidence
    root = tmp_path / "run"
    source = root / "shared/src"
    source.mkdir(parents=True)
    (source / "parse.c").write_text("/* original source */\n")
    runtime = root / "lg/fuzz/out/address"
    runtime.mkdir(parents=True)
    (runtime / "fuzz").write_bytes(b"saved binary")
    build_evidence.record(runtime, "fuzz", log="saved compiler log\n", recipe=None, image="builder",
        sanitizer="address", engine="libfuzzer", language="c", marker="marker",
        provided_sources={}, staged_sources={})
    crash = root / "lg/fuzz/crashes/abc-first.bin"
    crash.parent.mkdir()
    crash.write_bytes(b"original")
    (crash.parent / "abc-second.bin").write_bytes(b"variant")
    (crash.parent / "abc-first.bin.log").write_text(TRACE)
    task = Task.from_dict({"name": "pending", "project": "p", "stages": ["directed"],
        "triage": {"enabled": False}, "prebuilt": [{"name": "fuzz", "binary": "fuzz", "asan_out": str(runtime)}]})
    store = Store(root)
    store.start_run(task.name, task.to_dict())
    store.add_crash("fuzz", "heap-buffer-overflow|parse_record@parse.c:42", "abc", artifact=str(crash),
        crash_class="heap-buffer-overflow", top_frames=[["parse_record", "parse.c", 42]], output_tail="truncated")
    monkeypatch.setattr(triage, "_image_ref", lambda tag: {"reference": tag, "id": tag})
    monkeypatch.setattr(triage, "reproduce", lambda **kw: pytest.fail("pending packaging must not execute a target"))
    if interrupted_copy:
        original_copy = triage.copy_runtime_bundle
        def failed_copy(*args, **kwargs):
            raise OSError("temporary storage failure")
        monkeypatch.setattr(triage, "copy_runtime_bundle", failed_copy)
        with pytest.raises(triage.ConfigError, match="incomplete crash evidence"):
            triage.package_pending(task, store, root, source)
        partial = store.triages()[0]
        assert partial["evidence_packaging"]["complete"] is False
        assert "evidence_packaging" in report.reportability(partial)["blocked_by"]
        assert crash.read_bytes() == b"original"
        assert (root / partial["report"]).is_file()
        partial["disclosure"] = {"discoverer": "Recorded researcher"}
        store.set_triage(partial["id"], "fuzz", partial["status"], partial)
        monkeypatch.setattr(triage, "copy_runtime_bundle", original_copy)
    assert triage.package_pending(task, store, root, source) == 1
    assert triage.package_pending(task, store, root, source) == 0
    rec = store.triages()[0]
    dest = root / "results/findings" / rec["id"]
    assert rec["status"] == "needs_review" and rec["triage_state"] == "pending" and not report.is_reportable(rec)
    assert rec["evidence_packaging"]["complete"] is True
    if interrupted_copy:
        assert rec["disclosure"]["discoverer"] == "Recorded researcher"
        assert any((root / "results/history").glob("*/triage.json"))
    assert (dest / "inputs/abc/abc-second.bin").read_bytes() == b"variant"
    assert (dest / "sanitizer.log").read_text() == TRACE
    assert (dest / "runtime/fuzz").read_bytes() == b"saved binary"
    recipe = json.loads((dest / "build_recipe.json").read_text())
    assert (dest / recipe["compiler_evidence"]["build_log"]).read_text() == "saved compiler log\n"
    from fbv3.evidence import inspect_evidence
    assert inspect_evidence(dest)["ok"]
    store.close()


def test_retriage_keeps_disclosure_metadata_and_saved_patch(tmp_path, monkeypatch):
    exercise_triage(tmp_path, monkeypatch, "library_bug", True, "confirmed", prior_disclosure=True)


def test_retriage_can_use_prior_source_locations_without_reusing_its_verdict(tmp_path, monkeypatch):
    exercise_triage(tmp_path, monkeypatch, "library_bug", True, "harness_issue",
                    audit="fail", prior_path_audit=path_audit("pass"))


def test_reproduction_retries_keep_the_prior_disclosure_record(tmp_path, monkeypatch):
    from fbv3 import disclosure
    original = disclosure.archive_superseded_verification
    checked = []
    def archive(record, directory, environment, *, previous=None):
        assert isinstance(previous, dict)
        checked.append(previous["disclosure"]["status"])
        return original(record, directory, environment, previous=previous)
    monkeypatch.setattr(disclosure, "archive_superseded_verification", archive)
    exercise_triage(tmp_path, monkeypatch, "library_bug", False, "needs_review", prior_disclosure=True)
    assert checked == ["submitted"]


def test_interrupted_retry_preserves_submitted_analysis_and_reproducer(tmp_path, monkeypatch):
    records, summary = exercise_triage(tmp_path, monkeypatch, "library_bug", False, "needs_review",
                                      stop_after_submission=True)
    record = records[0]
    assert record["triage_state"] == "interrupted" and record["basic_verified"]
    assert record["analysis"]["root_cause"] == "parse.c:42"
    assert record["session_id"] == "test"
    saved = tmp_path / "run/results/findings" / record["id"] / record["reproduction_attempts"][0]["directory"]
    assert (saved / "bundle/reproduce.sh").read_text() == "exit 0\n"
    assert json.loads((saved / "result.json").read_text()) == {"matched": False}
    assert not record["production_verified"] and summary["reportable_bugs"] == 0


def test_missing_retry_submission_keeps_the_previous_valid_result(tmp_path, monkeypatch):
    records, _ = exercise_triage(tmp_path, monkeypatch, "library_bug", False, "needs_review",
                                 missing_later_submission=True)
    assert records[0]["analysis"]["title"] == "Finding"
    assert records[0]["basic_verified"]
    assert len(records[0]["reproduction_attempts"]) == 1


def test_all_reproduction_attempts_keep_unsubmitted_and_interrupted_evidence(tmp_path):
    session = tmp_path / "session/out"
    destination = tmp_path / "finding"
    record = {}
    for rid, result in (("a" * 32, {"matched": False, "phase": "build"}), ("b" * 32, None)):
        attempt = session / "reproductions" / rid
        (attempt / "bundle").mkdir(parents=True)
        (attempt / "bundle/build.sh").write_text("exit 1\n")
        (attempt / "bundle/run.sh").write_text("exit 0\n")
        (attempt / "output.log").write_text("retained complete output\n")
        if result is not None:
            triage._json(attempt / "result.json", result)
    assert triage.retain_reproduction_attempts(session, destination, record, "session") == 2
    assert triage.retain_reproduction_attempts(session, destination, record, "session") == 0
    assert [item["completed"] for item in record["reproduction_attempts"]] == [True, False]
    assert not any(item["matched"] for item in record["reproduction_attempts"])
    for item in record["reproduction_attempts"]:
        saved = destination / item["directory"]
        assert (saved / "bundle/build.sh").read_text() == "exit 1\n"
        assert (saved / "output.log").read_text() == "retained complete output\n"


def test_reproduction_retention_does_not_follow_external_attempts(tmp_path):
    session = tmp_path / "session/out"
    source = session / "reproductions"
    source.mkdir(parents=True)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "reproduce.sh").write_text("exit 0\n")
    try:
        (source / ("a" * 32)).symlink_to(outside, target_is_directory=True)
        attempt = source / ("b" * 32)
        attempt.mkdir()
        (attempt / "bundle").symlink_to(outside, target_is_directory=True)
    except OSError:
        pytest.skip("symbolic links unavailable")
    record = {}
    assert triage.retain_reproduction_attempts(session, tmp_path / "finding", record, "session") == 0
    assert not record


def test_failed_original_replay_does_not_clear_unanswered_feedback(tmp_path, monkeypatch):
    exercise_triage(tmp_path, monkeypatch, "library_bug", True, "not_reproduced",
                    feedback_response="", replay_matches=False)


@pytest.mark.parametrize("attempt,output,code", [
    (1, "Cannot connect to the Docker daemon", 125),
    (2, "replay timed out", 124), (3, "Killed", 137),
    (1, "", 130), (2, "Terminated", 143), (3, "", -15), (1, "", 152),
    (1, "exec /out/fuzz: no such file or directory\n", 1),
    (2, "exec /out/fuzz: exec format error\n", 1),
    (3, "/out/fuzz: /lib/libc.so.6: version `GLIBC_2.38' not found", 1),
    (3, 'MemorySanitizer: CHECK failed: msan_linux.cpp:193 "personality"', 1),
    (3, "FATAL: MemorySanitizer: unable to disable ASLR (perhaps sandboxing is enabled?).", 1),
])
def test_incomplete_original_or_stability_replay_remains_reviewable(tmp_path, monkeypatch, attempt, output, code):
    records, _ = exercise_triage(tmp_path, monkeypatch, "library_bug", True, "needs_review",
                                replay_failure=(attempt, output, code))
    assert "did not complete" in records[0]["reason"]


def test_exhausted_production_build_failure_is_not_harness_only(tmp_path, monkeypatch):
    records, _ = exercise_triage(tmp_path, monkeypatch, "library_bug", False, "needs_review",
        production_failure="standalone reproducer did not finish its build phase")
    assert "did not finish its build phase" in records[0]["reason"]


def exercise_triage(tmp_path, monkeypatch, verdict, production, expected, *, audit="pass", flaky=False, feedback_response=None,
                    production_verdict="pass", mutate_bundle=False, existing_issues=None, stop_after_replay=0,
                    prior_disclosure=False, replay_matches=True, original_trace=TRACE, replay_traces=None,
                    replay_failure=None, production_failure="", stop_after_submission=False,
                    missing_later_submission=False, impact_review=None, prior_path_audit=None):
    src = tmp_path / "source"
    src.mkdir()
    (src / "parse.c").write_text("/* source snapshot */\n")
    run_dir = tmp_path / "run"
    store = Store(run_dir)
    store.start_run("test", {})
    out = tmp_path / "out"
    out.mkdir()
    (out / "fuzz").write_bytes(b"existing binary")
    harness = tmp_path / "fuzz.c"
    harness.write_text("/* existing harness */\n")
    art = tmp_path / "crash.bin"
    art.write_bytes(b"input")
    sig = compute_signature(original_trace)
    fields = {"signature": sig.key, "signature_short": sig.short,
              "crash_class": sig.crash_class, "top_frames": list(sig.frames)}
    store.add_crash("fuzz", fields["signature"], fields["signature_short"],
                    artifact=str(art), source="global", crash_class=fields["crash_class"],
                    top_frames=fields["top_frames"], output_tail=original_trace,
                    cycle=recursion_cycle(original_trace) if sig.crash_class == "stack-overflow" else [])
    if prior_disclosure or prior_path_audit is not None:
        fid = "fuzz-" + fields["signature_short"]
        previous = run_dir / "results/findings" / fid
        previous.mkdir(parents=True)
        if prior_disclosure:
            (previous / "disclosure").mkdir()
            (previous / "disclosure/patch.diff").write_text("saved patch\n")
        old = {"id": fid, "project": "p", "lg": "fuzz", "status": "needs_review"}
        if prior_disclosure:
            old["disclosure"] = {"status": "submitted", "fix": {"patch_file": "disclosure/patch.diff"}}
        triage._json(previous / "triage.json", old)
        store.set_triage(fid, "fuzz", "needs_review", old)
    if feedback_response is not None:
        store.add_feedback(triage.upstream.new_feedback(project="p", finding_id="fuzz-" + fields["signature_short"],
            decision="needs_information", message="Please establish public API reachability.", source="email:upstream/1"))
    if expected == "duplicate":
        store.set_triage("prior", "another-harness", "confirmed", {**current_evidence(), "id": "prior", "status": "confirmed",
            "signatures": [fields["signature"]], "report": "results/findings/prior/report.md"})
    task = Task.from_dict({"name": "test", "project": "p", "stages": ["directed"],
                          "triage": {"policy_dir": str(tmp_path / "policies")},
                          "prebuilt": [{"name": "fuzz", "binary": "fuzz", "asan_out": str(out)}]})
    monkeypatch.setattr(triage, "_image_ref", lambda x: {"reference": x, "id": x})
    if prior_path_audit is not None:
        old.update(path_audit=prior_path_audit, input_sha256=triage.sha256(art),
                   verification_environment=triage.preserve_environment(task, run_dir, src))
        triage._json(previous / "triage.json", old)
        store.set_triage(fid, "fuzz", "needs_review", old)
    original_replays = []
    stopped = threading.Event()
    def reproduce(**kw):
        original_replays.append(kw)
        if replay_failure and len(original_replays) == replay_failure[0]:
            return replay_failure[1:]
        if replay_traces is not None:
            return replay_traces[len(original_replays) - 1], 1
        if stop_after_replay and len(original_replays) == stop_after_replay:
            stopped.set()
        return (TRACE.replace("parse_record", "other_fault") if not replay_matches or (flaky and len(original_replays) == 3) else TRACE, 1)
    monkeypatch.setattr(triage, "reproduce", reproduce)
    monkeypatch.setattr(triage.Workspace, "start", lambda self, *a, **k: setattr(self, "container", "test"))
    monkeypatch.setattr(triage.Workspace, "stop", lambda self: None)
    replay_calls = []

    def replay(**kw):
        replay_calls.append(kw)
        assert (kw["bundle"] / "reproduce.sh").read_text() == "exit 0\n"
        return {"matched": production, "exit_code": 1, "incomplete_reason": production_failure}

    monkeypatch.setattr(triage, "run_reproducer", replay)

    class Pool:
        n = 0
        submissions = 0

        def run(self, *args, **kw):
            self.n += 1
            saved = next(record for record in store.triages() if record["id"] == kw["subject"])
            assert saved["triage_state"] == "running" and saved["replay"]["matched"]
            assert (run_dir / saved["report"]).is_file()
            if args[0] == "triager":
                assert saved["stable_replay"]["passed"] and "upstream_lookup" in saved
            if args[0] == "production_reviewer":
                assert saved["production_replay"]["matched"] and not saved["production_verified"]
            root = kw["session_root"] / f"triager-test-{self.n}" / "out"
            if args[0] == "crash_auditor":
                if prior_path_audit is not None:
                    evidence = json.loads(kw["task"].split("Evidence:\n", 1)[1])
                    saved_audit = Path(kw["ctx"]["ws_root"]) / evidence["previous_path_audit_path"].removeprefix("/ws/")
                    assert json.loads(saved_audit.read_text())["audit"] == prior_path_audit
                triage._json(root / "path_audit.json", path_audit(audit))
                return SimpleNamespace(session_id="audit", out_dir=root, status="completed", final_text="")
            if args[0] == "production_reviewer":
                triage._json(root / "production_review.json", production_review(production_verdict))
                if mutate_bundle:
                    (Path(kw["ctx"]["production_bundle"]) / "reproduce.sh").write_text("changed during review\n")
                return SimpleNamespace(session_id="production-review", out_dir=root, status="completed", final_text="")
            if args[0] == "security_reviewer":
                assert saved["production_verified"]
                impact = impact_review if impact_review is not None else security_review()
                if impact_review is None and fields["crash_class"] == "stack-overflow":
                    impact.update(decision="needs_review", impact_types=["denial_of_service"])
                    impact["checks"]["security_consequence"].update(verdict="unknown",
                        evidence="No supported service or shared availability impact was established.")
                triage._json(root / "security_impact.json", impact)
                return SimpleNamespace(session_id="security-review", out_dir=root, status="completed", final_text="")
            self.submissions += 1
            if missing_later_submission and self.submissions > 1:
                return SimpleNamespace(session_id="empty", out_dir=root, status="completed", final_text="")
            bundle = root / "reproductions" / ("a" * 32) / "bundle"
            bundle.mkdir(parents=True)
            (bundle / "reproduce.sh").write_text("exit 0\n")
            triage._json(bundle.parent / "result.json", {"matched": production})
            triage._json(root / "triage.json", {"verdict": verdict, "title": "Finding",
                "summary": "Summary", "root_cause": "parse.c:42", "harness_review": "public API",
                "production_notes": "attempted", "production_exhausted": bool(production_failure), "reproduction_id": "a" * 32,
                "feedback_response": feedback_response or "",
                "feedback_responses": [{"feedback_id": fid, "response": feedback_response,
                    "evidence": "parse.c:42 and the retained production replay"}
                    for fid in kw["ctx"].get("feedback_ids", [])] if feedback_response else [],
                "existing_issues": existing_issues or [],
                "security_assessment": {"attacker_controlled": True, "evidence": "public parser consumes the input"}})
            if stop_after_submission:
                stopped.set()
            return SimpleNamespace(session_id="test", out_dir=root, status="completed", final_text="")

    lg = LogicGroup("fuzz", "fuzz", out, harness_sources=[harness])
    pool = Pool()
    pool.stopped = stopped
    stage = triage.TriageStage(task, store, pool, run_id=store.run_id, run_dir=run_dir, source=src)
    records = stage.run(lg)
    assert stage.interrupted == (records[0]["triage_state"] == "interrupted")
    assert records[0]["status"] == expected
    if expected == "duplicate":
        assert records[0]["duplicate_of"] == "prior"
    early = audit != "pass" or flaky or bool(stop_after_replay) or not replay_matches or bool(replay_failure) or stop_after_submission
    assert len(replay_calls) == (0 if early else 1)
    dest = run_dir / "results/findings" / records[0]["id"]
    assert (dest / "crash_input.bin").read_bytes() == art.read_bytes()
    assert (dest / "runtime/fuzz").is_file() and (dest / "fuzzer.c").is_file()
    assert (dest / "replay.sh").is_file()
    assert (dest / "reproduce.sh").is_file() == (not early)
    assert (dest / "VERIFY.md").read_text().splitlines()[-1] == (
        "binary_reproduction=TP" if production and verdict == "library_bug" and not early
        and production_verdict == "pass" and not mutate_bundle else "binary_reproduction=FP")
    assert all(section in (dest / "report.md").read_text() for section in
               ("## Summary", "Root Cause", "## PoC", "## Impact", "## Suggested Fix"))
    assert f"fbv3 reproduce . --finding {records[0]['id']} --harness" in (dest / "issue.md").read_text()
    assert ('status: "submitted"' if prior_disclosure else 'status: "recorded"') in (dest / "vuln.yaml").read_text()
    if prior_disclosure:
        assert records[0]["disclosure"]["status"] == "submitted"
        assert (dest / "disclosure/patch.diff").read_text() == "saved patch\n"
    with tarfile.open(run_dir / "results/environment/source.tar.gz") as archive:
        assert "src/parse.c" in archive.getnames()
    summary = report.summarize(store)
    assert summary["confirmed_bugs"] == (1 if expected in ("confirmed", "duplicate") else 0)
    assert records[0]["report"] in report.markdown(store, summary, run_dir)
    if feedback_response is not None:
        assert records[0]["feedback_pending"] == (not bool(feedback_response))
    if expected in ("harness_issue", "unstable"):
        dropped = run_dir / "results/dropped_crashes" / (records[0]["id"] + ".yaml")
        assert json.loads(dropped.read_text())["status"] == expected
    store.close()
    return records, summary
