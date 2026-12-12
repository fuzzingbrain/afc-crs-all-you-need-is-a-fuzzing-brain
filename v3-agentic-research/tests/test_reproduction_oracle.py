import hashlib
import os
import subprocess
import socket
import shlex
import json
from pathlib import Path

import pytest

from fbv3 import triage
from fbv3.config import ConfigError
from fbv3.fuzz.signature import compute_signature
from fbv3 import reproduction_oracle as oracle

CONTENT = b"controlled archive entry\n"
TRACE = ("== Java Exception: com.code_intelligence.jazzer.api.FuzzerSecurityIssueCritical: "
         "File path traversal: /tmp/escaped\n"
         "\tat org.example.Archive.unpack(Archive.java:42)\n"
         "\tat fuzz.Target.fuzzerTestOneInput(Target.java:12)\n")


def http_setup(tmp_path, port=18080):
    bundle, artifact, expected, _ = setup(tmp_path)
    trace = TRACE.replace("FuzzerSecurityIssueCritical: File path traversal: /tmp/escaped",
                          "FuzzerSecurityIssueMedium: Server Side Request Forgery (SSRF)\n"
                          + f"Attempted connection to: localhost:{port}")
    sig = compute_signature(trace)
    expected = {"crash_class": sig.crash_class, "top_frames": list(sig.frames), "output_tail": trace}
    spec = {"kind": "http_request", "port": port, "method": "POST", "path": "/witness?value=1"}
    return bundle, artifact, expected, spec


def setup(tmp_path):
    bundle, artifact = tmp_path / "bundle", tmp_path / "input"
    artifact.write_bytes(b"original input")
    triage.write_reproducer_sources(bundle, "exit 0", "exit 0")
    sig = compute_signature(TRACE)
    expected = {"crash_class": sig.crash_class, "top_frames": list(sig.frames), "output_tail": TRACE}
    spec = {"kind": "file_created", "path": "escaped", "allowed_directory": "destination",
            "sha256": hashlib.sha256(CONTENT).hexdigest()}
    return bundle, artifact, expected, spec


def test_property_output_oracle_retains_the_original_predicate_and_real_output(tmp_path):
    from fbv3.jvm.evidence import fault
    from fbv3.jvm.properties import API_DIR, API_EXCEPTION, api_source, binding
    import base64
    bundle, artifact, _, _ = setup(tmp_path)
    declaration = {"id": "html_script_embedding", "description": "Public output must not close a script element",
        "citations": ["project/README.md:1"], "check": {"kind": "forbidden_bytes",
        "value_base64": base64.b64encode(b"</script").decode(), "ascii_case_insensitive": True}}
    recipe = {"semantic_properties": [declaration]}
    trace = "== Java Exception: " + API_EXCEPTION + ": FBV3_PROPERTY:html_script_embedding\n" + \
        "\tat fbv3.api.PropertyChecks.check(PropertyChecks.java:39)\n\tat fuzz.Target.fuzzerTestOneInput(Target.java:8)\n"
    found = fault(trace, "fuzz.Target")
    property = binding(recipe, found, {API_DIR + "/PropertyChecks.java": hashlib.sha256(api_source(recipe).encode()).hexdigest(),
                                      API_DIR + "/fbv3/api/PropertyChecks.class": "a" * 64})
    expected = {"crash_class": found["class"], "top_frames": found["frames"], "output_tail": trace, "semantic_property": property}
    content = b'"x</ScRiPt>"'
    spec = {"kind": "property_output", "property_id": property["id"], "path": "result.bin", "sha256": hashlib.sha256(content).hexdigest()}
    data = oracle.configure(bundle, artifact, expected, spec)
    assert oracle.read(bundle, artifact, expected) == data
    work = tmp_path / "work"
    work.mkdir()
    checked = subprocess.run(["bash", "-c", oracle.guard(data)], env={**os.environ, "FBV3_OUTPUT": str(work)}, capture_output=True)
    assert checked.returncode == 0
    (work / spec["path"]).write_bytes(content)
    observed = oracle.observe(work, data, phase="run", exit_code=0)
    assert observed["matched"] and observed["property_violated"]
    (work / spec["path"]).write_bytes(b'"x\\u003c/script>"')
    assert not oracle.observe(work, data, phase="run", exit_code=0)["matched"]
    for changed in ({**expected, "semantic_property": None}, {**expected, "output_tail": TRACE},
                    {**expected, "top_frames": [["unrelated", "Else.java", 1]]}):
        with pytest.raises(ConfigError):
            oracle.configure(bundle, artifact, changed, spec)
    altered = {**data, "semantic_property": {**property, "check": {**property["check"], "ascii_case_insensitive": False}}}
    (bundle / oracle.NAME).write_text(json.dumps(altered))
    with pytest.raises(ConfigError, match="property changed"):
        oracle.read(bundle, artifact, expected)


@pytest.mark.parametrize("check,violating,ordinary", [
    ({"kind": "integer_range", "minimum": 0, "maximum": 1024}, 1025, 1024),
    ({"kind": "allowed_integers", "values": [100, 413, 417]}, 200, 413),
])
def test_integer_property_oracle_requires_exact_genuine_value_encoding(tmp_path, check, violating, ordinary):
    import struct
    from fbv3.jvm.evidence import fault
    from fbv3.jvm.properties import API_DIR, API_EXCEPTION, api_source, binding, validate_binding
    bundle, artifact, _, _ = setup(tmp_path)
    declaration = {"id": "public_result", "description": "Source-backed numeric output contract",
        "citations": ["project/README.md:1"], "check": check}
    recipe = {"semantic_properties": [declaration]}
    trace = "== Java Exception: " + API_EXCEPTION + ": FBV3_PROPERTY:public_result\n" + \
        "\tat fbv3.api.PropertyChecks.check(PropertyChecks.java:55)\n\tat fuzz.Target.fuzzerTestOneInput(Target.java:8)\n"
    found = fault(trace, "fuzz.Target")
    property = binding(recipe, found, {API_DIR + "/PropertyChecks.java": hashlib.sha256(api_source(recipe).encode()).hexdigest(),
                                      API_DIR + "/fbv3/api/PropertyChecks.class": "a" * 64})
    with pytest.raises(ConfigError, match="unsupported by its saved"):
        validate_binding({**property, "api_implementation_sha256": "5d5f46cfd918788e6458b2cb5a24df0123a9ffc0f2be282d74952ff158e8215a"})
    expected = {"crash_class": found["class"], "top_frames": found["frames"], "output_tail": trace, "semantic_property": property}
    for number, content, violation in (("bad", struct.pack(">q", violating), True),
            ("ordinary", struct.pack(">q", ordinary), False), ("malformed", b"true", False)):
        spec = {"kind": "property_output", "property_id": property["id"], "path": "result.bin",
                "sha256": hashlib.sha256(content).hexdigest()}
        data = oracle.configure(bundle, artifact, expected, spec)
        work = tmp_path / number; work.mkdir()
        guard = subprocess.run(["bash", "-c", oracle.guard(data)], env={**os.environ, "FBV3_OUTPUT": str(work)}, capture_output=True)
        assert guard.returncode == 0
        (work / "result.bin").write_bytes(content)
        observed = oracle.observe(work, data, phase="run", exit_code=0)
        assert observed["matched"] is violation
        if number == "malformed":
            assert "exactly eight" in observed["reason"]


def test_oracle_binds_exact_input_and_original_located_detector(tmp_path):
    bundle, artifact, expected, spec = setup(tmp_path)
    data = oracle.configure(bundle, artifact, expected, spec)
    assert oracle.read(bundle, artifact, expected) == data
    for changed in ({**expected, "crash_class": "java.lang.RuntimeException"},
                    {**expected, "top_frames": [["other", "Archive.java", 42]]},
                    {**expected, "output_tail": TRACE.replace("File path traversal", "Command injection")}):
        with pytest.raises(ConfigError):
            oracle.read(bundle, artifact, changed)
    artifact.write_bytes(b"different input")
    with pytest.raises(ConfigError, match="saved input"):
        oracle.read(bundle, artifact, expected)


@pytest.mark.parametrize("diagnostic", ["Script Engine Injection: untrusted expression", "OS Command Injection\nuntrusted command"])
def test_code_execution_marker_requires_matching_detector_and_fresh_file(tmp_path, diagnostic):
    bundle, artifact, _, _ = setup(tmp_path)
    trace = TRACE.replace("File path traversal: /tmp/escaped", diagnostic)
    signature = compute_signature(trace)
    expected = {"crash_class": signature.crash_class, "top_frames": list(signature.frames), "output_tail": trace}
    spec = {"kind": "code_execution_file", "path": "executed", "sha256": hashlib.sha256(CONTENT).hexdigest()}
    data = oracle.configure(bundle, artifact, expected, spec)
    work = tmp_path / "work"
    work.mkdir()
    command = oracle.guard(data) + 'printf "%s" ' + shlex.quote(CONTENT.decode()) + ' > "$FBV3_OUTPUT/executed"\n'
    result = subprocess.run(["bash", "-c", command], env={**os.environ, "FBV3_OUTPUT": str(work)}, capture_output=True)
    assert result.returncode == 0
    observed = oracle.observe(work, data, phase="run", exit_code=0)
    assert observed["matched"] and observed["requires_source_review"]
    repeated = subprocess.run(["bash", "-c", oracle.guard(data)], env={**os.environ, "FBV3_OUTPUT": str(work)}, capture_output=True)
    assert repeated.returncode == 125
    for changed in ({**expected, "output_tail": TRACE}, {**expected, "top_frames": [["wrong", "Other.java", 1]]}):
        with pytest.raises(ConfigError):
            oracle.read(bundle, artifact, changed)
    for path in ("../escaped", "/absolute", "input.bin", ".fbv3-oracle-ready", 42):
        with pytest.raises(ConfigError):
            oracle.validate({**spec, "path": path})


@pytest.mark.parametrize("change", [{"port": 0}, {"port": True}, {"port": 65536},
    {"method": "TRACE"}, {"path": "http://outside/"}, {"path": "//outside/"}, {"path": "/a\r\nX:b"},
    {"port": 18081}, {"host": "example.com"}])
def test_http_oracle_rejects_invalid_or_different_original_destination(tmp_path, change):
    bundle, artifact, expected, spec = http_setup(tmp_path)
    with pytest.raises(ConfigError):
        oracle.configure(bundle, artifact, expected, {**spec, **change})


@pytest.mark.parametrize("action,matched", [("request", True), ("none", False),
                                           ("premature", False), ("forged", False)])
def test_http_observer_records_only_real_requests_after_build(tmp_path, action, matched):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    bundle, artifact, expected, spec = http_setup(tmp_path, port)
    data = oracle.configure(bundle, artifact, expected, spec)
    client = ("import urllib.request\n"
              f"req=urllib.request.Request('http://127.0.0.1:{port}/witness?value=1',data=b'payload',method='POST')\n"
              "assert urllib.request.urlopen(req,timeout=3).status==200\n")
    (bundle / "client.py").write_text(client)
    command = 'python3 "$FBV3_BUNDLE/client.py"' if action == "request" else "true"
    if action == "forged":
        command = 'printf fake > "$FBV3_OUTPUT/' + oracle.RECEIPT + '"'
    (bundle / "run.sh").write_text(command)
    if action == "premature":
        (bundle / "build.sh").write_text('printf fake > "$FBV3_OUTPUT/' + oracle.RECEIPT + '"')
    triage.prepare_reproducer_bundle(bundle, artifact)
    work = tmp_path / "work"
    work.mkdir()
    result = subprocess.run(["bash", str(bundle / "reproduce.sh")], capture_output=True, timeout=15,
        env={**os.environ, "FBV3_SOURCE": str(tmp_path), "FBV3_INPUT": str(artifact),
             "FBV3_BUNDLE": str(bundle), "FBV3_OUTPUT": str(work)})
    phase = (work / ".fbv3-phase").read_text().strip()
    observation = oracle.observe(work, data, phase=phase, exit_code=result.returncode)
    assert observation["matched"] is matched, (result.stderr, observation)
    if matched:
        row = observation["requests"][0]
        assert row["body_sha256"] == hashlib.sha256(b"payload").hexdigest()
        assert row["body_size"] == 7
        assert result.returncode == 0
    if action in ("none", "request"):
        receipt = json.loads((work / oracle.RECEIPT).read_text())
        receipt["exit_code"] = 1
        (work / oracle.RECEIPT).write_text(json.dumps(receipt))
        assert not oracle.observe(work, data, phase="run", exit_code=0)["matched"]


@pytest.mark.parametrize("change", [
    {"path": "../escape"}, {"path": "/tmp/escape"}, {"path": "destination/inside"},
    {"path": "destination"}, {"allowed_directory": "escaped/child"},
    {"path": ".fbv3-phase"}, {"path": "input.bin"}, {"sha256": "bad"}, {"kind": "stdout"}])
def test_invalid_or_inside_directory_witness_is_rejected(tmp_path, change):
    bundle, artifact, expected, spec = setup(tmp_path)
    with pytest.raises(ConfigError):
        oracle.configure(bundle, artifact, expected, {**spec, **change})


def test_shell_guard_blocks_a_witness_created_during_build(tmp_path):
    bundle, artifact, expected, spec = setup(tmp_path)
    oracle.configure(bundle, artifact, expected, spec)
    (bundle / "build.sh").write_text('printf premature > "$FBV3_OUTPUT/escaped"')
    (bundle / "run.sh").write_text('printf ran > "$FBV3_OUTPUT/ran"')
    triage.prepare_reproducer_bundle(bundle, artifact)
    work = tmp_path / "work"
    work.mkdir()
    env = {**os.environ, "FBV3_SOURCE": str(tmp_path), "FBV3_INPUT": str(artifact),
           "FBV3_BUNDLE": str(bundle), "FBV3_OUTPUT": str(work)}
    result = subprocess.run(["bash", str(bundle / "reproduce.sh")], env=env, capture_output=True)
    assert result.returncode == 125
    assert not (work / "ran").exists() and not (work / oracle.READY).exists()
    assert (work / ".fbv3-phase").read_text().strip() == "build"


def test_file_read_fallback_keeps_windows_link_checks(tmp_path, monkeypatch):
    (tmp_path / "regular").write_bytes(CONTENT)
    (tmp_path / "link").symlink_to(tmp_path / "regular")
    monkeypatch.setattr(oracle.os, "supports_dir_fd", set())
    assert oracle._read_regular(tmp_path, "regular", len(CONTENT)) == CONTENT
    with pytest.raises(ValueError, match="link"):
        oracle._read_regular(tmp_path, "link", len(CONTENT))
    with pytest.raises(ValueError, match="bounded"):
        oracle._read_regular(tmp_path, "regular", 1)


@pytest.mark.parametrize("case,matched", [("success", True), ("missing", False), ("wrong", False),
    ("symlink", False), ("ancestor_symlink", False), ("directory_symlink", False), ("premature", False),
    ("missing_guard", False), ("killed", False), ("build", False)])
def test_observation_requires_fresh_bounded_regular_file_and_completed_run(tmp_path, monkeypatch, case, matched):
    bundle, artifact, expected, spec = setup(tmp_path)
    if case == "ancestor_symlink":
        spec["path"] = "link/escaped"
    data = oracle.configure(bundle, artifact, expected, spec)
    triage.prepare_reproducer_bundle(bundle, artifact)
    out = tmp_path / "attempt"
    work = out / "build"
    if case == "premature":
        work.mkdir(parents=True)
        (work / "escaped").write_bytes(CONTENT)
    def run(argv, **kw):
        (work / "destination").mkdir()
        if case != "missing_guard":
            (work / oracle.READY).write_text(oracle.token(data) + "\n")
        (work / ".fbv3-phase").write_text("build" if case == "build" else "run")
        if case == "ancestor_symlink":
            outside = tmp_path / "outside"
            outside.mkdir()
            (outside / "escaped").write_bytes(CONTENT)
            (work / "link").symlink_to(outside, target_is_directory=True)
        elif case == "symlink":
            other = tmp_path / "other"
            other.write_bytes(CONTENT)
            (work / "escaped").symlink_to(other)
        elif case != "missing":
            (work / "escaped").write_bytes(b"wrong" if case == "wrong" else CONTENT)
        if case == "directory_symlink":
            (work / "destination").rmdir()
            (work / "destination").symlink_to(tmp_path, target_is_directory=True)
        return subprocess.CompletedProcess(argv, 137 if case == "killed" else 0, b"", b"")
    monkeypatch.setattr(triage.docker, "run_container", run)
    if case == "premature":
        with pytest.raises(ConfigError, match="fresh"):
            triage.run_reproducer(image="jdk", source=tmp_path, artifact=artifact, bundle=bundle,
                                  out=out, expected=expected)
        return
    result = triage.run_reproducer(image="jdk", source=tmp_path, artifact=artifact, bundle=bundle,
                                  out=out, expected=expected)
    assert result["matched"] is matched
    assert result["production_oracle"]["matched"] is matched
    assert result["production_oracle"]["requires_source_review"]
    assert result["production_oracle"]["fault_signature"] == compute_signature(TRACE).key
