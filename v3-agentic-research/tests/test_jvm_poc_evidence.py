from fbv3.core.jvm.evidence import digest, fault, save
from fbv3.core.jvm.poc_evidence import PROBE_FORMAT, checked_probe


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
