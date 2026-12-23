import io
import json
import tarfile

import pytest

from fbv3 import cli
from fbv3.triage import replay, triage
from fbv3.common.config import ConfigError

TRACE = "ERROR: AddressSanitizer: heap-buffer-overflow\n    #0 0x123 in parse /src/parse.c:42:3\n"


def saved_report(tmp_path):
    root = tmp_path / "report"
    image = {"id": "image-id", "reference": "image-id", "requested": "image", "content_sha256": "content"}
    finding = root / "results/findings/f"
    (finding / "reproducer").mkdir(parents=True)
    for script in ("build.sh", "run.sh", "reproduce.sh"):
        (finding / "reproducer" / script).write_text("exit 0\n")
    (finding / "runtime").mkdir()
    (finding / "runtime/fuzz").write_bytes(b"runtime")
    (finding / "crash_input.bin").write_bytes(b"input")
    (finding / "sanitizer.log").write_text(TRACE)
    triage._json(finding / "triage.json", {"id": "f", "input_sha256": triage.sha256(finding / "crash_input.bin"),
        "verification_environment": {"runner": image, "toolchain": image},
        "production_review": {"bundle_sha256": triage.bundle_fingerprint(finding / "reproducer")}})
    triage._json(finding / "build_recipe.json", {"binary": "fuzz",
        "runtime_sha256": triage.bundle_fingerprint(finding / "runtime")})
    environment = root / "results/environment"
    environment.mkdir()
    source = tmp_path / "source"
    source.mkdir()
    (source / "parse.c").write_text("/* unchanged source */\n")
    with tarfile.open(environment / "source.tar.gz", "w:gz") as archive:
        archive.add(source, arcname="src")
    triage._json(environment / "manifest.json", {"source_sha256": triage.sha256(environment / "source.tar.gz")})
    triage._json(root / "result.json", {"run_id": "abc", "status": "completed"})
    (root / "report.md").write_text("# Report\n")
    return root, finding, image


def test_exported_report_can_reproduce_without_source_checkout_or_login(tmp_path, monkeypatch):
    from fbv3.report.bundles import export_bundle
    root, finding, image = saved_report(tmp_path)
    archive = export_bundle(root)
    monkeypatch.setattr(triage, "_image_ref", lambda value, **kw: image)
    monkeypatch.setattr(replay.docker, "kill_run_containers", lambda value: 0)
    def reproduce(**kw):
        assert (kw["source"] / "parse.c").read_text() == "/* unchanged source */\n"
        assert kw["artifact"].read_bytes() == b"input"
        assert kw["timeout_s"] == 19
        return {"matched": True, "exit_code": 1}
    monkeypatch.setattr(triage, "run_reproducer", reproduce)
    out = tmp_path / "replayed"
    assert cli.main(["reproduce", str(archive), "--timeout", "19s", "-o", str(out)]) == 0
    assert json.loads((out / "reproduction.json").read_text())["matched"]
    assert (out / "report/results/findings/f/crash_input.bin").read_bytes() == b"input"


def test_images_exported_beside_the_archive_are_loaded_first(tmp_path, monkeypatch):
    from fbv3.report.bundles import export_bundle
    from fbv3.triage import image_transfer
    root, _, image = saved_report(tmp_path)
    archive = export_bundle(root, tmp_path / "handover.tar.gz")
    order = []
    monkeypatch.setattr(image_transfer, "import_images", lambda directory, **kw: order.append(directory))
    monkeypatch.setattr(triage, "_image_ref", lambda value, **kw: order.append("look") or image)
    monkeypatch.setattr(replay.docker, "kill_run_containers", lambda value: 0)
    monkeypatch.setattr(triage, "run_reproducer", lambda **kw: {"matched": True, "exit_code": 1})
    assert cli.main(["reproduce", str(archive), "-o", str(tmp_path / "without")]) == 0 and set(order) == {"look"}
    order.clear()
    image_transfer.images_beside(archive).mkdir()
    assert cli.main(["reproduce", str(archive), "-o", str(tmp_path / "with")]) == 0
    assert order[0] == image_transfer.images_beside(archive) and "look" in order


def test_another_image_is_used_only_when_the_user_allows_it(tmp_path, monkeypatch, capsys):
    root, _, image = saved_report(tmp_path)
    other = {"id": "other-id", "reference": "other", "requested": "other", "content_sha256": "different"}
    monkeypatch.setattr(triage, "_image_ref", lambda value, **kw: other if value == "other" else image)
    monkeypatch.setattr(replay.docker, "kill_run_containers", lambda value: 0)
    monkeypatch.setattr(triage, "run_reproducer", lambda **kw: {"matched": True, "exit_code": 1})
    given = ["reproduce", str(root), "--image", "other", "-o", str(tmp_path / "out")]
    assert cli.main(given) == 2 and "--allow-image-change" in capsys.readouterr().err
    assert cli.main([*given, "--allow-image-change"]) == 0
    used = json.loads((tmp_path / "out/reproduction.json").read_text())["image"]
    assert used["changed"] is True and used["original"]["id"] == "image-id"


def test_modified_input_and_reproducer_are_rejected(tmp_path, monkeypatch):
    root, finding, image = saved_report(tmp_path)
    monkeypatch.setattr(triage, "_image_ref", lambda value: image)
    monkeypatch.setattr(replay.docker, "kill_run_containers", lambda value: 0)
    (finding / "crash_input.bin").write_bytes(b"changed")
    with pytest.raises(ConfigError, match="SHA-256"):
        replay.replay_report(root, output=tmp_path / "first")
    (finding / "crash_input.bin").write_bytes(b"input")
    (finding / "reproducer/reproduce.sh").write_text("changed\n")
    with pytest.raises(ConfigError, match="changed after"):
        replay.replay_report(root, output=tmp_path / "second")
    assert "changed after" in json.loads((tmp_path / "second/reproduction.json").read_text())["error"]


def test_harness_replay_requires_matching_fault(tmp_path, monkeypatch):
    root, finding, image = saved_report(tmp_path)
    monkeypatch.setattr(triage, "_image_ref", lambda value: image)
    monkeypatch.setattr(replay.docker, "kill_run_containers", lambda value: 0)
    monkeypatch.setattr(replay, "reproduce", lambda **kw: (TRACE.replace("parse.c:42", "parse.c:43"), 1))
    result = replay.replay_report(root, harness=True, output=tmp_path / "out")
    assert not result["matched"]
    assert (tmp_path / "out/output.log").is_file()


def test_cli_explains_incomplete_harness_replay(tmp_path, monkeypatch, capsys):
    root, _, image = saved_report(tmp_path)
    monkeypatch.setattr(triage, "_image_ref", lambda value, **kw: image)
    monkeypatch.setattr(replay.docker, "kill_run_containers", lambda value: 0)
    monkeypatch.setattr(replay, "reproduce", lambda **kw: ("Killed", 137))
    assert cli.main(["reproduce", str(root), "--harness", "-o", str(tmp_path / "out")]) == 1
    message = capsys.readouterr().out
    assert "replay incomplete" in message and "resource limit" in message


def test_source_extraction_rejects_escape_links(tmp_path):
    path = tmp_path / "bad.tar.gz"
    with tarfile.open(path, "w:gz") as archive:
        item = tarfile.TarInfo("src/link")
        item.type, item.linkname = tarfile.SYMTYPE, "../../outside"
        archive.addfile(item)
    with pytest.raises(ConfigError, match="extract"):
        replay._extract(path, tmp_path / "out")
    assert not (tmp_path / "outside").exists()


def test_explicit_same_tag_requires_unchanged_image_content(tmp_path, monkeypatch):
    root, finding, image = saved_report(tmp_path)
    record = replay._read(finding / "triage.json")
    record["verification_environment"]["toolchain"]["reference"] = "image:tag"
    triage._json(finding / "triage.json", record)
    monkeypatch.setattr(triage, "_image_ref", lambda ref: {"id": "replacement", "reference": ref, "content_sha256": "different"})
    with pytest.raises(ConfigError, match="differs from"):
        replay.replay_report(root, image="image:tag", output=tmp_path / "out")


def test_source_extraction_supports_old_python_and_internal_hardlinks(tmp_path, monkeypatch):
    path = tmp_path / "source.tar.gz"
    with tarfile.open(path, "w:gz") as archive:
        item = tarfile.TarInfo("src/file")
        item.size, item.mode = 3, 0o755
        archive.addfile(item, io.BytesIO(b"abc"))
        item = tarfile.TarInfo("src/alias")
        item.type, item.linkname = tarfile.LNKTYPE, "src/file"
        archive.addfile(item)
    monkeypatch.setattr(tarfile.TarFile, "extractall", lambda *a, **k: pytest.fail("uses version-specific extraction"))
    replay._extract(path, tmp_path / "out")
    assert (tmp_path / "out/src/alias").read_bytes() == b"abc"
    assert (tmp_path / "out/src/file").stat().st_mode & 0o111


def test_source_extraction_checks_link_resolution_after_all_links_exist(tmp_path):
    path = tmp_path / "bad.tar.gz"
    with tarfile.open(path, "w:gz") as archive:
        for name, target in (("src/a", "b/../../outside"), ("src/b", ".")):
            item = tarfile.TarInfo(name)
            item.type, item.linkname = tarfile.SYMTYPE, target
            archive.addfile(item)
    with pytest.raises(ConfigError, match="leaves"):
        replay._extract(path, tmp_path / "out")
    assert not (tmp_path / "out").exists()


def test_a_finding_without_an_image_says_so(tmp_path):
    root, finding, _ = saved_report(tmp_path)
    record = replay._read(finding / "triage.json")
    del record["verification_environment"]
    triage._json(finding / "triage.json", record)
    with pytest.raises(ConfigError, match="does not name the image"):
        replay.replay_report(root, output=tmp_path / "out")
