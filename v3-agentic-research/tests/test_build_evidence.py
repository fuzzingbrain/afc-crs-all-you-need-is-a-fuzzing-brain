import hashlib
import json
from pathlib import Path

import pytest

from fbv3.harness.build import evidence
from fbv3.common.sandbox.workspace import copy_runtime_bundle
from fbv3.triage.triage import bundle_fingerprint


def recorded(tmp_path, *, recipe="#!/bin/sh\n$CC $CFLAGS fuzz.c\n"):
    out = tmp_path / "build/out"
    out.mkdir(parents=True)
    (out / "fuzz").write_bytes(b"executable with FBV3MARK-test")
    (out / "libparser.so").write_bytes(b"runtime dependency")
    path = evidence.record(out,"fuzz",log="CFLAGS=-DFLAG=1\r\n+ clang fuzz.c\n",recipe=recipe,
        image="sha256:"+"a"*64,sanitizer="address",engine="libfuzzer",language="c",
        marker="FBV3MARK-test",provided_sources={"fuzz.c":hashlib.sha256(b"source").hexdigest()},
        staged_sources={"fuzz.c":hashlib.sha256(b"marked source").hexdigest()})
    return out,path


def test_compiler_evidence_survives_runtime_copy_without_changing_runtime_identity(tmp_path):
    source,record = recorded(tmp_path)
    runtime = bundle_fingerprint(source)
    destination = tmp_path / "ws/out/address"
    copy_runtime_bundle(source,destination,"fuzz")
    assert bundle_fingerprint(destination) == runtime
    original = evidence.read(source,"fuzz")
    copied = evidence.read(destination,"fuzz")
    assert {k:v for k,v in copied.items() if k!="directory"} == {k:v for k,v in original.items() if k!="directory"}
    assert Path(copied["directory"]).parent == evidence.directory(destination)
    assert (Path(copied["directory"])/"build.log").read_bytes() == (record/"build.log").read_bytes()
    exported = evidence.publish(destination,"fuzz",tmp_path/"reports/builds/address")
    assert Path(exported["directory"]).is_dir()
    assert exported["binary_sha256"] == evidence.sha256(destination/"fuzz")
    assert "build.sh" in exported["files"]
    assert sorted(p.name for p in destination.iterdir()) == ["fuzz","libparser.so"]


def test_changed_executables_do_not_inherit_stale_compiler_flags(tmp_path):
    source,record = recorded(tmp_path,recipe=None)
    assert "build.sh" not in evidence.read(source,"fuzz")["files"]
    old_hash = evidence.sha256(source/"fuzz")
    (source/"fuzz").write_bytes(b"different executable")
    assert evidence.read(source,"fuzz") is None
    with pytest.raises(ValueError,match="executable changed"):
        evidence.read(source,"fuzz",binary_sha=old_hash)
    copied = tmp_path/"copied"
    copy_runtime_bundle(source,copied,"fuzz")
    assert evidence.read(copied,"fuzz") is None
    assert (record/"manifest.json").is_file()


@pytest.mark.parametrize("name", ["build.log","build.sh","manifest.json"])
def test_modified_compiler_evidence_cannot_be_published(tmp_path,name):
    source,record = recorded(tmp_path)
    if name == "manifest.json":
        value=json.loads((record/name).read_text())
        value["binary_sha256"]="0"*64
        (record/name).write_text(json.dumps(value))
    else:
        (record/name).write_text("changed")
    with pytest.raises(ValueError,match="different executable|modified"):
        evidence.publish(source,"fuzz",tmp_path/"reports")
    assert not (tmp_path/"reports").exists()


def test_compiler_evidence_rejects_unsafe_identities_and_links(tmp_path):
    source,record = recorded(tmp_path)
    with pytest.raises(ValueError,match="digest"):
        evidence.read(source,"fuzz",binary_sha="../outside")
    with pytest.raises(ValueError,match="executable name"):
        evidence.read(source,"../outside")
    log=record/"build.log"
    data=log.read_bytes()
    external=tmp_path/"outside.log"
    external.write_bytes(data)
    log.unlink()
    log.symlink_to(external)
    with pytest.raises(ValueError,match="modified"):
        evidence.read(source,"fuzz")
