import hashlib
import zipfile
from pathlib import Path

import pytest

from fbv3.jvm.reproduction import copy_dependencies


def fixture(tmp_path):
    runtime = tmp_path / "runtime"
    for name, member in (("deps/api.jar", "vendor/Api.class"), ("deps/bundled.jar", "app/Parser.class"), ("project.jar", "app/Parser.class"),
                         ("harness.jar", "fuzz/Target.class")):
        path = runtime / name
        path.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr(member, b"test bytecode")
    manifest = {"source_sha256": "a" * 64, "recipe": {
        "class_path": ["project.jar", "harness.jar"], "class_path_dirs": ["deps"],
        "project_classes": ["project.jar"], "target_class": "fuzz.Target"},
        "files": {p.relative_to(runtime).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
                  for p in runtime.rglob("*.jar")}}
    return runtime, manifest


def test_only_frozen_third_party_jars_enter_offline_reproducer(tmp_path):
    runtime, manifest = fixture(tmp_path)
    bundle = tmp_path / "bundle"
    result = copy_dependencies(bundle, runtime, manifest, ["deps/api.jar"])
    assert (bundle / "dependencies/deps/api.jar").read_bytes() == (runtime / "deps/api.jar").read_bytes()
    assert result["source_sha256"] == "a" * 64
    assert result["files"] == {"deps/api.jar": manifest["files"]["deps/api.jar"]}
    assert (bundle / ".fbv3-runtime-dependencies.json").is_file()


@pytest.mark.parametrize("name", ["project.jar", "harness.jar", "deps/bundled.jar", "../runtime/deps/api.jar", "missing.jar"])
def test_project_harness_and_unrecorded_files_are_rejected(tmp_path, name):
    runtime, manifest = fixture(tmp_path)
    with pytest.raises(ValueError):
        copy_dependencies(tmp_path / "bundle", runtime, manifest, [name])


def test_changed_dependency_and_destination_collision_are_rejected(tmp_path):
    runtime, manifest = fixture(tmp_path)
    bundle = tmp_path / "bundle"
    (bundle / "dependencies").mkdir(parents=True)
    with pytest.raises(ValueError, match="reserved"):
        copy_dependencies(bundle, runtime, manifest, ["deps/api.jar"])
    (runtime / "deps/api.jar").write_bytes(b"changed")
    with pytest.raises(ValueError, match="SHA-256"):
        copy_dependencies(tmp_path / "other", runtime, manifest, ["deps/api.jar"])
