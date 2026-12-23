import io
import tarfile

import pytest

from fbv3.triage import replay
from fbv3.common.config import ConfigError


def archive(tmp_path, names, links=()):
    path = tmp_path / "source.tar.gz"
    with tarfile.open(path, "w:gz") as output:
        for name in names:
            item = tarfile.TarInfo(name)
            item.size = 3
            output.addfile(item, io.BytesIO(b"abc"))
        for name, target in links:
            item = tarfile.TarInfo(name)
            item.type, item.linkname = tarfile.SYMTYPE, target
            output.addfile(item)
    return path


@pytest.mark.parametrize("name", ["src/CON.txt", "src/com\u00b9.log", "src/CONOUT$", "src/nul/file",
    "src/data:stream", "src/trailing.", "src/trailing ", "src/ leading", "src/a?b", "src/a\x01b"])
def test_windows_incompatible_paths_fail_before_any_member_is_written(tmp_path, monkeypatch, name):
    source = archive(tmp_path, ["src/valid", name])
    monkeypatch.setattr(replay, "_host_path_rules", lambda directory: (True, False, True))
    with pytest.raises(ConfigError, match="not representable on Windows"):
        replay._extract(source, tmp_path / "out")
    assert not (tmp_path / "out").exists()
    assert not list(tmp_path.glob(".fbv3-extract-*"))


@pytest.mark.parametrize("names,rules", [
    (["src/API/a.c", "src/api/b.c"], (False, False, True)),
    (["src/\u00e9.c", "src/e\u0301.c"], (False, True, False)),
])
def test_aliasing_members_and_implicit_parents_are_rejected(tmp_path, monkeypatch, names, rules):
    source = archive(tmp_path, names)
    monkeypatch.setattr(replay, "_host_path_rules", lambda directory: rules)
    with pytest.raises(ConfigError, match="paths alias"):
        replay._extract(source, tmp_path / "out")
    assert not (tmp_path / "out").exists()


def test_link_target_cannot_hide_a_windows_device_component(tmp_path, monkeypatch):
    source = archive(tmp_path, ["src/file"], [("src/link", "NUL/../file")])
    monkeypatch.setattr(replay, "_host_path_rules", lambda directory: (True, False, True))
    with pytest.raises(ConfigError, match="not representable on Windows"):
        replay._extract(source, tmp_path / "out")
    assert not (tmp_path / "out").exists()


def test_valid_source_archive_uses_the_actual_destination_filesystem(tmp_path):
    source = archive(tmp_path, ["src/include/api.h", "src/lib/api.c"])
    replay._extract(source, tmp_path / "out")
    assert (tmp_path / "out/src/include/api.h").read_bytes() == b"abc"
    assert (tmp_path / "out/src/lib/api.c").read_bytes() == b"abc"
    assert not list((tmp_path / "out").glob(".fbv3-*-probe"))
