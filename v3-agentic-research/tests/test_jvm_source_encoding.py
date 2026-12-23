import pytest

from fbv3.config import ConfigError
from fbv3.jvm.evidence import recipe_sources
from fbv3.jvm.project import inspect
from fbv3.jvm.source_encoding import validate


def test_an_explicit_encoding_is_used_for_package_names(tmp_path):
    (tmp_path / "Api.java").write_bytes("package café; public class Api {}\n".encode("ISO-8859-1"))
    recipe = {"source_languages": ["java"], "source_encoding": "ISO-8859-1"}
    index = recipe_sources(tmp_path, recipe)
    assert index.matched("café", "Api.java") == "Api.java"
    assert index.summary()["source_encoding"] == "ISO-8859-1"
    assert not recipe_sources(tmp_path, {"source_languages": ["java"]}).matched("café", "Api.java")
    for name in ("rot_13", "zlib_codec", "unknown", "UTF-8\nwhoami"):
        with pytest.raises(ConfigError):
            validate(name)


def test_project_inventory_retains_encoding_declarations_and_actual_invalid_utf8(tmp_path):
    (tmp_path / "pom.xml").write_text('<project><properties><charset>ISO-8859-1</charset>'
        '<project.build.sourceEncoding>${charset}</project.build.sourceEncoding></properties></project>')
    (tmp_path / "Api.java").write_bytes(b"// caf\xe9\npublic class Api {}\n")
    value = inspect(tmp_path)
    assert value["source_encoding_requirements"][0]["value"] == "ISO-8859-1"
    assert value["non_utf8_source_prefixes"] == {"count": 1, "examples": ["Api.java"], "prefix_bytes": 2_000_000}
