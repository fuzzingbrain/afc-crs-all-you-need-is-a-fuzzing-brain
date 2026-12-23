import pytest

from fbv3.common.config import ConfigError
from fbv3.core.jvm.evidence import recipe_sources
from fbv3.core.jvm.source_encoding import validate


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
