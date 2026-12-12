"""Explicit character encodings for retained JVM sources."""
from __future__ import annotations

import codecs
import re

from fbv3.config import ConfigError


def validate(value: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:+-]{0,63}", value):
        raise ConfigError("JVM source encoding must be a Java/Python character-set name")
    try:
        codec = codecs.lookup(value)
        if not codec._is_text_encoding:
            raise LookupError("not a text encoding")
        "class C {}\n".encode(value).decode(value)
    except (LookupError, ValueError, UnicodeError) as exc:
        raise ConfigError("unsupported JVM source encoding: " + value) from exc
    return value


def source(recipe: dict) -> str:
    return validate(recipe.get("source_encoding", "UTF-8"))


def harness(recipe: dict) -> str:
    return validate(recipe.get("harness_encoding", "UTF-8"))
