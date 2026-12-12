"""Bind independent review citations to upstream or the exact reviewed harness."""
from __future__ import annotations

from pathlib import Path

from fbv3.jvm.launch import sources
from fbv3.jvm.seeding import _read
from fbv3.jvm.source_encoding import harness as harness_encoding, source as source_encoding
from fbv3.program_analysis import _citation


def checked(source: Path, project: str, recipe: dict, harness: Path, citations: list[str]) -> list[str]:
    normalized, upstream = [], 0
    for value in citations:
        if value.startswith("/ws/harness/"):
            citation = _citation(harness, value.removeprefix("/ws/harness/"),
                                 encoding=harness_encoding(recipe))[0]
            name = citation.rsplit(":", 1)[0]
            code = sources(recipe).get(name)
            if code is None or _read(harness.resolve(), harness / name, 1024 * 1024) != code.encode(harness_encoding(recipe)):
                raise ValueError("review citation does not match the frozen harness recipe: " + value)
            normalized.append("/ws/harness/" + citation)
        else:
            name = value.removeprefix("/src/").removeprefix(project + "/")
            citation = _citation(source, name, encoding=source_encoding(recipe))[0]
            normalized.append(project + "/" + citation)
            upstream += 1
    if not upstream:
        raise ValueError("JVM review needs at least one upstream public-source citation; cite the frozen harness separately under /ws/harness/")
    return list(dict.fromkeys(normalized))
