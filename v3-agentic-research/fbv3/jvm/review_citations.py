"""Bind independent review citations to upstream or the exact reviewed harness."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from fbv3.jvm.launch import sources
from fbv3.jvm.seeding import _read
from fbv3.jvm.source_encoding import harness as harness_encoding, source as source_encoding
from fbv3.citations import source_citation


def retain_property_api(build: Path, recipe: dict, implementation: str) -> None:
    from fbv3.files import atomic_bytes
    from fbv3.jvm.evidence import save
    from fbv3.jvm.properties import api_source
    raw = api_source(recipe, implementation).encode("utf-8")
    root = build / "review-property-api"
    atomic_bytes(root / "PropertyChecks.java", raw)
    save(root / "identity.json", {"format": "fbv3-jvm-review-property-api-v1",
        "api_implementation_sha256": implementation, "api_source_sha256": hashlib.sha256(raw).hexdigest(),
        "runtime_bound": bool(recipe.get("semantic_properties"))})


def property_api_source(recipe: dict, harness: Path, runtime_files: dict | None = None) -> tuple[Path, str]:
    """Resolve the checked API actually offered to this historical reviewer."""
    from fbv3.jvm.evidence import bundle_manifest
    from fbv3.jvm.properties import API_DIR, api_source, runtime_identity
    build = harness.parent.resolve()
    if recipe.get("semantic_properties"):
        output = build / "out"
        identity = runtime_identity(recipe, runtime_files if runtime_files is not None else bundle_manifest(output))
        path = output / API_DIR / "PropertyChecks.java"
        compiled = _read(output, output / API_DIR / "fbv3/api/PropertyChecks.class", 4 * 1024 * 1024)
        if hashlib.sha256(compiled).hexdigest() != identity["api_class_sha256"]:
            raise ValueError("reviewed JVM property checker class differs from its pinned runtime")
    else:
        path = build / "review-property-api/PropertyChecks.java"
        identity = json.loads(_read(build, path.parent / "identity.json", 16 * 1024))
        if identity.get("format") != "fbv3-jvm-review-property-api-v1" or identity.get("runtime_bound") is not False:
            raise ValueError("reviewed JVM property API has no checking-capability receipt")
    implementation = identity["api_implementation_sha256"]
    raw = _read(build, path, 1024 * 1024)
    if (raw != api_source(recipe, implementation).encode("utf-8")
            or hashlib.sha256(raw).hexdigest() != identity["api_source_sha256"]):
        raise ValueError("reviewed JVM property API source differs from its checked implementation")
    return path, implementation


def checked(source: Path, project: str, recipe: dict, harness: Path, citations: list[str],
            *, runtime_files: dict | None = None) -> list[str]:
    from fbv3.jvm.properties import API_DIR
    normalized, upstream = [], 0
    for value in citations:
        if value.startswith("/ws/harness/" + API_DIR + "/PropertyChecks.java:"):
            path, _ = property_api_source(recipe, harness, runtime_files)
            citation = source_citation(path.parent, value.rsplit("/", 1)[1], encoding="utf-8")[0]
            normalized.append("/ws/harness/" + API_DIR + "/" + citation)
        elif value.startswith("/ws/harness/"):
            citation = source_citation(harness, value.removeprefix("/ws/harness/"),
                                 encoding=harness_encoding(recipe))[0]
            name = citation.rsplit(":", 1)[0]
            code = sources(recipe).get(name)
            if code is None or _read(harness.resolve(), harness / name, 1024 * 1024) != code.encode(harness_encoding(recipe)):
                raise ValueError("review citation does not match the frozen harness recipe: " + value)
            normalized.append("/ws/harness/" + citation)
        else:
            name = value.removeprefix("/src/").removeprefix(project + "/")
            citation = source_citation(source, name, encoding=source_encoding(recipe))[0]
            normalized.append(project + "/" + citation)
            upstream += 1
    if not upstream:
        raise ValueError("JVM review needs at least one upstream public-source citation; cite the frozen harness separately under /ws/harness/")
    return list(dict.fromkeys(normalized))
