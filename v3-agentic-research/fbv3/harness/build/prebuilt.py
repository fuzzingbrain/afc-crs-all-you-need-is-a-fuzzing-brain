"""Fuzz targets the user already has become harnesses of the run like any other."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

from fbv3.harness.model import ACCEPTED, Harness
from fbv3.harness.build.sources import copy_sources
from fbv3.core.jvm.evidence import save
from fbv3.common.sandbox.workspace import copy_runtime_bundle


def adopt(prebuilt, final: Path, *, image: str, build_image: str) -> Harness:
    """Keep the target's builds and sources in the run, where a finished harness has them."""
    final.mkdir(parents=True, exist_ok=True)
    builds = {}
    for sanitizer, out in ((prebuilt.sanitizer, prebuilt.asan_out), ("coverage", prebuilt.coverage_out)):
        if out and (Path(out) / prebuilt.binary).is_file():
            shared = builds and out == prebuilt.asan_out  # one Java build serves both
            directory = final / (prebuilt.sanitizer if shared else sanitizer)
            if not shared:
                copy_runtime_bundle(Path(out), directory, prebuilt.binary)
            builds[sanitizer] = str(directory)
    manifest = Path(prebuilt.asan_out).parent / "jvm-runtime.json"
    if manifest.is_file():
        save(final / manifest.name, {**json.loads(manifest.read_text()), "image": image})
    root = final / "source"
    layout = copy_sources([Path(s) for s in prebuilt.harness_sources], root,
                          Path(prebuilt.harness_root) if prebuilt.harness_root else None)
    sources = [str(root / name) for name in layout]
    recipe = ""
    if prebuilt.build_recipe:
        recipe = str(final / "build.sh")
        shutil.copy2(prebuilt.build_recipe, recipe)
    if prebuilt.install_script:
        shutil.copy2(prebuilt.install_script, final / "install.sh")
    seeds = Path(prebuilt.asan_out) / f"{prebuilt.binary}_seed_corpus.zip"
    harness = Harness(prebuilt.name, status=ACCEPTED, stage="prebuilt", sanitizer=prebuilt.sanitizer,
                      about=prebuilt.description, entry_names=tuple(prebuilt.entries))
    harness.add_version(binary=prebuilt.binary, source_path=sources[0] if sources else "", extra_sources=sources[1:],
                        source_root=str(root) if sources else "", recipe=recipe, builds=builds,
                        install=Path(prebuilt.install_script).read_text() if prebuilt.install_script else "", qualified=True,
                        image=image, build_image=build_image if build_image != image else "",
                        corpus_dirs=[str(d) for d in prebuilt.corpus_dirs],
                        seed_corpus_zip=str(seeds) if seeds.is_file() else "")
    harness.last_good_build = 1
    return harness
