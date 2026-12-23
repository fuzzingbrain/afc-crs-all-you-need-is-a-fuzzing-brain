"""Build one real target for tests that need a compiled harness but are not about the harness stage."""

import tempfile
from pathlib import Path

from fbv3.harness.build.batch import HarnessSource, build_batch, script_for
from fbv3.common.sandbox.workspace import Workspace


def build_harness(*, builder_image, harness_path, source, build_dir, run_id="", sanitizer="address", engine="libfuzzer",
                  language="c", timeout_s=1800, memory_mb=6144, cpus=2.0, stopped=None, recipe=None, binary=None):
    """Compile ``source`` at ``harness_path`` with the build.sh the image carries (or ``recipe``)."""
    path = harness_path.removeprefix("/src/")
    item = HarnessSource("harness", 1, path, source, binary or Path(path).stem)
    with tempfile.TemporaryDirectory(dir=Path(build_dir).parent) as temporary:
        src = Workspace(root=Path(temporary), run_id=run_id).layout().extract_source(builder_image)
        recipe = recipe or {"install": "", "common": ":", "links": {"harness": (src / "build.sh").read_text()}}
        return build_batch([item], image=builder_image, source_dir=src, recipe=script_for(recipe, ["harness"]),
                           build_dir=Path(build_dir), sanitizer=sanitizer, engine=engine, language=language,
                           context_guidance=False, run_id=run_id, timeout_s=timeout_s, memory_mb=memory_mb, cpus=cpus,
                           stopped=stopped)["harness"]
