"""Real compiler checks for shared builds. No model or remote source required."""
from pathlib import Path

import pytest

from fbv3.build import evidence
from fbv3.build.batch import Submission, build_batch
from fbv3.config import IntegrateConfig
from fbv3.harness.batch import script_for
from fbv3.sandbox import docker

pytestmark = pytest.mark.docker

CODE = """#include <stddef.h>
extern int parse(const unsigned char *, size_t);
int LLVMFuzzerTestOneInput(const unsigned char *data, size_t size) {
    parse(data, size);
    return 0;
}
"""


@pytest.mark.parametrize("prefix", ["/src/", "", "./"])
@pytest.mark.parametrize("language", ["c", "c++"])
def test_compiler_continues_after_bad_middle_source(tmp_path, prefix, language):
    image = IntegrateConfig().base_image
    if not docker.image_exists(image):
        pytest.skip(f"needs {image}")
    source = tmp_path / "source"
    source.mkdir()
    suffix, compiler = ("cc", "$CXX $CXXFLAGS") if language == "c++" else ("c", "$CC $CFLAGS")
    code = CODE.replace("int LLVMFuzzer", 'extern "C" int LLVMFuzzer') if language == "c++" else CODE
    (source / f"parser.{suffix}").write_text(
        "#include <stddef.h>\nint parse(const unsigned char *p, size_t n) {return n ? p[0] : 0;}\n")
    items = [Submission(lg, 1, f"{lg}.{suffix}", code + ("broken B;\n" if lg == "b" else ""), f"fuzz_{lg}")
             for lg in "abc"]
    recipe = {"common": f"{compiler} -c parser.{suffix} -o parser.o",
              "links": {item.lg: f"{compiler} {prefix}{item.path} parser.o $LIB_FUZZING_ENGINE -o $OUT/{item.binary}"
                        for item in items}}
    results = build_batch(items, image=image, source_dir=source, recipe=script_for(recipe, items),
                          build_dir=tmp_path / "build", sanitizer="address", engine="libfuzzer", language=language,
                          context_guidance=False, run_id="test-batch", timeout_s=120, memory_mb=1024,
                          cpus=1, allow_network=False, stopped=None)
    for lg in ("a", "c"):
        result = results[lg]
        assert result.ok, result.feedback()
        assert evidence.read(Path(result.out_dir), result.binary)["binary"] == f"fuzz_{lg}"
    bad = results["b"]
    assert not bad.ok and bad.error == "source compilation failed", bad.feedback()
    assert f"b.{suffix}:7:" in bad.log_excerpt and "broken" in bad.log_excerpt
    assert not any(s in bad.log_excerpt for s in ("a.c", "c.c"))
