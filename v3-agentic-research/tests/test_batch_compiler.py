"""Real compiler checks for shared builds. No model or remote source required."""
from pathlib import Path

import pytest

from fbv3.harness.build import evidence
from fbv3.harness.build.batch import HarnessSource, build_batch, script_for
from fbv3.harness.build.environment import CLANG_IMAGE
from fbv3.common.sandbox import docker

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
    image = CLANG_IMAGE
    if not docker.image_exists(image):
        pytest.skip(f"needs {image}")
    source = tmp_path / "source"
    source.mkdir()
    suffix, compiler = ("cc", "$CXX $CXXFLAGS") if language == "c++" else ("c", "$CC $CFLAGS")
    code = CODE.replace("int LLVMFuzzer", 'extern "C" int LLVMFuzzer') if language == "c++" else CODE
    (source / f"parser.{suffix}").write_text(
        "#include <stddef.h>\nint parse(const unsigned char *p, size_t n) {return n ? p[0] : 0;}\n")
    items = [HarnessSource(harness, 1, f"{harness}.{suffix}", code + ("broken B;\n" if harness == "b" else ""), f"fuzz_{harness}")
             for harness in "abc"]
    recipe = {"common": f"{compiler} -c parser.{suffix} -o parser.o",
              "links": {item.harness: f"{compiler} {prefix}{item.path} parser.o $LIB_FUZZING_ENGINE -o $OUT/{item.binary}"
                        for item in items}}
    results = build_batch(items, image=image, source_dir=source, recipe=script_for(recipe, [i.harness for i in items]),
                          build_dir=tmp_path / "build", sanitizer="address", engine="libfuzzer", language=language,
                          context_guidance=False, run_id="test-batch", timeout_s=120, memory_mb=1024,
                          cpus=1, stopped=None)
    for harness in ("a", "c"):
        result = results[harness]
        assert result.ok, result.feedback()
        assert evidence.read(Path(result.out_dir), result.binary)["binary"] == f"fuzz_{harness}"
    bad = results["b"]
    assert not bad.ok and bad.error == "source compilation failed", bad.feedback()
    assert f"b.{suffix}:7:" in bad.log_excerpt and "broken" in bad.log_excerpt
    assert not any(s in bad.log_excerpt for s in ("a.c", "c.c"))


def test_errors_in_a_further_file_belong_to_its_harness_only():
    from fbv3.harness.build.batch import diagnostics
    a, b = (HarnessSource(n, 1, f"fbv3_{n}.c", "int x;", f"fuzz_{n}", {f"fbv3_{n}_part_r.h": "int y;"}) for n in "ab")
    log = "/src/fbv3_a_part_r.h:1:5: error: unknown type name 'foo'\n"
    assert "unknown type name" in diagnostics(log, a) and not diagnostics(log, b)
    assert set(a.identity()["parts"]) == {"fbv3_a_part_r.h"}


@pytest.mark.parametrize("name", ["util.h", "fbv3_b_part_r.h", "../fbv3_a_part_r.h", "fbv3_a_part_r.txt", "fbv3_a_part_r x.h"])
def test_a_further_file_cannot_replace_anything_else(name):
    with pytest.raises(ValueError):
        HarnessSource("a", 1, "fbv3_a.c", "int x;", "fuzz_a", {name: "int y;"})


@pytest.mark.parametrize("run_path, starts", [("/out/lib", False), ("$ORIGIN/lib", True)])
def test_a_target_must_find_its_libraries_outside_the_build(tmp_path, run_path, starts):
    if not docker.image_exists(CLANG_IMAGE):
        pytest.skip(f"needs {CLANG_IMAGE}")
    source = tmp_path / "source"
    source.mkdir()
    (source / "parser.c").write_text("#include <stddef.h>\nint parse(const unsigned char *p, size_t n) {return n ? p[0] : 0;}\n")
    item = HarnessSource("a", 1, "a.c", CODE, "fuzz_a")
    recipe = {"common": "mkdir -p $OUT/lib && $CC $CFLAGS -shared -fPIC parser.c -o $OUT/lib/libparser.so",
              "links": {"a": f"$CC $CFLAGS /src/a.c -L$OUT/lib -lparser -Wl,-rpath,'{run_path}' $LIB_FUZZING_ENGINE -o $OUT/fuzz_a"}}
    result = build_batch([item], image=CLANG_IMAGE, source_dir=source, recipe=script_for(recipe, ["a"]),
                         build_dir=tmp_path / "build", sanitizer="address", engine="libfuzzer", language="c",
                         context_guidance=False, run_id="test-batch", timeout_s=120, memory_mb=1024, cpus=1, stopped=None)["a"]
    assert result.ok == starts, result.feedback()
    if not starts:
        assert result.failure_stage == "link" and "libparser.so not found" in result.error and "$ORIGIN" in result.error


def test_a_configure_test_that_forbids_open_files_ends(tmp_path):
    if not docker.image_exists(CLANG_IMAGE):
        pytest.skip(f"needs {CLANG_IMAGE}")
    source = tmp_path / "source"
    source.mkdir()
    (source / "conftest.c").write_text("#include <sys/resource.h>\nint main(void) {struct rlimit none = {0, 0}; return setrlimit(RLIMIT_NOFILE, &none);}\n")
    item = HarnessSource("a", 1, "a.c", CODE.replace("extern int parse(const unsigned char *, size_t);", "#define parse(p, n) (void)p"), "fuzz_a")
    recipe = {"common": "$CC $CFLAGS conftest.c -o conftest && timeout -s KILL 20 ./conftest",
              "links": {"a": "$CC $CFLAGS /src/a.c $LIB_FUZZING_ENGINE -o $OUT/fuzz_a"}}
    result = build_batch([item], image=CLANG_IMAGE, source_dir=source, recipe=script_for(recipe, ["a"]),
                         build_dir=tmp_path / "build", sanitizer="address", engine="libfuzzer", language="c",
                         context_guidance=False, run_id="test-batch", timeout_s=120, memory_mb=1024, cpus=1, stopped=None)["a"]
    assert result.ok, result.feedback()


@pytest.mark.parametrize("linker", ["", "-fuse-ld=lld"])
@pytest.mark.parametrize("language", ["c", "c++"])
@pytest.mark.parametrize("sanitizer", ["address", "coverage"])
def test_a_link_that_drops_unused_data_keeps_the_harness_known(tmp_path, linker, language, sanitizer):
    if not docker.image_exists(CLANG_IMAGE):
        pytest.skip(f"needs {CLANG_IMAGE}")
    source = tmp_path / "source"
    source.mkdir()
    suffix, compiler = ("cc", "$CXX $CXXFLAGS") if language == "c++" else ("c", "$CC $CFLAGS")
    code = CODE.replace("extern int parse(const unsigned char *, size_t);", "#define parse(p, n) (void)p")
    code = code.replace("int LLVMFuzzer", 'extern "C" int LLVMFuzzer') if language == "c++" else code
    item = HarnessSource("a", 1, f"a.{suffix}", code, "fuzz_a")
    recipe = {"common": "true", "links": {"a": f"{compiler} -Werror {linker} -ffunction-sections -fdata-sections /src/a.{suffix} "
                                               "$LIB_FUZZING_ENGINE -Wl,--gc-sections -o $OUT/fuzz_a"}}
    result = build_batch([item], image=CLANG_IMAGE, source_dir=source, recipe=script_for(recipe, ["a"]),
                         build_dir=tmp_path / "build", sanitizer=sanitizer, engine="libfuzzer", language=language,
                         context_guidance=False, run_id="test-batch", timeout_s=120, memory_mb=1024, cpus=1, stopped=None)["a"]
    assert result.ok, result.feedback()
