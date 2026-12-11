"""Real coverage controls using the existing pinned, unchanged zlib image."""

import json
import os
import shlex
import uuid

import pytest

from fbv3.fuzz.coverage import is_harness_function, parse_export
from fbv3.harness.reachability import check_entry
from fbv3.sandbox import docker

pytestmark = pytest.mark.docker


@pytest.mark.parametrize("instrument_library", [False, True])
def test_real_library_coverage_is_distinct_from_driver_coverage(instrument_library):
    image = os.environ.get("FBV3_TEST_IMAGE", "fbv3-test-zlib")
    if not docker.image_exists(image):
        if os.environ.get("FBV3_TEST_IMAGE"):
            pytest.fail(f"required Docker test image is unavailable: {image}")
        pytest.skip(f"{image} is not pulled")
    profile = "-fprofile-instr-generate -fcoverage-mapping"
    flags = "-O1 -g" + (" " + profile if instrument_library else "")
    script = f"""set -euo pipefail
cd /src/zlib
test "$(git rev-parse HEAD)" = e3dc0a85b7032e98380dec011bc8f2c2ee0d8fca
make distclean >/dev/null 2>&1 || true
export CC=clang CFLAGS={shlex.quote(flags)}
./configure --static >/dev/null
make -j2 libz.a >/dev/null
clang -O1 -g {profile} -I. /src/compress_fuzzer.c -c -o /tmp/entry.o
clang++ {profile} -fsanitize=fuzzer /tmp/entry.o ./libz.a -o /tmp/entry
LLVM_PROFILE_FILE=/tmp/entry.profraw /tmp/entry -runs=1 >/dev/null 2>&1
llvm-profdata merge -sparse /tmp/entry.profraw -o /tmp/entry.profdata
llvm-cov export -skip-expansions -instr-profile=/tmp/entry.profdata /tmp/entry
"""
    run_id = "entry-instrumentation-" + uuid.uuid4().hex[:12]
    result = docker.run_container(["docker", "run", "--rm", "--network", "none",
        "--entrypoint", "bash", *docker.label_args(run_id, "coverage-control"),
        *docker.resource_args(1024, 1), image, "-lc", script], timeout=180)
    assert result.returncode == 0, result.stderr.decode(errors="replace")[-4000:]
    rows = parse_export(json.loads(result.stdout))
    assert any(row.name == "LLVMFuzzerTestOneInput" and row.execution_count > 0 for row in rows)
    project = [row for row in rows if not is_harness_function(
        row.name, row.file, ["/src/compress_fuzzer.c"])]
    assert bool(project) is instrument_library
    assert check_entry(rows, "compress2", harness_files=["/src/compress_fuzzer.c"])["passed"] is instrument_library
