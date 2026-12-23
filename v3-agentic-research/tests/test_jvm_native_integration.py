"""Java/JNI execution in a project image that got its Clang from install commands."""

import pytest

from fbv3.harness.build.environment import project_image
from fbv3.harness.build.jvm.toolchain import IMAGE, smoke
from fbv3.common.sandbox import docker

pytestmark = pytest.mark.docker
INSTALL = """\
apt-get update
apt-get install -y --no-install-recommends clang-18 llvm-18 libclang-rt-18-dev
ln -sf /usr/bin/clang-18 /usr/bin/clang
"""


def test_real_jvm_limits_survive_native_sanitizer_relaunch(tmp_path):
    if not docker.image_exists(IMAGE):
        pytest.skip(f"needs {IMAGE}")
    image = project_image(INSTALL, IMAGE, directory=tmp_path / "environments", timeout_s=900)
    assert "measured JaCoCo" in smoke(image, directory=tmp_path, native_sanitizers=("address",))
