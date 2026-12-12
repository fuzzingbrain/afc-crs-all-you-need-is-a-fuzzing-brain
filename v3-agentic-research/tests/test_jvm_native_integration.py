"""Java/JNI execution against the installed native Jazzer toolchain."""
import os

import pytest

from fbv3.jvm.toolchain import NATIVE_IMAGE, smoke
from fbv3.sandbox import docker

pytestmark = pytest.mark.docker


def test_real_jvm_limits_survive_native_sanitizer_relaunch(tmp_path):
    image = os.environ.get("FBV3_TEST_JVM_NATIVE_IMAGE", NATIVE_IMAGE)
    if not docker.image_exists(image):
        pytest.skip("install setup --language jvm --native-libraries")
    assert "measured JaCoCo" in smoke(image, directory=tmp_path, native_sanitizers=("address",))
