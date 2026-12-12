"""Optional target JDKs, pinned to official Linux amd64 Temurin images."""
from __future__ import annotations

from fbv3.config import ConfigError

# Official Ubuntu-based JDK images. These are platform manifests,
# not mutable tags or manifest lists that can silently select another platform.
IMAGES = {
    8: "eclipse-temurin@sha256:8c506669c3cb1b0d47d88954e9d119b6fd8459396dcf2f9926fb42fc2cad8259",
    11: "eclipse-temurin@sha256:06ea4e6604fbfc0cffd9ee41cad2227e4c5eb2d91eaeffc7a84230748344afde",
    17: "eclipse-temurin@sha256:577fa5d980cb739487b0799a26f1acedcb0eb5b2987db536c14419ada7338521",
    25: "eclipse-temurin@sha256:acc4d8b32758e9f7d0b00de5ac67a44d84681a4e771f2e7b4519f6d35446614d",
    26: "eclipse-temurin@sha256:cfca0bdec26e3f46befef0f60738f14fa6a9f62e79b47cc805783d0ca57ba252",
    27: "eclipse-temurin@sha256:3fffb48f2995d5dd7f4f338c3bee4e324c19f6ed6cfdc824a83165ca41dac97c",
}
SUPPORTED = (8, 11, 17, 21, 25, 26, 27)


def ensure(version: int, base: str) -> str:
    if version not in SUPPORTED:
        raise ConfigError("packaged target JDK must be one of " + ", ".join(map(str, SUPPORTED)))
    if version == 21:
        return base
    from fbv3.config import JvmConfig
    from fbv3.jvm.toolchain import _ensure, BUILDER_IMAGE, NATIVE_IMAGE, ensure_java27_image
    builder = base == BUILDER_IMAGE
    if version == 27 and base in (JvmConfig().image, BUILDER_IMAGE, NATIVE_IMAGE):
        engine = ensure_java27_image()
        base = (engine if base == JvmConfig().image else _ensure(base + "-coverage3", "runtime-engine.Dockerfile",
                build_args={"BASE_IMAGE": base, "ENGINE_IMAGE": engine}))
    tag = ("fbv3-java-builder:jdk" + str(version) + ("-v7" if version == 27 else "-v6")
           if builder else base + "-jdk" + str(version))
    return _ensure(tag, "runtime-jdk.Dockerfile", build_args={
        "JDK_IMAGE": IMAGES[version], "BASE_IMAGE": base,
        "JAVA_TOOLS_HOME": "/opt/fbv3-jdks/target" if version >= 17 else "/usr/lib/jvm/java-21-openjdk-amd64",
    })
