ARG BASE_IMAGE=fbv3-java-builder:jdk21-v3
FROM ${BASE_IMAGE}
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    clang-18 llvm-18 libclang-rt-18-dev cmake pkg-config openjdk-17-jdk-headless \
    && rm -rf /var/lib/apt/lists/* \
    && test -f "$(clang-18 --print-file-name=libclang_rt.asan-x86_64.so)" \
    && test -f "$(clang-18 --print-file-name=libclang_rt.ubsan_standalone-x86_64.so)"
ENV CC=clang-18
ENV CXX=clang++-18
ENV ASAN_SYMBOLIZER_PATH=/usr/bin/llvm-symbolizer-18
ENV JAVA17_HOME=/usr/lib/jvm/java-17-openjdk-amd64
