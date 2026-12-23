FROM fbv3-jazzer:0.30.0 AS build
ARG BAZELISK_VERSION=1.29.0
ARG BAZELISK_SHA256=5a408715e932c0250d28bd84555f12edbf70117de42f9181691c736eacc4a992
ARG JAZZER_COMMIT=dd9416b74d263b56fc848cd782b061baf5f962a6
ARG JAZZER_SOURCE_SHA256=9290550ca2ff53d384527f5a86bfe90f541c51af0816274c09907683f110bf10
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    build-essential clang-18 zip patch \
    && rm -rf /var/lib/apt/lists/* \
    && curl -fLSs --retry 3 "https://github.com/bazelbuild/bazelisk/releases/download/v${BAZELISK_VERSION}/bazelisk-linux-amd64" -o /usr/local/bin/bazelisk \
    && echo "${BAZELISK_SHA256}  /usr/local/bin/bazelisk" | sha256sum -c - \
    && chmod 0755 /usr/local/bin/bazelisk
COPY coverage-counters.patch java27-dependencies.patch /tmp/
RUN mkdir -p /source && curl -fLSs --retry 3 \
    "https://codeload.github.com/CodeIntelligenceTesting/jazzer/tar.gz/${JAZZER_COMMIT}" -o /tmp/source.tar.gz \
    && echo "${JAZZER_SOURCE_SHA256}  /tmp/source.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/source.tar.gz --strip-components=1 -C /source \
    && cd /source && patch -p1 < /tmp/coverage-counters.patch \
    && patch -p1 < /tmp/java27-dependencies.patch \
    && bazelisk --batch --output_user_root=/root/bazel --host_jvm_args=-Xmx1536m \
       --host_jvm_args=-Djavax.net.ssl.trustStore=/etc/ssl/certs/java/cacerts \
       build --jobs=2 --local_cpu_resources=2 --local_ram_resources=3072 --worker_max_instances=1 \
       --//deploy:jazzer_version=0.30.0-fbv3-java27 //:jazzer_release \
    && cp bazel-bin/jazzer_release.tar.gz /tmp/jazzer-release.tar.gz \
    && cd / && rm -rf /source /root/bazel /tmp/source.tar.gz /tmp/coverage-counters.patch /tmp/java27-dependencies.patch

FROM fbv3-jazzer:0.30.0-fbv3-coverage2-utf8
COPY --from=build /tmp/jazzer-release.tar.gz /tmp/jazzer-release.tar.gz
RUN tar -xzf /tmp/jazzer-release.tar.gz -C /opt/jazzer && rm /tmp/jazzer-release.tar.gz
