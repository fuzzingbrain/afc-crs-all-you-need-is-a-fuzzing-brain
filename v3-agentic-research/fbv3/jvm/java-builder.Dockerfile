ARG BASE_IMAGE=fbv3-jazzer:0.30.0-fbv3-coverage2-faults1-unsafe1-legacy1-utf8
FROM ${BASE_IMAGE}
ARG BAZELISK_VERSION=1.29.0
ARG BAZELISK_SHA256=5a408715e932c0250d28bd84555f12edbf70117de42f9181691c736eacc4a992
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    ant nodejs npm build-essential zip \
    && rm -rf /var/lib/apt/lists/* \
    && curl -fLSs --retry 3 "https://github.com/bazelbuild/bazelisk/releases/download/v${BAZELISK_VERSION}/bazelisk-linux-amd64" -o /usr/local/bin/bazelisk \
    && echo "${BAZELISK_SHA256}  /usr/local/bin/bazelisk" | sha256sum -c - \
    && chmod 0755 /usr/local/bin/bazelisk \
    && ln -s /usr/local/bin/bazelisk /usr/local/bin/bazel
