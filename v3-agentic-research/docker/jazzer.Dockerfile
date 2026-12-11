FROM ubuntu:24.04
ARG JAZZER_VERSION=0.30.0
ARG JAZZER_SHA256=6eeaf0026d75599b07527d93b576593ce847cfca8b337a579971a5a9cdf792d0
ARG JACOCO_VERSION=0.8.16
ARG JACOCO_SHA256=1f2a806225623fbd9f53d1ee0e42a6975323de0adebe01c12fc464ed147d756a
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    openjdk-21-jdk-headless maven python3 git ripgrep curl ca-certificates unzip \
    && rm -rf /var/lib/apt/lists/*
RUN mkdir -p /opt/jazzer && curl -fLSs --retry 3 \
    "https://github.com/CodeIntelligenceTesting/jazzer/releases/download/v${JAZZER_VERSION}/jazzer-linux-x86-64.tar.gz" -o /tmp/jazzer.tar.gz \
    && echo "${JAZZER_SHA256}  /tmp/jazzer.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/jazzer.tar.gz -C /opt/jazzer && rm /tmp/jazzer.tar.gz \
    && curl -fLSs --retry 3 "https://repo.maven.apache.org/maven2/org/jacoco/org.jacoco.cli/${JACOCO_VERSION}/org.jacoco.cli-${JACOCO_VERSION}-nodeps.jar" -o /opt/jazzer/jacococli.jar \
    && echo "${JACOCO_SHA256}  /opt/jazzer/jacococli.jar" | sha256sum -c -
ENV JAVA_HOME=/usr/lib/jvm/java-21-openjdk-amd64
ENV PATH=/opt/jazzer:$PATH
ENV JAZZER_HOME=/opt/jazzer
