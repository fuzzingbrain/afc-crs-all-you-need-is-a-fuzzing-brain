ARG BASE_IMAGE=fbv3-jazzer:0.30.0-fbv3-coverage2-utf8
FROM ${BASE_IMAGE}
ARG JAZZER_COMMIT=dd9416b74d263b56fc848cd782b061baf5f962a6
ARG LOG_SOURCE_SHA256=6dc33ffc40cb82a3fca65d5853d2d773329c71367641dee215877fdf153ef050
COPY fault-types.patch /tmp/fbv3-fault-types.patch
RUN mkdir -p /tmp/fbv3-fault-types/classes \
    && curl -fLSs --retry 3 "https://raw.githubusercontent.com/CodeIntelligenceTesting/jazzer/${JAZZER_COMMIT}/src/main/java/com/code_intelligence/jazzer/utils/Log.java" -o /tmp/fbv3-fault-types/Log.java \
    && echo "${LOG_SOURCE_SHA256}  /tmp/fbv3-fault-types/Log.java" | sha256sum -c - \
    && git -C /tmp/fbv3-fault-types apply /tmp/fbv3-fault-types.patch \
    && javac --release 8 -encoding UTF-8 -g:none -d /tmp/fbv3-fault-types/classes /tmp/fbv3-fault-types/Log.java \
    && jar --update --file /opt/jazzer/jazzer_standalone.jar --date=2000-01-01T00:00:00Z \
       -C /tmp/fbv3-fault-types/classes com/code_intelligence/jazzer/utils/Log.class \
    && rm -rf /tmp/fbv3-fault-types /tmp/fbv3-fault-types.patch
