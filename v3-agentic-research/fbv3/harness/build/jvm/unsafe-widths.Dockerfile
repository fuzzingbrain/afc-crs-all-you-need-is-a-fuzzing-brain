ARG BASE_IMAGE=fbv3-jazzer:0.30.0-fbv3-coverage2-faults1-utf8
FROM ${BASE_IMAGE}
ARG JAZZER_COMMIT=dd9416b74d263b56fc848cd782b061baf5f962a6
ARG UNSAFE_SOURCE_SHA256=528f1d26b077790d1ad84aad007eced17d749e07dddb5171b05101c84d39f20a
COPY unsafe-widths.patch /tmp/fbv3-unsafe-widths.patch
RUN mkdir -p /tmp/fbv3-unsafe-widths/classes /tmp/fbv3-unsafe-widths/com/code_intelligence/jazzer/runtime \
    && curl -fLSs --retry 3 "https://raw.githubusercontent.com/CodeIntelligenceTesting/jazzer/${JAZZER_COMMIT}/sanitizers/src/main/java/com/code_intelligence/jazzer/sanitizers/UnsafeSanitizer.java" -o /tmp/fbv3-unsafe-widths/UnsafeSanitizer.java \
    && echo "${UNSAFE_SOURCE_SHA256}  /tmp/fbv3-unsafe-widths/UnsafeSanitizer.java" | sha256sum -c - \
    && sed -i 's/\r$//' /tmp/fbv3-unsafe-widths/UnsafeSanitizer.java \
    && git -C /tmp/fbv3-unsafe-widths apply /tmp/fbv3-unsafe-widths.patch \
    && unzip -p /opt/jazzer/jazzer_standalone.jar com/code_intelligence/jazzer/runtime/jazzer_bootstrap.jar \
       > /tmp/fbv3-unsafe-widths/com/code_intelligence/jazzer/runtime/jazzer_bootstrap.jar \
    && javac -source 8 -target 8 -encoding UTF-8 -g \
       -cp /tmp/fbv3-unsafe-widths/com/code_intelligence/jazzer/runtime/jazzer_bootstrap.jar:/opt/jazzer/jazzer_standalone.jar \
       -d /tmp/fbv3-unsafe-widths/classes /tmp/fbv3-unsafe-widths/UnsafeSanitizer.java \
    && jar --update --file /tmp/fbv3-unsafe-widths/com/code_intelligence/jazzer/runtime/jazzer_bootstrap.jar \
       --date=2000-01-01T00:00:00Z \
       -C /tmp/fbv3-unsafe-widths/classes com/code_intelligence/jazzer/sanitizers/UnsafeSanitizer.class \
    && jar --update --file /opt/jazzer/jazzer_standalone.jar --date=2000-01-01T00:00:00Z \
       -C /tmp/fbv3-unsafe-widths com/code_intelligence/jazzer/runtime/jazzer_bootstrap.jar \
    && rm -rf /tmp/fbv3-unsafe-widths /tmp/fbv3-unsafe-widths.patch
