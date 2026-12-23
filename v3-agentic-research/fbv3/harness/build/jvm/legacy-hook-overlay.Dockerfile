ARG HOOKS_IMAGE
ARG BASE_IMAGE
FROM ${HOOKS_IMAGE} AS hooks
FROM ${BASE_IMAGE}
COPY --from=hooks /opt/jazzer/jazzer_standalone.jar /tmp/fbv3-legacy-hooks.jar
RUN mkdir -p /tmp/fbv3-legacy-hooks \
    && unzip -q /tmp/fbv3-legacy-hooks.jar 'com/code_intelligence/jazzer/instrumentor/HookMethodVisitor*.class' -d /tmp/fbv3-legacy-hooks \
    && jar --update --file /opt/jazzer/jazzer_standalone.jar --date=2000-01-01T00:00:00Z \
       -C /tmp/fbv3-legacy-hooks com/code_intelligence/jazzer/instrumentor \
    && rm -rf /tmp/fbv3-legacy-hooks.jar /tmp/fbv3-legacy-hooks
