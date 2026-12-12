ARG ENGINE_IMAGE
ARG BASE_IMAGE
FROM ${ENGINE_IMAGE} AS coverage_engine
FROM ${BASE_IMAGE}
COPY --from=coverage_engine /opt/jazzer /opt/jazzer
