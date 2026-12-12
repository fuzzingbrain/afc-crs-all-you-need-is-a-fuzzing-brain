ARG JDK_IMAGE
ARG BASE_IMAGE=fbv3-jazzer:0.30.0-fbv3-coverage2-faults1-unsafe1-legacy1-utf8
FROM ${JDK_IMAGE} AS target_jdk
FROM ${BASE_IMAGE}
ARG JAVA_TOOLS_HOME=/usr/lib/jvm/java-21-openjdk-amd64
COPY --from=target_jdk /opt/java/openjdk /opt/fbv3-jdks/target
ENV JAVA_HOME=/opt/fbv3-jdks/target
ENV FBV3_JAVA_TOOLS_HOME=${JAVA_TOOLS_HOME}
ENV PATH=/opt/fbv3-jdks/target/bin:${PATH}
RUN java -version && javac -version && "$FBV3_JAVA_TOOLS_HOME/bin/java" -version
