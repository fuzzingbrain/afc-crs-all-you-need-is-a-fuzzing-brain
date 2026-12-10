FROM docker:29.10.1-dind@sha256:637dfe00c0d4978768f4037864ecf8cb35f7a7ca6125f588fda21846f324141f AS engine
FROM node:22-bookworm-slim@sha256:be979e5523c76fa4d5ca4ebd3099078f220aa47ec39c48ad5b5df9314debd6eb AS toolbox

ARG CLAUDE_VERSION=2.1.339
ARG CODEX_VERSION=0.174.0
ENV DEBIAN_FRONTEND=noninteractive PYTHONUNBUFFERED=1 \
    PATH=/opt/fbv3-venv/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    DOCKER_HOST=unix:///var/run/docker.sock DOCKER_DEFAULT_PLATFORM=linux/amd64 \
    DOCKER_TLS_CERTDIR="" HOME=/home/fbv3
RUN apt-get update && apt-get install -y --no-install-recommends \
      python3 python3-venv git ca-certificates curl bash ripgrep \
      iptables kmod procps util-linux gosu xz-utils \
    && rm -rf /var/lib/apt/lists/* \
    && userdel node && (groupdel node 2>/dev/null || true) \
    && groupadd -f docker \
    && useradd --uid 10001 --create-home --shell /bin/bash --groups docker fbv3 \
    && npm install -g @anthropic-ai/claude-code@${CLAUDE_VERSION} @openai/codex@${CODEX_VERSION} \
    && npm cache clean --force
COPY --from=engine /usr/local/bin/ /usr/local/bin/
WORKDIR /opt/fbv3
COPY pyproject.toml requirements-toolbox.txt ./
COPY docker/requirements-build.txt /tmp/fbv3-requirements-build.txt
RUN python3 -m venv /opt/fbv3-venv \
    && pip install --disable-pip-version-check --no-cache-dir --require-hashes --only-binary=:all: \
         -r requirements-toolbox.txt -r /tmp/fbv3-requirements-build.txt \
    && rm /tmp/fbv3-requirements-build.txt
COPY fbv3 ./fbv3
COPY docker/check-installed.py /tmp/fbv3-check-installed.py
RUN pip install --disable-pip-version-check --no-cache-dir --no-build-isolation --no-deps . \
    && pip --disable-pip-version-check --no-cache-dir check \
    && python -I /tmp/fbv3-check-installed.py /opt/fbv3/fbv3 \
    && rm /tmp/fbv3-check-installed.py \
    && claude --version && codex --version && fbv3 --help >/dev/null
COPY docker/entrypoint.sh /usr/local/bin/fbv3-entrypoint
RUN chmod 755 /usr/local/bin/fbv3-entrypoint
WORKDIR /workspace
ENTRYPOINT ["fbv3-entrypoint"]

FROM toolbox AS test
USER root
WORKDIR /opt/fbv3
COPY docker/requirements-test.txt /tmp/fbv3-requirements-test.txt
RUN pip install --disable-pip-version-check --no-cache-dir --require-hashes --only-binary=:all: \
      -r /tmp/fbv3-requirements-test.txt \
    && pip --disable-pip-version-check --no-cache-dir check
COPY fbv3.sh fbv3.ps1 model.sh model.ps1 compose.yaml ./
COPY tests ./tests
RUN rm -rf /opt/fbv3/fbv3 /opt/fbv3/build /opt/fbv3/fbv3.egg-info
ENTRYPOINT ["python", "-m", "pytest"]
CMD ["-q", "-p", "no:cacheprovider"]

FROM toolbox AS runtime
