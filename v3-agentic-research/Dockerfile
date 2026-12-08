FROM docker:29.10.1-dind AS engine
FROM node:22-bookworm-slim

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
COPY pyproject.toml ./
RUN python3 -m venv /opt/fbv3-venv \
    && python -c 'import tomllib; print("\n".join(tomllib.load(open("pyproject.toml", "rb"))["project"]["dependencies"]))' > /tmp/fbv3-requirements.txt \
    && pip install --no-cache-dir -r /tmp/fbv3-requirements.txt \
    && rm /tmp/fbv3-requirements.txt
COPY fbv3 ./fbv3
RUN pip install --no-cache-dir --no-deps . \
    && claude --version && codex --version && fbv3 --help >/dev/null
COPY docker/entrypoint.sh /usr/local/bin/fbv3-entrypoint
RUN chmod 755 /usr/local/bin/fbv3-entrypoint
WORKDIR /workspace
ENTRYPOINT ["fbv3-entrypoint"]
