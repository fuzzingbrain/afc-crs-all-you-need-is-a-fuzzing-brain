#!/usr/bin/env bash
# Scans the newest openssl for up to 9 hours. Options you add are used instead of the ones below.
# Before: start Docker and sign in once with: ./fbv3.sh login codex (in v3-agentic-research).
# Without approved Daybreak access, take --daybreak out.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../../../v3-agentic-research"
./fbv3.sh setup
exec ./fbv3.sh scan https://github.com/openssl/openssl.git --language c \
    --mode directed --backend codex --daybreak \
    --max-lgs 10 --max-agents 5 --time-limit 9h "$@"
